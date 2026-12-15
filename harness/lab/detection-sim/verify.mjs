// E14: the detection simulator, its verification (harness/lab/detection-sim/README.md;
// docs/product/validation-plan.md, *The experiments*, :276). It reads simulate.ps1's record
// (triggers.json or benign.json) and the folder export-detections.sh wrote on S, and reports:
// for a triggers run, whether each trigger's rule fired on the trigger's own process, with the
// alert's and the incident's ids; for a benign run, the alerts of each rule in the hour, split
// between the run's own activities and the rest of the endpoint.
//
//   node verify.mjs --record <triggers.json|benign.json> --export <dir> [--rules-dir <dir>]
//     [--skew-ms <ms>] [--out <report.json>]
//
// Node.js 22, no package. It reads the files it is given and writes --out alone; it runs no
// command and connects to nothing, so it has no lab guard and runs wherever the files are: on S,
// on the operator's workstation, or on the development host reading the evidence back
// (docs/product/validation-plan.md:265-270). --rules-dir (rules/windows) lists the rules, so
// that a rule without a trigger shows as NOT_EXERCISED.
//
// A trigger's verdict:
//   FIRED              an alert of its rule cites the trigger's own process (by the event id of
//                      its Launch, found by pid, image and time), and an incident holds the alert;
//   FIRED_NO_INCIDENT  that alert, and no incident in the export holds it;
//   FIRED_BY_WINDOW    launches.jsonl is absent: an alert of the rule in the trigger's window;
//   DEDUPLICATED       the process was captured, and an earlier alert of the same agent, rule,
//                      process name and 300 s bucket stands for it (ingest writes no second one);
//   NOT_FIRED          the process was captured (or capture is unknown) and no alert cites it;
//   NOT_CAPTURED       the trigger's process is not among the agent's launches in cges_events;
//   NOT_TRIGGERED      simulate.ps1 did not run it (its error is given).
//
// Exit codes: 0 every trigger FIRED and every listed rule was exercised (a benign run: the
// report was made), 1 otherwise, 2 usage or an unreadable input.
import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const RECORD_SCHEMA = "cg-lab-e14/1";
const DEDUP_SECONDS = 300;
/** An export read sooner than this after the run's end may miss alerts not yet written. */
const SETTLE_MS = 120_000;
const BACKSLASH = String.fromCharCode(92);

class UsageError extends Error {}
class InputError extends Error {}

/** The command line, without node and the script. */
export function parseArgs(argv) {
  const args = { record: null, exportDir: null, rulesDir: null, skewMs: 2000, out: null };
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    const value = () => {
      const v = argv[++i];
      if (v === undefined) throw new UsageError(`${flag} needs a value`);
      return v;
    };
    if (flag === "--record") args.record = value();
    else if (flag === "--export") args.exportDir = value();
    else if (flag === "--rules-dir") args.rulesDir = value();
    else if (flag === "--out") args.out = value();
    else if (flag === "--skew-ms") {
      const v = value();
      if (!/^[0-9]{1,6}$/.test(v) || Number(v) > 600_000) {
        throw new UsageError("--skew-ms is an integer from 0 to 600000");
      }
      args.skewMs = Number(v);
    } else throw new UsageError(`unknown argument ${flag}`);
  }
  if (args.record === null || args.exportDir === null) {
    throw new UsageError("--record and --export are required");
  }
  return args;
}

function stripBom(text) {
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

/** One JSON object per non-empty line; `name` names the file in an error. */
export function parseJsonLines(text, name) {
  const rows = [];
  stripBom(text)
    .split(/\r?\n/)
    .forEach((line, i) => {
      if (line.trim() === "") return;
      try {
        rows.push(JSON.parse(line));
      } catch {
        throw new InputError(`${name}:${i + 1} is not a JSON line`);
      }
    });
  return rows;
}

/** A ClickHouse DateTime64 in UTC as JSONEachRow prints it, "YYYY-MM-DD HH:MM:SS.fff...", in ms. */
export function chTimeMs(time) {
  const m = /^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2})(\.\d+)?$/.exec(String(time));
  if (m === null) return Number.NaN;
  const frac = (m[3] ?? ".000").slice(1, 4).padEnd(3, "0");
  return Date.parse(`${m[1]}T${m[2]}.${frac}Z`);
}

/** The rule ids of the rule files' texts (each file's top-level `id:`). */
export function ruleIdsFrom(texts) {
  return texts.map((t) => /^id:\s*(\S+)\s*$/m.exec(t)?.[1]).filter((id) => id !== undefined);
}

/** `<agent>::<rule>::<process name>::<bucket>` (services/ingest/src/detect/alerts.ts:30-33). */
export function parseDedupKey(key) {
  const parts = String(key).split("::");
  if (parts.length < 4) return null;
  return {
    agentId: parts[0],
    ruleId: parts[1],
    processName: parts.slice(2, -1).join("::"),
    bucket: Number(parts[parts.length - 1]),
  };
}

function endsWithCi(text, suffix) {
  return (
    typeof text === "string" &&
    typeof suffix === "string" &&
    text.toLowerCase().endsWith(suffix.toLowerCase())
  );
}

function leafSuffix(path) {
  const parts = String(path).split(BACKSLASH);
  return BACKSLASH + parts[parts.length - 1];
}

/** detections.jsonl, launches.jsonl (null when absent) and export.json (null when absent). */
export function loadExport(dir) {
  const detections = join(dir, "detections.jsonl");
  if (!existsSync(detections)) throw new InputError(`${detections} is missing`);
  const exp = {
    meta: null,
    agent: null,
    alerts: [],
    incidents: [],
    executions: [],
    launches: null,
  };
  for (const row of parseJsonLines(readFileSync(detections, "utf8"), "detections.jsonl")) {
    if (row.kind === "agent") exp.agent = row;
    else if (row.kind === "alert") exp.alerts.push(row);
    else if (row.kind === "incident") exp.incidents.push(row);
    else if (row.kind === "playbook_execution") exp.executions.push(row);
    else throw new InputError(`detections.jsonl: unknown kind ${row.kind}`);
  }
  const launches = join(dir, "launches.jsonl");
  if (existsSync(launches)) {
    exp.launches = parseJsonLines(readFileSync(launches, "utf8"), "launches.jsonl");
  }
  const meta = join(dir, "export.json");
  if (existsSync(meta)) exp.meta = JSON.parse(stripBom(readFileSync(meta, "utf8")));
  return exp;
}

function indexBy(rows, keysOf) {
  const map = new Map();
  for (const row of rows) {
    for (const key of keysOf(row)) {
      if (!map.has(key)) map.set(key, []);
      map.get(key).push(row);
    }
  }
  return map;
}

/** What makes the export's reading doubtful: another agent, too early a read, a short window. */
function contextWarnings(record, exp) {
  const warnings = [];
  if (exp.agent === null) {
    warnings.push("the agent is not in the export: check --agent-id on S");
  } else {
    const host = exp.agent.hostname;
    const recorded = record.computer_name;
    if (host && recorded && host.toLowerCase() !== recorded.toLowerCase()) {
      warnings.push(`the export's agent reports host ${host}, the record's is ${recorded}`);
    }
    if (exp.agent.revoked_at) warnings.push(`the agent was revoked at ${exp.agent.revoked_at}`);
  }
  if (record.agent_id && exp.meta?.agent_id && record.agent_id !== exp.meta.agent_id) {
    warnings.push(`the record's agent ${record.agent_id} is not the export's ${exp.meta.agent_id}`);
  }
  const end = record.window?.end_ms;
  if (exp.meta && Number.isFinite(end)) {
    const gap = exp.meta.read_at_ms - end;
    if (gap < SETTLE_MS) {
      warnings.push(
        `the export was read ${Math.round(gap / 1000)} s after the run's end; ` +
          "run it again 2 minutes or more after it",
      );
    }
    if (exp.meta.from_ms > record.window.start_ms || exp.meta.to_ms < end) {
      warnings.push("the export's window does not cover the run's");
    }
  }
  if (exp.meta === null) warnings.push("export.json is absent: the read's time is unknown");
  if (exp.launches === null) {
    warnings.push("launches.jsonl is absent: alerts are matched by rule and window alone");
  }
  if (record.trace_error) {
    warnings.push(`the endpoint's process trace failed: ${record.trace_error}`);
  }
  return warnings;
}

function alertSummary(alert) {
  const event = Date.parse(alert.event_time);
  const created = Date.parse(alert.created_at);
  return {
    alert_id: alert.alert_id,
    rule_id: alert.rule_id,
    title: alert.title,
    severity_id: alert.severity_id,
    final_score: alert.final_score,
    status: alert.status,
    event_time: alert.event_time,
    created_at: alert.created_at,
    seconds_to_alert:
      Number.isFinite(event) && Number.isFinite(created) ? (created - event) / 1000 : null,
  };
}

/** The alerts, the incidents that hold them and those incidents' playbook executions. */
function attach(out, alerts, ctx) {
  out.alerts = alerts.map(alertSummary);
  const seen = new Set();
  for (const alert of alerts) {
    for (const incident of ctx.incidentsOf.get(alert.alert_id) ?? []) {
      if (seen.has(incident.incident_id)) continue;
      seen.add(incident.incident_id);
      out.incidents.push({
        incident_id: incident.incident_id,
        title: incident.title,
        status: incident.status,
        severity_id: incident.severity_id,
        created_at: incident.created_at,
        dashboard_path: `/incidents/${incident.incident_id}`,
      });
      for (const ex of ctx.executionsOf.get(incident.incident_id) ?? []) {
        out.playbook_executions.push({
          incident_id: incident.incident_id,
          playbook_id: ex.playbook_id,
          status: ex.status,
          steps: (ex.steps ?? []).map((s) => `${s.step_id}:${s.outcome}`),
        });
      }
    }
  }
}

/** The event ids of `rootPid`'s Launch (when `rootRow`) and of its descendants among `rows`. */
function treeEventIds(rows, rootPid, rootRow) {
  const ids = new Set();
  const pids = new Set([rootPid]);
  if (rootRow) ids.add(rootRow.event_id);
  let grew = true;
  while (grew) {
    grew = false;
    for (const row of rows) {
      if (ids.has(row.event_id) || row === rootRow) continue;
      if (row.process_parent_pid !== null && pids.has(row.process_parent_pid)) {
        ids.add(row.event_id);
        pids.add(row.process_pid);
        grew = true;
      }
    }
  }
  return ids;
}

function verifyTrigger(t, exp, ctx) {
  const out = {
    trigger_id: t.trigger_id,
    rule_id: t.rule_id,
    branch: t.branch ?? null,
    verdict: null,
    reason: null,
    pid: t.launched?.pid ?? null,
    captured: null,
    alerts: [],
    incidents: [],
    playbook_executions: [],
    other_alerts_of_rule: [],
    also_fired: [],
  };
  if (t.status !== "launched") {
    out.verdict = "NOT_TRIGGERED";
    out.reason = t.error ?? `status ${t.status}`;
    return out;
  }
  // An alert's event_time is the Launch's second (to_timestamp of whole seconds).
  const lo = Math.floor((t.start_ms - ctx.skewMs) / 1000) * 1000;
  const hi = t.end_ms + ctx.skewMs;
  const inWindow = (ms) => Number.isFinite(ms) && ms >= lo && ms <= hi;
  const ruleAlerts = exp.alerts.filter(
    (a) => a.rule_id === t.rule_id && inWindow(Date.parse(a.event_time)),
  );
  if (exp.launches === null) {
    out.captured = "unknown";
    if (ruleAlerts.length > 0) {
      out.verdict = "FIRED_BY_WINDOW";
      out.reason = "an alert of the rule in the trigger's window; its process is not checked";
      attach(out, ruleAlerts, ctx);
    } else {
      out.verdict = "NOT_FIRED";
      out.reason = "no alert of the rule in the trigger's window; capture unknown";
    }
    return out;
  }
  const expect = t.expect ?? {};
  const pid = t.launched?.pid;
  const rows = exp.launches.filter((r) => inWindow(chTimeMs(r.time)));
  const launchedRow =
    rows.find(
      (r) => r.process_pid === pid && endsWithCi(r.image_file_name, leafSuffix(t.launched.image)),
    ) ?? null;
  const subjects =
    expect.subject === "self"
      ? launchedRow === null
        ? []
        : [launchedRow]
      : rows.filter(
          (r) => r.process_parent_pid === pid && endsWithCi(r.image_file_name, expect.image_suffix),
        );
  const pick = (r) => ({
    event_id: r.event_id,
    pid: r.process_pid,
    parent_pid: r.process_parent_pid,
    image: r.image_file_name,
    time: r.time,
  });
  out.captured = {
    launched: launchedRow === null ? null : pick(launchedRow),
    subjects: subjects.map(pick),
  };
  const subjectIds = new Set(subjects.map((r) => r.event_id));
  const tree = treeEventIds(rows, pid, launchedRow);
  const cites = (a, ids) => (a.source_events ?? []).some((e) => ids.has(e));
  const matched = ruleAlerts.filter((a) => cites(a, subjectIds));
  out.other_alerts_of_rule = ruleAlerts.filter((a) => !matched.includes(a)).map((a) => a.alert_id);
  out.also_fired = exp.alerts
    .filter((a) => a.rule_id !== t.rule_id && cites(a, tree))
    .map((a) => ({ alert_id: a.alert_id, rule_id: a.rule_id }));
  if (matched.length > 0) {
    attach(out, matched, ctx);
    out.verdict = out.incidents.length > 0 ? "FIRED" : "FIRED_NO_INCIDENT";
    if (out.verdict === "FIRED_NO_INCIDENT") {
      out.reason = "no incident in the export holds the alert";
    }
    return out;
  }
  if (subjects.length === 0) {
    out.verdict = "NOT_CAPTURED";
    out.reason =
      launchedRow === null
        ? `no Launch of pid ${pid} (${leafSuffix(t.launched.image)}) in cges_events in the window`
        : `the launched process is in cges_events, its child ${expect.image_suffix} is not`;
    return out;
  }
  for (const s of subjects) {
    const bucket = Math.floor(chTimeMs(s.time) / 1000 / DEDUP_SECONDS);
    const earlier = exp.alerts.find((a) => {
      const k = parseDedupKey(a.dedup_key);
      if (k === null) return false;
      return k.ruleId === t.rule_id && k.processName === s.process_name && k.bucket === bucket;
    });
    if (earlier) {
      out.verdict = "DEDUPLICATED";
      out.reason = `alert ${earlier.alert_id} has the same agent, rule, process name and bucket`;
      attach(out, [earlier], ctx);
      return out;
    }
  }
  out.verdict = "NOT_FIRED";
  out.reason = "the trigger's process is in cges_events and no alert of the rule cites it";
  return out;
}

function contextOf(exp, opts) {
  return {
    skewMs: opts.skewMs ?? 2000,
    incidentsOf: indexBy(exp.incidents, (i) => i.alert_ids ?? []),
    executionsOf: indexBy(exp.executions, (e) => [e.incident_id]),
  };
}

/** A triggers run's report. `opts.ruleIds` lists the rule set's ids, when known. */
export function analyzeTriggers(record, exp, opts = {}) {
  const ctx = contextOf(exp, opts);
  const triggers = (record.triggers ?? []).map((t) => verifyTrigger(t, exp, ctx));
  const byRule = new Map();
  for (const r of triggers) {
    const e = byRule.get(r.rule_id) ?? { rule_id: r.rule_id, triggers: 0, fired: 0, verdicts: [] };
    e.triggers += 1;
    if (r.verdict === "FIRED") e.fired += 1;
    e.verdicts.push(`${r.trigger_id}:${r.verdict}`);
    byRule.set(r.rule_id, e);
  }
  const rules = [...byRule.values()].map((e) => ({
    ...e,
    verdict: e.fired === e.triggers ? "FIRED" : e.fired > 0 ? "PARTLY" : "NOT_FIRED",
  }));
  const warnings = contextWarnings(record, exp);
  if (opts.ruleIds) {
    for (const id of opts.ruleIds) {
      if (!byRule.has(id)) {
        rules.push({ rule_id: id, triggers: 0, fired: 0, verdicts: [], verdict: "NOT_EXERCISED" });
      }
    }
    for (const id of byRule.keys()) {
      if (!opts.ruleIds.includes(id)) warnings.push(`rule ${id} is not in the rules folder`);
    }
  }
  const ok =
    triggers.length > 0 &&
    triggers.every((r) => r.verdict === "FIRED") &&
    rules.every((r) => r.verdict === "FIRED");
  return {
    mode: "triggers",
    run_id: record.run_id,
    agent_id: exp.meta?.agent_id ?? record.agent_id ?? null,
    hostname: exp.agent?.hostname ?? record.computer_name ?? null,
    warnings,
    triggers,
    rules,
    ok,
  };
}

/** A benign run's report: each rule's alerts in the hour, by the activity that caused each. */
export function analyzeBenign(record, exp, opts = {}) {
  const ctx = contextOf(exp, opts);
  const start = Math.floor(record.window.start_ms / 1000) * 1000;
  const end = record.window.end_ms;
  const alerts = exp.alerts.filter((a) => {
    const ms = Date.parse(a.event_time);
    return ms >= start && ms <= end;
  });
  const byEvent = new Map((exp.launches ?? []).map((r) => [r.event_id, r]));
  const activities = (record.activities ?? [])
    .filter((a) => Number.isInteger(a.launched?.pid))
    .map((a) => {
      const lo = a.start_ms - ctx.skewMs;
      const hi = a.end_ms + ctx.skewMs;
      const pids = new Set([a.launched.pid, ...(a.children ?? []).map((c) => c.pid)]);
      let captured = null;
      if (exp.launches !== null) {
        const rows = exp.launches.filter((r) => {
          const ms = chTimeMs(r.time);
          return ms >= lo && ms <= hi;
        });
        captured = rows.some((r) => r.process_pid === a.launched.pid);
        let grew = true;
        while (grew) {
          grew = false;
          for (const r of rows) {
            if (!pids.has(r.process_pid) && pids.has(r.process_parent_pid)) {
              pids.add(r.process_pid);
              grew = true;
            }
          }
        }
      }
      return { activity_id: a.activity_id, lo, hi, pids, captured };
    });
  const rules = new Map();
  const ruleOf = (id) => {
    if (!rules.has(id)) {
      rules.set(id, {
        rule_id: id,
        alerts: 0,
        by_activity: {},
        background: 0,
        unknown: 0,
        incidents: new Set(),
      });
    }
    return rules.get(id);
  };
  for (const id of opts.ruleIds ?? []) ruleOf(id);
  const listed = [];
  for (const alert of alerts) {
    const entry = ruleOf(alert.rule_id);
    entry.alerts += 1;
    for (const i of ctx.incidentsOf.get(alert.alert_id) ?? []) entry.incidents.add(i.incident_id);
    let cause = "unknown";
    const src = byEvent.get((alert.source_events ?? [])[0]);
    if (exp.launches !== null && src !== undefined) {
      const ms = chTimeMs(src.time);
      const act = activities.find((x) => ms >= x.lo && ms <= x.hi && x.pids.has(src.process_pid));
      cause = act === undefined ? "background" : act.activity_id;
    }
    if (cause === "unknown") entry.unknown += 1;
    else if (cause === "background") entry.background += 1;
    else entry.by_activity[cause] = (entry.by_activity[cause] ?? 0) + 1;
    listed.push({
      ...alertSummary(alert),
      cause,
      image: src?.image_file_name ?? null,
      pid: src?.process_pid ?? null,
    });
  }
  const all = record.activities ?? [];
  return {
    mode: "benign",
    run_id: record.run_id,
    agent_id: exp.meta?.agent_id ?? record.agent_id ?? null,
    hostname: exp.agent?.hostname ?? record.computer_name ?? null,
    window: record.window,
    warnings: contextWarnings(record, exp),
    activities_run: all.filter((a) => a.status === "ran").length,
    activities_not_run: all
      .filter((a) => a.status !== "ran")
      .map((a) => `${a.activity_id}:${a.status}`),
    activities_not_captured: activities
      .filter((a) => a.captured === false)
      .map((a) => a.activity_id),
    launches_in_window:
      exp.launches === null
        ? null
        : exp.launches.filter((r) => {
            const ms = chTimeMs(r.time);
            return ms >= start && ms <= end;
          }).length,
    rules: [...rules.values()].map((r) => ({ ...r, incidents: r.incidents.size })),
    alerts: listed,
  };
}

function header(kind, report) {
  return `E14 ${kind}, run ${report.run_id}, agent ${report.agent_id ?? "?"} (${report.hostname ?? "?"})`;
}

export function formatTriggers(report) {
  const lines = [header("triggers", report)];
  for (const w of report.warnings) lines.push(`warning: ${w}`);
  for (const t of report.triggers) {
    const alert = t.alerts.map((a) => a.alert_id).join(",") || "-";
    const incident = t.incidents.map((i) => i.incident_id).join(",") || "-";
    lines.push(`${t.trigger_id.padEnd(42)} ${t.verdict.padEnd(17)} alert ${alert}`);
    lines.push(`${"".padEnd(42)} ${"".padEnd(17)} incident ${incident}`);
    if (t.reason) lines.push(`  ${t.reason}`);
    if (t.also_fired.length > 0) {
      const also = t.also_fired.map((a) => `${a.rule_id} ${a.alert_id}`).join(", ");
      lines.push(`  also fired: ${also}`);
    }
    for (const p of t.playbook_executions) {
      lines.push(`  playbook ${p.playbook_id} ${p.status}: ${p.steps.join(", ")}`);
    }
  }
  const fired = report.rules.filter((r) => r.verdict === "FIRED").length;
  lines.push(`rules: ${fired} of ${report.rules.length} fired`);
  for (const r of report.rules.filter((x) => x.verdict !== "FIRED")) {
    lines.push(`  ${r.rule_id}: ${r.verdict}`);
  }
  const paths = new Set(report.triggers.flatMap((t) => t.incidents.map((i) => i.dashboard_path)));
  if (paths.size > 0) lines.push(`dashboard: ${[...paths].join(" ")}`);
  lines.push(report.ok ? "verdict: ALL FIRED" : "verdict: NOT ALL FIRED");
  return lines.join("\n");
}

export function formatBenign(report) {
  const lines = [
    header("benign hour", report),
    `window: ${report.window.start_utc} to ${report.window.end_utc}`,
  ];
  for (const w of report.warnings) lines.push(`warning: ${w}`);
  lines.push(
    `activities run: ${report.activities_run}; not run: ${report.activities_not_run.length}; ` +
      `not captured: ${report.activities_not_captured.length}; ` +
      `launches in the window: ${report.launches_in_window ?? "?"}`,
  );
  for (const r of report.rules) {
    const acts = Object.entries(r.by_activity)
      .map(([k, v]) => `${k} ${v}`)
      .join(", ");
    lines.push(
      `${r.rule_id.padEnd(36)} alerts ${r.alerts}, incidents ${r.incidents}; ` +
        `background ${r.background}, unknown ${r.unknown}${acts ? `; activities: ${acts}` : ""}`,
    );
  }
  for (const a of report.alerts) {
    lines.push(`  ${a.event_time} ${a.rule_id} ${a.alert_id} ${a.cause} ${a.image ?? ""}`);
  }
  return lines.join("\n");
}

export function main(argv) {
  let args;
  try {
    args = parseArgs(argv);
  } catch (e) {
    if (!(e instanceof UsageError)) throw e;
    console.error(`verify: ${e.message}`);
    console.error(
      "usage: node verify.mjs --record <triggers.json|benign.json> --export <dir> " +
        "[--rules-dir <dir>] [--skew-ms <ms>] [--out <report.json>]",
    );
    return 2;
  }
  try {
    if (args.out !== null && existsSync(args.out)) {
      throw new InputError(`${args.out} exists: give a new file`);
    }
    if (!existsSync(args.record)) throw new InputError(`${args.record} is missing`);
    const record = JSON.parse(stripBom(readFileSync(args.record, "utf8")));
    if (record.schema !== RECORD_SCHEMA) {
      throw new InputError(`${args.record} is not a record of simulate.ps1 (${RECORD_SCHEMA})`);
    }
    if (!Number.isFinite(record.window?.start_ms) || !Number.isFinite(record.window?.end_ms)) {
      throw new InputError(`${args.record} has no window: the run did not start`);
    }
    const exp = loadExport(args.exportDir);
    let ruleIds = null;
    if (args.rulesDir !== null) {
      const names = readdirSync(args.rulesDir)
        .filter((n) => /\.ya?ml$/.test(n))
        .sort();
      ruleIds = ruleIdsFrom(names.map((n) => readFileSync(join(args.rulesDir, n), "utf8")));
    }
    const opts = { skewMs: args.skewMs, ruleIds };
    const benign = record.mode === "benign";
    const report = benign ? analyzeBenign(record, exp, opts) : analyzeTriggers(record, exp, opts);
    console.log(benign ? formatBenign(report) : formatTriggers(report));
    if (args.out !== null) writeFileSync(args.out, `${JSON.stringify(report, null, 2)}\n`);
    return benign || report.ok ? 0 : 1;
  } catch (e) {
    const unreadable = e?.code === "ENOENT" || e?.code === "ENOTDIR" || e?.code === "EISDIR";
    if (e instanceof InputError || e instanceof SyntaxError || unreadable) {
      console.error(`verify: ${e.message}`);
      return 2;
    }
    throw e;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    process.exitCode = main(process.argv.slice(2));
  } catch (e) {
    console.error(`verify: ${e?.stack ?? e}`);
    process.exitCode = 1;
  }
}
