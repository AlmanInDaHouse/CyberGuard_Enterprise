// E14: the detection simulator's comparison (harness/lab/detection-sim/README.md;
// docs/product/validation-plan.md, *The experiments* E14 step 4, and *What Claude Code prepares*
// P5.4). On the development host, from simulate.ps1's record (triggers.json or hour.json, P5.2)
// and the folder export-detections.sh wrote on S (P5.3), it reports:
//   - for a triggers run, for each trigger: its rule's alerts in the trigger's window, one
//     expected, from the agent of the endpoint the record names (computer_name: PE in the lab of
//     2026-12-20, V-11 in H3's), citing the trigger's own process, with the rule's severity,
//     held by an incident it opened or joined; the delay from the trigger's Launch to the
//     alert's created_at, against the detection driver's interval; the other rules' alerts in the
//     window, and of them on the trigger's own processes those that a trigger with a command line
//     does not name (its record's `also`, from lines.json: SPEC-040 §Data contracts §6), which
//     changes no verdict; Microsoft Defender's detections of the trigger. Then each rule's verdict.
//   - for the hour: each rule's alerts in the hour, each with its source event, every one a
//     false positive by construction (E14 step 1), and the hour's events by class.
//
//   node verify.mjs --record <triggers.json|hour.json> --export <dir> --rules-dir <rules/windows>
//     [--skew-ms <ms>] [--detect-interval-ms <ms>] [--out <report.json>]
//
// Node.js 22, no package. It reads the files it is given and writes --out alone; it runs no
// command and connects to nothing, so it has no lab guard. --rules-dir is the build's
// rules/windows: each rule's id and level, whose severity the alert must carry, and the rules a
// run must exercise. --detect-interval-ms is the build's CG_DETECT_INTERVAL_MS, 5000 by default.
//
// A trigger's verdict:
//   FIRED              exactly one alert of its rule in its window; it cites the trigger's own
//                      event (the event id of its process's Launch, found by pid, image and time;
//                      of a connection of its processes to the expected port, class 4001; or of
//                      a logon of the expected type and status in its window, class 3002),
//                      carries the severity the rule's level gives, and an incident holds it;
//   FIRED_NO_INCIDENT  that alert, and no incident holds it;
//   WRONG_SEVERITY     that alert, with another severity than the rule's;
//   NOT_ONE_ALERT      an alert of the rule cites the trigger's process, and the window holds
//                      another count of the rule's alerts than one;
//   DEDUPLICATED       the process was captured, and an earlier alert of the same agent, rule,
//                      process name and 300 s bucket stands for it (ingest writes no second one);
//   NOT_FIRED          the process was captured and no alert of the rule cites it;
//   NOT_CAPTURED       the trigger's process is not among the agent's launches in cges_events;
//   BLOCKED            Defender detected the trigger, and its process never ran or its Launch is
//                      not in cges_events: not a finding about the rule, which stays unread
//                      (E14 4.4);
//   NOT_TRIGGERED      simulate.ps1 could not run it, and Defender recorded nothing;
//   NOT_IN_RULE_SET    its rule is not in --rules-dir.
// A rule's verdict is its trigger's (the entry named by the rule's id), or, when only branches of
// it ran, FIRED when each is FIRED and the first other verdict otherwise; NOT_SIMULATED, with its
// reason, when none ran and the record lists it as not simulated (simulate.ps1's $NotSimulated:
// what the rule needs that the endpoint alone cannot make safely); NOT_EXERCISED when none of its
// triggers ran otherwise.
//
// The reading is refused (an error, exit 1) when the export is another agent's or another
// host's, was read sooner than 120 s after the run's end (E14 step 3), or does not cover the
// run's window; an hour shorter than 60 minutes too (P5.5).
//
// Exit codes: 0 every trigger FIRED, every rule of --rules-dir FIRED or NOT_SIMULATED and no
// error (for the hour, the report made with no error), 1 otherwise, 2 usage or an unreadable
// input.
import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const RECORD_SCHEMA = "cg-lab-e14/2";
const DEDUP_SECONDS = 300;
/** E14 step 3: the verifier reads 120 s or more after the last trigger ends. */
const SETTLE_MS = 120_000;
/** P5.5: the hour. */
const HOUR_MS = 3_600_000;
const BACKSLASH = String.fromCharCode(92);
/** Sigma level to OCSF severity_id, as ingest maps it (services/ingest/src/detect/engine.ts:67-73). */
const LEVEL_SEVERITY = new Map([
  ["informational", 1],
  ["low", 2],
  ["medium", 3],
  ["high", 4],
  ["critical", 5],
]);

class UsageError extends Error {}
class InputError extends Error {}

/** The command line, without node and the script. */
export function parseArgs(argv) {
  const args = {
    record: null,
    exportDir: null,
    rulesDir: null,
    skewMs: 2000,
    detectIntervalMs: 5000,
    out: null,
  };
  const integer = (flag, v, min, max) => {
    if (!/^[0-9]{1,7}$/.test(v) || Number(v) < min || Number(v) > max) {
      throw new UsageError(`${flag} is an integer from ${min} to ${max}`);
    }
    return Number(v);
  };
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
    else if (flag === "--skew-ms") args.skewMs = integer(flag, value(), 0, 600_000);
    else if (flag === "--detect-interval-ms") {
      args.detectIntervalMs = integer(flag, value(), 1, 3_600_000);
    } else throw new UsageError(`unknown argument ${flag}`);
  }
  if (args.record === null || args.exportDir === null || args.rulesDir === null) {
    throw new UsageError("--record, --export and --rules-dir are required");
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

/** Each rule file's top-level `id:` and `level:`, with the severity_id its level gives. */
export function rulesFrom(texts) {
  const rules = [];
  for (const t of texts) {
    const id = /^id:[ \t]*(\S+)[ \t]*$/m.exec(t)?.[1];
    if (id === undefined) continue;
    const level = /^level:[ \t]*(\S+)[ \t]*$/m.exec(t)?.[1] ?? null;
    rules.push({ id, level, severity_id: LEVEL_SEVERITY.get(level) ?? null });
  }
  return rules;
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

function isLaunch(row) {
  return Number(row.class_uid) === 1007 && Number(row.activity_id) === 1;
}

/** detections.jsonl, events.jsonl and export.json, each required. */
export function loadExport(dir) {
  const read = (name) => {
    const path = join(dir, name);
    if (!existsSync(path)) throw new InputError(`${path} is missing`);
    return readFileSync(path, "utf8");
  };
  const exp = {
    meta: JSON.parse(stripBom(read("export.json"))),
    agent: null,
    alerts: [],
    incidents: [],
    executions: [],
    events: [],
    launches: [],
  };
  for (const row of parseJsonLines(read("detections.jsonl"), "detections.jsonl")) {
    if (row.kind === "agent") exp.agent = row;
    else if (row.kind === "alert") exp.alerts.push(row);
    else if (row.kind === "incident") exp.incidents.push(row);
    else if (row.kind === "playbook_execution") exp.executions.push(row);
    else throw new InputError(`detections.jsonl: unknown kind ${row.kind}`);
  }
  exp.events = parseJsonLines(read("events.jsonl"), "events.jsonl");
  exp.launches = exp.events.filter(isLaunch);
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

function firstLabel(host) {
  return String(host).split(".")[0].toLowerCase();
}

/** What refuses the reading (errors) and what makes a part of it doubtful (warnings). */
function findings(record, exp) {
  const errors = [];
  const warnings = [];
  if (exp.agent === null) {
    errors.push("the agent is not in the export: check --agent-id on S against the dashboard");
  } else {
    const host = exp.agent.hostname;
    const recorded = record.computer_name;
    if (!host || !recorded || firstLabel(host) !== firstLabel(recorded)) {
      errors.push(
        `the export's agent reports host ${host ?? "none"}, the record's is ${recorded ?? "none"}`,
      );
    }
    if (exp.agent.revoked_at) warnings.push(`the agent was revoked at ${exp.agent.revoked_at}`);
  }
  const recordAgent = String(record.agent_id ?? "").toLowerCase();
  const exportAgent = String(exp.meta?.agent_id ?? "").toLowerCase();
  if (recordAgent && exportAgent && recordAgent !== exportAgent) {
    errors.push(`the record's agent ${recordAgent} is not the export's ${exportAgent}`);
  }
  const start = record.window?.start_ms;
  const end = record.window?.end_ms;
  const readAt = exp.meta?.read_at_ms;
  if (!Number.isFinite(readAt)) {
    errors.push("export.json gives no read time");
  } else if (readAt - end < SETTLE_MS) {
    errors.push(
      `the export was read ${Math.round((readAt - end) / 1000)} s after the run's end; ` +
        "E14 reads 120 s or more after it: run the export again",
    );
  }
  if (!(exp.meta?.from_ms <= start && exp.meta?.to_ms >= end)) {
    errors.push("the export's window does not cover the run's");
  }
  if (record.trace_error) {
    warnings.push(`the endpoint's process trace failed: ${record.trace_error}`);
  }
  if (record.defender?.error) {
    const endpoint = record.computer_name ?? "the endpoint";
    warnings.push(`Defender's detections could not be read on ${endpoint}: ${record.defender.error}`);
  }
  const unassigned = record.defender?.unassigned ?? [];
  if (unassigned.length > 0) {
    warnings.push(
      `Defender detected ${unassigned.length} item(s) in the run's folders that no trigger's names`,
    );
  }
  return { errors, warnings };
}

function contextOf(exp, opts) {
  return {
    skewMs: opts.skewMs ?? 2000,
    intervalMs: opts.detectIntervalMs ?? 5000,
    ruleById: new Map((opts.rules ?? []).map((r) => [r.id, r])),
    incidentsOf: indexBy(exp.incidents, (i) => i.alert_ids ?? []),
    executionsOf: indexBy(exp.executions, (e) => [e.incident_id]),
  };
}

/** P5.3's alert: its rule, severity, times, source events, incidents and whether it opened one. */
function alertSummary(alert, ctx) {
  const holders = ctx.incidentsOf.get(alert.alert_id) ?? [];
  const opened =
    typeof alert.opened_incident === "boolean"
      ? alert.opened_incident
      : holders.some((i) => (i.alert_ids ?? [])[0] === alert.alert_id);
  return {
    alert_id: alert.alert_id,
    rule_id: alert.rule_id,
    title: alert.title,
    severity_id: alert.severity_id,
    final_score: alert.final_score,
    status: alert.status,
    event_time: alert.event_time,
    created_at: alert.created_at,
    source_events: alert.source_events ?? [],
    incident_ids: alert.incident_ids ?? holders.map((i) => i.incident_id),
    opened_incident: opened,
  };
}

/** The alerts, the incidents that hold them (opened or joined) and their playbook executions. */
function attach(out, alerts, ctx) {
  out.alerts = alerts.map((a) => alertSummary(a, ctx));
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
        alert_ids: incident.alert_ids ?? [],
        created_at: incident.created_at,
        role: (incident.alert_ids ?? [])[0] === alert.alert_id ? "opened" : "joined",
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

function defenderSummary(d) {
  return {
    threat_name: d.threat_name ?? null,
    threat_id: d.threat_id ?? null,
    initial_detection_utc: d.initial_detection_utc ?? null,
    action_success: d.action_success ?? null,
    resources: d.resources ?? [],
  };
}

function defenderText(list) {
  return list.map((d) => d.threat_name ?? `threat ${d.threat_id}`).join(", ");
}

/**
 * Whether a dedup key's subject is the one ingest gives `row` (services/ingest/src/detect/
 * alerts.ts:38-47): a process's `process_name`; `net/<direction>/<port>`, with the actor's
 * process name after it for a rule that reads `Image`, for a connection;
 * `logon/<type>/<status>` for a logon.
 */
function dedupSubjectMatcher(row, actorName) {
  const cls = Number(row.class_uid);
  if (cls === 4001) {
    const base = `net/${row.net_direction}/${row.dst_port}`;
    return (subject) => subject === base || subject === `${base}/${actorName ?? ""}`;
  }
  if (cls === 3002) {
    const base = `logon/${row.logon_type_id}/${row.status_id}`;
    return (subject) => subject === base;
  }
  return (subject) => subject === row.process_name;
}

function isPrimary(t) {
  if (typeof t.primary === "boolean") return t.primary;
  return `rule.${t.trigger_id}` === t.rule_id;
}

function verifyTrigger(t, exp, ctx) {
  const rule = ctx.ruleById.get(t.rule_id) ?? null;
  const out = {
    trigger_id: t.trigger_id,
    rule_id: t.rule_id,
    primary: isPrimary(t),
    branch: t.branch ?? null,
    verdict: null,
    reason: null,
    pid: t.launched?.pid ?? null,
    expected_severity_id: rule?.severity_id ?? null,
    captured: null,
    rule_alerts_in_window: 0,
    alerts: [],
    incidents: [],
    playbook_executions: [],
    delay_seconds: null,
    delay_over_interval: null,
    other_rules_in_window: [],
    also_fired: [],
    unnamed_rules: [],
    defender: (t.defender ?? []).map(defenderSummary),
  };
  const blocked = out.defender.length > 0;
  if (rule === null) {
    out.verdict = "NOT_IN_RULE_SET";
    out.reason = `${t.rule_id} is not a rule of --rules-dir`;
    return out;
  }
  if (t.status !== "launched") {
    if (blocked) {
      out.verdict = "BLOCKED";
      out.reason = `Defender: ${defenderText(out.defender)}; simulate.ps1: ${t.error ?? t.status}`;
    } else {
      out.verdict = "NOT_TRIGGERED";
      out.reason = t.error ?? `status ${t.status}`;
    }
    return out;
  }
  // An alert's event_time is the Launch's second (to_timestamp of whole seconds).
  const lo = Math.floor((t.start_ms - ctx.skewMs) / 1000) * 1000;
  const hi = t.end_ms + ctx.skewMs;
  const inWindow = (ms) => Number.isFinite(ms) && ms >= lo && ms <= hi;
  const windowAlerts = exp.alerts.filter((a) => inWindow(Date.parse(a.event_time)));
  const ruleAlerts = windowAlerts.filter((a) => a.rule_id === t.rule_id);
  out.rule_alerts_in_window = ruleAlerts.length;
  out.other_rules_in_window = windowAlerts
    .filter((a) => a.rule_id !== t.rule_id)
    .map((a) => ({ alert_id: a.alert_id, rule_id: a.rule_id, event_time: a.event_time }));
  const expect = t.expect ?? {};
  const pid = t.launched?.pid;
  const rows = exp.launches.filter((r) => inWindow(chTimeMs(r.time)));
  const launchedRow =
    rows.find(
      (r) => r.process_pid === pid && endsWithCi(r.image_file_name, leafSuffix(t.launched.image)),
    ) ?? null;
  const tree = treeEventIds(rows, pid, launchedRow);
  const treePids = new Set([pid, ...rows.filter((r) => tree.has(r.event_id)).map((r) => r.process_pid)]);
  const others = exp.events.filter((r) => inWindow(chTimeMs(r.time)));
  let subjects;
  if (expect.subject === "self") subjects = launchedRow === null ? [] : [launchedRow];
  else if (expect.subject === "connection") {
    // The connections of the trigger's processes, to its port (class 4001).
    subjects = others.filter(
      (r) =>
        Number(r.class_uid) === 4001 &&
        treePids.has(r.process_pid) &&
        (expect.dst_port == null || Number(r.dst_port) === Number(expect.dst_port)),
    );
  } else if (expect.subject === "logon") {
    // The logons of its type and status in the trigger's window (class 3002): a logon event
    // names no process of the trigger's.
    subjects = others.filter(
      (r) =>
        Number(r.class_uid) === 3002 &&
        Number(r.logon_type_id) === Number(expect.logon_type_id) &&
        (expect.status_id == null || Number(r.status_id) === Number(expect.status_id)),
    );
  } else {
    subjects = rows.filter(
      (r) => r.process_parent_pid === pid && endsWithCi(r.image_file_name, expect.image_suffix),
    );
  }
  const pick = (r) => ({
    event_id: r.event_id,
    class_uid: Number(r.class_uid),
    pid: r.process_pid,
    parent_pid: r.process_parent_pid ?? null,
    image: r.image_file_name ?? null,
    time: r.time,
  });
  out.captured = {
    launched: launchedRow === null ? null : pick(launchedRow),
    subjects: subjects.map(pick),
  };
  const subjectOf = new Map(subjects.map((r) => [r.event_id, r]));
  const cites = (a, ids) => (a.source_events ?? []).some((e) => ids.has(e));
  const matched = ruleAlerts.filter((a) => cites(a, subjectOf));
  out.also_fired = exp.alerts
    .filter((a) => a.rule_id !== t.rule_id && cites(a, tree))
    .map((a) => ({ alert_id: a.alert_id, rule_id: a.rule_id }));
  if (Array.isArray(t.also)) {
    const named = new Set(t.also);
    out.unnamed_rules = [...new Set(out.also_fired.map((a) => a.rule_id))].filter((id) => !named.has(id));
  }
  if (matched.length === 0) {
    if (subjects.length === 0) {
      let missing;
      if (expect.subject === "connection") {
        missing = `no connection of pid ${pid}'s processes to port ${expect.dst_port} in cges_events in the window`;
      } else if (expect.subject === "logon") {
        missing = `no logon of type ${expect.logon_type_id} in cges_events in the window`;
      } else if (launchedRow === null) {
        missing = `no Launch of pid ${pid} (${leafSuffix(t.launched.image)}) in cges_events in the window`;
      } else {
        missing = `the launched process is in cges_events, its child ${expect.image_suffix} is not`;
      }
      if (blocked) {
        out.verdict = "BLOCKED";
        out.reason = `Defender: ${defenderText(out.defender)}; ${missing}`;
      } else {
        out.verdict = "NOT_CAPTURED";
        out.reason = missing;
      }
      return out;
    }
    for (const s of subjects) {
      const bucket = Math.floor(chTimeMs(s.time) / 1000 / DEDUP_SECONDS);
      // A connection's actor: the process name of the Launch of its pid in the window.
      const actor = rows.find((r) => r.process_pid === s.process_pid)?.process_name;
      const same = dedupSubjectMatcher(s, actor);
      const earlier = exp.alerts.find((a) => {
        const k = parseDedupKey(a.dedup_key);
        if (k === null) return false;
        return k.ruleId === t.rule_id && same(k.processName) && k.bucket === bucket;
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
    if (blocked) {
      out.reason += `; Defender detected it after its Launch (${defenderText(out.defender)})`;
    }
    return out;
  }
  attach(out, matched, ctx);
  const alert = matched[0];
  const source = (alert.source_events ?? []).map((e) => subjectOf.get(e)).find(Boolean);
  const created = Date.parse(alert.created_at);
  if (source !== undefined && Number.isFinite(created)) {
    const delayMs = created - chTimeMs(source.time);
    out.delay_seconds = delayMs / 1000;
    out.delay_over_interval = delayMs / ctx.intervalMs;
  }
  if (ruleAlerts.length !== 1 || matched.length !== 1) {
    out.verdict = "NOT_ONE_ALERT";
    out.reason =
      `${ruleAlerts.length} alerts of the rule in the window, ${matched.length} citing the ` +
      "trigger's process: one expected";
  } else if (alert.severity_id !== rule.severity_id) {
    out.verdict = "WRONG_SEVERITY";
    out.reason = `severity ${alert.severity_id}; the rule's level ${rule.level} gives ${rule.severity_id}`;
  } else if (out.incidents.length === 0) {
    out.verdict = "FIRED_NO_INCIDENT";
    out.reason = "no incident in the export holds the alert";
  } else {
    out.verdict = "FIRED";
  }
  return out;
}

function ruleVerdict(results) {
  const primary = results.find((r) => r.primary);
  if (primary) return primary.verdict;
  return results.find((r) => r.verdict !== "FIRED")?.verdict ?? "FIRED";
}

/** A triggers run's report. `opts.rules` is the rule set, from rulesFrom. */
export function analyzeTriggers(record, exp, opts = {}) {
  const ctx = contextOf(exp, opts);
  const { errors, warnings } = findings(record, exp);
  const triggers = (record.triggers ?? []).map((t) => verifyTrigger(t, exp, ctx));
  const byRule = new Map();
  for (const r of triggers) {
    if (!byRule.has(r.rule_id)) byRule.set(r.rule_id, []);
    byRule.get(r.rule_id).push(r);
  }
  // The rules simulate.ps1 lists as not simulated, each with its reason (its $NotSimulated).
  const notSimulated = new Map(
    (record.not_simulated ?? []).map((n) => [n.rule_id, n.reason ?? null]),
  );
  const rules = [];
  for (const rule of opts.rules ?? []) {
    const results = byRule.get(rule.id) ?? [];
    let verdict = results.length === 0 ? "NOT_EXERCISED" : ruleVerdict(results);
    let reason = null;
    if (results.length === 0 && notSimulated.has(rule.id)) {
      verdict = "NOT_SIMULATED";
      reason = notSimulated.get(rule.id);
    }
    rules.push({
      rule_id: rule.id,
      severity_id: rule.severity_id,
      triggers: results.map((r) => `${r.trigger_id}:${r.verdict}`),
      verdict,
      reason,
    });
  }
  for (const [id, results] of byRule) {
    if (!ctx.ruleById.has(id)) {
      rules.push({
        rule_id: id,
        severity_id: null,
        triggers: results.map((r) => `${r.trigger_id}:${r.verdict}`),
        verdict: "NOT_IN_RULE_SET",
        reason: null,
      });
    }
  }
  // A rule simulate.ps1 cannot exercise is reported NOT_SIMULATED, with its reason, and does
  // not stand in the way of ALL FIRED, which then reads: every rule the simulator exercises.
  const ok =
    errors.length === 0 &&
    triggers.length > 0 &&
    triggers.every((r) => r.verdict === "FIRED") &&
    rules.every((r) => r.verdict === "FIRED" || r.verdict === "NOT_SIMULATED");
  return {
    mode: "triggers",
    run_id: record.run_id,
    agent_id: exp.meta?.agent_id ?? record.agent_id ?? null,
    hostname: exp.agent?.hostname ?? record.computer_name ?? null,
    detect_interval_ms: ctx.intervalMs,
    errors,
    warnings,
    triggers,
    rules,
    ok,
  };
}

/** The hour's report (P5.5, E14 step 1): each rule's alerts in the hour, with its source event. */
export function analyzeHour(record, exp, opts = {}) {
  const ctx = contextOf(exp, opts);
  const { errors, warnings } = findings(record, exp);
  const start = Math.floor(record.window.start_ms / 1000) * 1000;
  const end = record.window.end_ms;
  const minutes = (end - record.window.start_ms) / 60_000;
  if (end - record.window.start_ms < HOUR_MS) {
    errors.push(`the hour lasted ${minutes.toFixed(1)} minutes; P5.5's is 60`);
  }
  const inHour = (ms) => Number.isFinite(ms) && ms >= start && ms <= end;
  const byEvent = new Map(exp.events.map((r) => [r.event_id, r]));
  const rules = new Map();
  const ruleOf = (id) => {
    if (!rules.has(id)) rules.set(id, { rule_id: id, alerts: 0, incidents: new Set() });
    return rules.get(id);
  };
  for (const rule of opts.rules ?? []) ruleOf(rule.id);
  const alerts = exp.alerts
    .filter((a) => inHour(Date.parse(a.event_time)))
    .map((a) => {
      const entry = ruleOf(a.rule_id);
      entry.alerts += 1;
      for (const i of ctx.incidentsOf.get(a.alert_id) ?? []) entry.incidents.add(i.incident_id);
      const src = (a.source_events ?? []).map((id) => byEvent.get(id)).find(Boolean) ?? null;
      return {
        ...alertSummary(a, ctx),
        source_event:
          src === null
            ? null
            : {
                event_id: src.event_id,
                class_uid: src.class_uid,
                activity_id: src.activity_id,
                image: src.image_file_name ?? null,
                pid: src.process_pid ?? null,
                parent_pid: src.process_parent_pid ?? null,
                time: src.time,
              },
      };
    });
  const hourEvents = exp.events.filter((r) => inHour(chTimeMs(r.time)));
  const byClass = {};
  for (const r of hourEvents) byClass[String(r.class_uid)] = (byClass[String(r.class_uid)] ?? 0) + 1;
  return {
    mode: "hour",
    run_id: record.run_id,
    agent_id: exp.meta?.agent_id ?? record.agent_id ?? null,
    hostname: exp.agent?.hostname ?? record.computer_name ?? null,
    window: record.window,
    minutes,
    interactive_user_start: record.interactive_user_start ?? null,
    interactive_user_end: record.interactive_user_end ?? null,
    errors,
    warnings,
    events_in_hour: hourEvents.length,
    events_by_class: byClass,
    rules: [...rules.values()].map((r) => ({ ...r, incidents: r.incidents.size })),
    alerts,
    false_positives: alerts.length,
    ok: errors.length === 0,
  };
}

function header(kind, report) {
  return `E14 ${kind}, run ${report.run_id}, agent ${report.agent_id ?? "?"} (${report.hostname ?? "?"})`;
}

function seconds(ms) {
  return `${(ms / 1000).toFixed(1)} s`;
}

export function formatTriggers(report) {
  const lines = [header("triggers", report)];
  for (const e of report.errors) lines.push(`error: ${e}`);
  for (const w of report.warnings) lines.push(`warning: ${w}`);
  for (const t of report.triggers) {
    lines.push(`${t.trigger_id.padEnd(42)} ${t.verdict}`);
    const alert = t.alerts[0];
    const severity =
      alert === undefined
        ? `the rule's severity ${t.expected_severity_id ?? "?"}`
        : `severity ${alert.severity_id} (the rule's ${t.expected_severity_id ?? "?"})`;
    lines.push(
      `  ${t.rule_id}: ${t.rule_alerts_in_window} alert(s) of the rule in the window, ` +
        `alert ${t.alerts.map((a) => a.alert_id).join(",") || "-"}, ${severity}`,
    );
    if (t.delay_seconds !== null) {
      lines.push(
        `  delay ${t.delay_seconds.toFixed(1)} s from the Launch to created_at, ` +
          `${t.delay_over_interval.toFixed(1)} detection intervals of ${seconds(report.detect_interval_ms)}`,
      );
    }
    for (const i of t.incidents) lines.push(`  incident ${i.incident_id} ${i.role}, severity ${i.severity_id}`);
    const others = t.other_rules_in_window.map((a) => `${a.rule_id} ${a.alert_id}`).join(", ");
    lines.push(`  other rules' alerts in the window: ${others || "none"}`);
    if (t.also_fired.length > 0) {
      lines.push(`  of them on its own processes: ${t.also_fired.map((a) => a.rule_id).join(", ")}`);
    }
    if (t.unnamed_rules.length > 0) {
      lines.push(`  not named by the trigger: ${t.unnamed_rules.join(", ")}`);
    }
    lines.push(`  Defender: ${t.defender.length === 0 ? "none" : defenderText(t.defender)}`);
    if (t.reason) lines.push(`  ${t.reason}`);
    for (const p of t.playbook_executions) {
      lines.push(`  playbook ${p.playbook_id} ${p.status}: ${p.steps.join(", ")}`);
    }
  }
  const fired = report.rules.filter((r) => r.verdict === "FIRED").length;
  const notSimulated = report.rules.filter((r) => r.verdict === "NOT_SIMULATED").length;
  lines.push(
    `rules: ${fired} of ${report.rules.length} fired, ${notSimulated} not simulated`,
  );
  for (const r of report.rules.filter((x) => x.verdict !== "FIRED")) {
    lines.push(`  ${r.rule_id}: ${r.verdict}${r.reason ? `: ${r.reason}` : ""}`);
  }
  const paths = new Set(report.triggers.flatMap((t) => t.incidents.map((i) => i.dashboard_path)));
  if (paths.size > 0) lines.push(`dashboard: ${[...paths].join(" ")}`);
  const tail = notSimulated > 0 ? ` (${notSimulated} rules not simulated, listed above)` : "";
  lines.push(report.ok ? `verdict: ALL FIRED${tail}` : "verdict: NOT ALL FIRED");
  return lines.join("\n");
}

export function formatHour(report) {
  const lines = [
    header("hour", report),
    `window: ${report.window.start_utc} to ${report.window.end_utc} (${report.minutes.toFixed(1)} min); ` +
      `interactive user ${report.interactive_user_start ?? "?"}, then ${report.interactive_user_end ?? "?"}`,
  ];
  for (const e of report.errors) lines.push(`error: ${e}`);
  for (const w of report.warnings) lines.push(`warning: ${w}`);
  const classes = Object.entries(report.events_by_class)
    .map(([k, v]) => `class ${k}: ${v}`)
    .join(", ");
  lines.push(`events in the hour: ${report.events_in_hour}${classes ? ` (${classes})` : ""}`);
  for (const r of report.rules) {
    lines.push(`${r.rule_id.padEnd(36)} alerts ${r.alerts}, incidents ${r.incidents}`);
  }
  for (const a of report.alerts) {
    const s = a.source_event;
    const source =
      s === null
        ? "source event not in the export"
        : `source ${s.event_id} class ${s.class_uid} ${s.image ?? ""} pid ${s.pid ?? "?"}`;
    lines.push(`  ${a.event_time} ${a.rule_id} ${a.alert_id} ${source}`);
  }
  lines.push(`false positives: ${report.false_positives} (every alert of the hour, E14 step 1)`);
  lines.push(report.ok ? "verdict: READ" : "verdict: NOT READ");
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
      "usage: node verify.mjs --record <triggers.json|hour.json> --export <dir> " +
        "--rules-dir <rules/windows> [--skew-ms <ms>] [--detect-interval-ms <ms>] " +
        "[--out <report.json>]",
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
    if (record.mode !== "triggers" && record.mode !== "hour") {
      throw new InputError(`${args.record} is a record of mode ${record.mode}`);
    }
    if (!Number.isFinite(record.window?.start_ms) || !Number.isFinite(record.window?.end_ms)) {
      throw new InputError(`${args.record} has no window: the run did not start or did not end`);
    }
    const exp = loadExport(args.exportDir);
    const names = readdirSync(args.rulesDir)
      .filter((n) => /\.ya?ml$/.test(n))
      .sort();
    const rules = rulesFrom(names.map((n) => readFileSync(join(args.rulesDir, n), "utf8")));
    if (rules.length === 0) throw new InputError(`${args.rulesDir} holds no rule`);
    const opts = { skewMs: args.skewMs, detectIntervalMs: args.detectIntervalMs, rules };
    const hour = record.mode === "hour";
    const report = hour ? analyzeHour(record, exp, opts) : analyzeTriggers(record, exp, opts);
    console.log(hour ? formatHour(report) : formatTriggers(report));
    if (args.out !== null) writeFileSync(args.out, `${JSON.stringify(report, null, 2)}\n`);
    return report.ok ? 0 : 1;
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
