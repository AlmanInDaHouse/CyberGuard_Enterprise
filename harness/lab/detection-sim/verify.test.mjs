// E14's comparison, tested on synthetic records and exports, and simulate.ps1's trigger table and
// constants checked against rules/windows/ and the plan's P5: every rule has its trigger, every
// trigger names a rule, the triggers run 30 s apart after 300 quiet seconds. And SPEC-040's
// cmdrule_ac_012, the triggers of the rules over the command line, against the 69 rules with the
// evaluator services/ingest builds: when it is not built, that part fails saying what to run, and
// the rest runs without it. No workflow runs this file.
// Run from the repository's root: node --test harness/lab/detection-sim/verify.test.mjs
import assert from "node:assert/strict";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, describe, test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  analyzeHour,
  analyzeTriggers,
  chTimeMs,
  formatHour,
  formatTriggers,
  main,
  parseArgs,
  parseDedupKey,
  parseJsonLines,
  rulesFrom,
} from "./verify.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const RULES = join(HERE, "..", "..", "..", "rules", "windows");
const B = String.fromCharCode(92);
const AGENT = "0193e000-0000-7000-8000-000000000001";
const T0 = Date.UTC(2026, 11, 19, 10, 0, 0);

/** A ClickHouse DateTime64(9) as JSONEachRow prints it. */
function ch(ms) {
  return `${new Date(ms).toISOString().replace("T", " ").replace("Z", "")}000000`;
}
/** A timestamptz as json_build_object prints it with TimeZone UTC. */
function pg(ms, wholeSeconds = true) {
  const t = wholeSeconds ? Math.floor(ms / 1000) * 1000 : ms;
  return new Date(t).toISOString().replace("Z", "+00:00");
}
function path(...parts) {
  return parts.join(B);
}
function launch(eventId, pid, parentPid, image, ms) {
  return {
    event_id: eventId,
    class_uid: 1007,
    activity_id: 1,
    process_pid: pid,
    process_parent_pid: parentPid,
    process_name: image.split(B).pop(),
    image_file_name: image,
    time: ch(ms),
  };
}
function alert(id, ruleId, eventId, ms, processName, extra = {}) {
  return {
    kind: "alert",
    alert_id: id,
    rule_id: ruleId,
    title: ruleId,
    severity_id: SEVERITY[ruleId] ?? 4,
    final_score: 0.8,
    status: "new",
    cg_detection_source: "rule",
    event_time: pg(ms),
    created_at: pg(ms + 7000, false),
    source_events: [eventId],
    dedup_key: `${AGENT}::${ruleId}::${processName}::${Math.floor(ms / 1000 / 300)}`,
    ...extra,
  };
}
function trigger(id, ruleId, kind, pid, image, startMs, expect, extra = {}) {
  return {
    trigger_id: id,
    rule_id: ruleId,
    primary: `rule.${id}` === ruleId,
    kind,
    status: "launched",
    error: null,
    start_ms: startMs,
    end_ms: startMs + 800,
    launched: { pid, image, arguments: "", exit_code: 0, timed_out: false },
    expect,
    children: [],
    connections: [],
    logons: [],
    defender: [],
    ...extra,
  };
}

const SEVERITY = {
  "rule.credential_theft_tool": 5,
  "rule.office_spawns_script_host": 4,
  "rule.office_spawns_lolbin": 4,
  "rule.psexec_like_service": 3,
  "rule.system_binary_masquerading": 4,
  "rule.deceptive_executable_name": 4,
  "rule.exec_from_startup_folder": 3,
  "rule.exec_from_suspicious_folder": 3,
};
const RULE_SET = Object.entries(SEVERITY).map(([id, severity_id]) => ({
  id,
  level: severity_id === 5 ? "critical" : severity_id === 4 ? "high" : "medium",
  severity_id,
}));
const LAB = path("C:", "cg-lab", "cg-lab-sim-e14-20261219T100000Z");
const SYS = path("C:", "Windows", "System32");
const DEFENDER = {
  threat_name: "HackTool:Win32/Mimikatz",
  threat_id: "2147",
  initial_detection_utc: "2026-12-19T10:05:01.000Z",
  action_success: true,
  resources: [`file:_${path(LAB, "deceptive_executable_name", "cg-lab-invoice.pdf.exe")}`],
};

function fixture() {
  const record = {
    schema: "cg-lab-e14/2",
    mode: "triggers",
    run_id: "e14-20261219T100000Z",
    computer_name: "V-11",
    agent_id: AGENT,
    window: { start_ms: T0, end_ms: T0 + 600_000, start_utc: "s", end_utc: "e" },
    defender: { error: null, unassigned: [] },
    triggers: [
      trigger(
        "credential_theft_tool",
        "rule.credential_theft_tool",
        "direct",
        100,
        path(LAB, "credential_theft_tool", "mimikatz.exe"),
        T0 + 1000,
        { subject: "self", image_suffix: `${B}mimikatz.exe`, parent_image_suffix: null },
      ),
      trigger(
        "office_spawns_script_host",
        "rule.office_spawns_script_host",
        "chain",
        200,
        path(LAB, "office_spawns_script_host", "winword.exe"),
        T0 + 31_000,
        {
          subject: "child",
          image_suffix: `${B}powershell.exe`,
          parent_image_suffix: `${B}winword.exe`,
        },
      ),
      trigger(
        "office_spawns_lolbin",
        "rule.office_spawns_lolbin",
        "chain",
        300,
        path(LAB, "office_spawns_lolbin", "excel.exe"),
        T0 + 61_000,
        { subject: "child", image_suffix: `${B}curl.exe`, parent_image_suffix: `${B}excel.exe` },
      ),
      trigger(
        "psexec_like_service",
        "rule.psexec_like_service",
        "direct",
        400,
        path(LAB, "psexec_like_service", "PSEXESVC.exe"),
        T0 + 91_000,
        { subject: "self", image_suffix: `${B}PSEXESVC.exe`, parent_image_suffix: null },
      ),
      trigger(
        "system_binary_masquerading",
        "rule.system_binary_masquerading",
        "direct",
        500,
        path(LAB, "system_binary_masquerading", "svchost.exe"),
        T0 + 121_000,
        { subject: "self", image_suffix: `${B}svchost.exe`, parent_image_suffix: null },
      ),
      {
        trigger_id: "deceptive_executable_name",
        rule_id: "rule.deceptive_executable_name",
        primary: true,
        kind: "direct",
        status: "failed",
        error: "the copy was blocked",
        defender: [DEFENDER],
      },
      {
        trigger_id: "exec_from_suspicious_folder",
        rule_id: "rule.exec_from_suspicious_folder",
        primary: true,
        kind: "direct",
        status: "failed",
        error: "access denied",
        defender: [],
      },
    ],
  };
  const events = [
    launch("e1", 100, 50, path(LAB, "credential_theft_tool", "mimikatz.exe"), T0 + 1100),
    launch("e2", 200, 50, path(LAB, "office_spawns_script_host", "winword.exe"), T0 + 31_100),
    launch("e3", 201, 200, path(SYS, "WindowsPowerShell", "v1.0", "powershell.exe"), T0 + 31_200),
    launch("e4", 300, 50, path(LAB, "office_spawns_lolbin", "excel.exe"), T0 + 61_100),
    launch("e5", 400, 50, path(LAB, "psexec_like_service", "PSEXESVC.exe"), T0 + 91_100),
    launch("e6", 500, 50, path(LAB, "system_binary_masquerading", "svchost.exe"), T0 + 121_100),
    launch("e9", 900, 4, path(SYS, "RemComSvc.exe"), T0 + 91_300),
    { event_id: "n1", class_uid: 4001, activity_id: 1, process_pid: 4, time: ch(T0 + 5000) },
  ];
  const bucketStart = Math.floor((T0 + 121_100) / 300_000) * 300_000;
  const detections = [
    { kind: "agent", agent_id: AGENT, hostname: "V-11", revoked_at: null },
    alert("a1", "rule.credential_theft_tool", "e1", T0 + 1100, "mimikatz.exe", {
      incident_ids: ["i1"],
      opened_incident: true,
    }),
    alert("a3", "rule.system_binary_masquerading", "e2", T0 + 31_100, "winword.exe"),
    alert("a2", "rule.office_spawns_script_host", "e3", T0 + 31_200, "powershell.exe"),
    alert("a4", "rule.psexec_like_service", "e9", T0 + 91_300, "RemComSvc.exe"),
    alert("a5", "rule.system_binary_masquerading", "e0", bucketStart + 5000, "svchost.exe"),
    {
      kind: "incident",
      incident_id: "i1",
      title: "credential-access",
      status: "open",
      severity_id: 5,
      alert_ids: ["a1"],
      created_at: pg(T0 + 9000),
    },
    {
      kind: "incident",
      incident_id: "i2",
      title: "execution",
      status: "open",
      severity_id: 4,
      alert_ids: ["a3", "a2"],
      created_at: pg(T0 + 39_000),
    },
    {
      kind: "playbook_execution",
      incident_id: "i1",
      playbook_id: "pb_high_severity_containment",
      status: "completed",
      steps: [
        { step_id: "isolate", outcome: "would_do" },
        { step_id: "notify", outcome: "skipped" },
      ],
    },
  ];
  const meta = {
    agent_id: AGENT,
    from_ms: T0 - 300_000,
    to_ms: T0 + 900_000,
    read_at_ms: T0 + 900_000,
  };
  return { record, events, detections, meta };
}

function expOf(f) {
  const e = {
    meta: f.meta,
    agent: null,
    alerts: [],
    incidents: [],
    executions: [],
    events: f.events,
    launches: f.events.filter((r) => r.class_uid === 1007 && r.activity_id === 1),
  };
  for (const r of f.detections) {
    if (r.kind === "agent") e.agent = r;
    if (r.kind === "alert") e.alerts.push(r);
    if (r.kind === "incident") e.incidents.push(r);
    if (r.kind === "playbook_execution") e.executions.push(r);
  }
  return e;
}

describe("parsing", () => {
  test("parseArgs takes the record, the export, the rules and the options, and refuses the rest", () => {
    const a = parseArgs([
      "--record",
      "r.json",
      "--export",
      "d",
      "--rules-dir",
      "rules",
      "--skew-ms",
      "500",
      "--detect-interval-ms",
      "2500",
    ]);
    assert.equal(a.record, "r.json");
    assert.equal(a.exportDir, "d");
    assert.equal(a.rulesDir, "rules");
    assert.equal(a.skewMs, 500);
    assert.equal(a.detectIntervalMs, 2500);
    assert.equal(parseArgs(["--record", "r", "--export", "d", "--rules-dir", "x"]).detectIntervalMs, 5000);
    assert.throws(() => parseArgs(["--record", "r.json", "--export", "d"]), /required/);
    assert.throws(
      () => parseArgs(["--record", "r", "--export", "d", "--rules-dir", "x", "--skew-ms", "-1"]),
      /skew/,
    );
    assert.throws(() => parseArgs(["--bogus"]), /unknown/);
  });

  test("chTimeMs reads ClickHouse's DateTime64 to the millisecond", () => {
    assert.equal(chTimeMs("2026-12-19 10:00:05.123456789"), Date.UTC(2026, 11, 19, 10, 0, 5, 123));
    assert.equal(chTimeMs("2026-12-19 10:00:05"), Date.UTC(2026, 11, 19, 10, 0, 5));
    assert.ok(Number.isNaN(chTimeMs("19/12/2026")));
  });

  test("parseJsonLines skips blank lines and names a bad one", () => {
    assert.deepEqual(parseJsonLines('{"a":1}\n\n{"a":2}\n', "x"), [{ a: 1 }, { a: 2 }]);
    assert.throws(() => parseJsonLines('{"a":1}\nnot json\n', "x.jsonl"), /x\.jsonl:2/);
  });

  test("parseDedupKey splits ingest's dedup key", () => {
    assert.deepEqual(parseDedupKey(`${AGENT}::rule.x::svchost.exe::5883200`), {
      agentId: AGENT,
      ruleId: "rule.x",
      processName: "svchost.exe",
      bucket: 5883200,
    });
    assert.equal(parseDedupKey("a::b"), null);
  });

  test("rulesFrom reads each rule's id and the severity its level gives", () => {
    const rules = rulesFrom(["title: a\nid: rule.a\nlevel: critical\n", "id: rule.b\nlevel: medium\n", "x: 1\n"]);
    assert.deepEqual(rules, [
      { id: "rule.a", level: "critical", severity_id: 5 },
      { id: "rule.b", level: "medium", severity_id: 3 },
    ]);
  });
});

describe("a triggers run", () => {
  const f = fixture();
  const report = analyzeTriggers(f.record, expOf(f), {
    rules: [...RULE_SET, { id: "rule.staged_payload_execution", level: "high", severity_id: 4 }],
  });
  const by = (id) => report.triggers.find((t) => t.trigger_id === id);

  test("a direct trigger fires on its own Launch: one alert, the rule's severity, the incident it opened", () => {
    const t = by("credential_theft_tool");
    assert.equal(t.verdict, "FIRED");
    assert.equal(t.rule_alerts_in_window, 1);
    assert.deepEqual(
      t.alerts.map((a) => [a.alert_id, a.severity_id, a.opened_incident]),
      [["a1", 5, true]],
    );
    assert.deepEqual(
      t.incidents.map((i) => [i.incident_id, i.role, i.dashboard_path]),
      [["i1", "opened", "/incidents/i1"]],
    );
    assert.deepEqual(t.playbook_executions[0].steps, ["isolate:would_do", "notify:skipped"]);
    assert.deepEqual(t.other_rules_in_window, []);
  });

  test("the delay runs from the trigger's Launch to created_at, against the detection interval", () => {
    const t = by("credential_theft_tool");
    assert.equal(t.delay_seconds, 7);
    assert.equal(t.delay_over_interval, 7000 / 5000);
    assert.match(
      formatTriggers(report),
      /delay 7\.0 s from the Launch to created_at, 1\.4 detection intervals of 5\.0 s/,
    );
  });

  test("a chain trigger fires on its child; its incident was joined; the other rule on its parent is listed", () => {
    const t = by("office_spawns_script_host");
    assert.equal(t.verdict, "FIRED");
    assert.deepEqual(
      t.alerts.map((a) => a.alert_id),
      ["a2"],
    );
    assert.deepEqual(
      t.incidents.map((i) => [i.incident_id, i.role]),
      [["i2", "joined"]],
    );
    assert.deepEqual(
      t.other_rules_in_window.map((a) => [a.rule_id, a.alert_id]),
      [["rule.system_binary_masquerading", "a3"]],
    );
    assert.deepEqual(t.also_fired, [{ alert_id: "a3", rule_id: "rule.system_binary_masquerading" }]);
    assert.match(formatTriggers(report), /incident i2 joined/);
    assert.match(formatTriggers(report), /other rules' alerts in the window: rule\.system_binary_masquerading a3/);
  });

  test("a chain whose child is not in cges_events is NOT_CAPTURED", () => {
    const t = by("office_spawns_lolbin");
    assert.equal(t.verdict, "NOT_CAPTURED");
    assert.match(t.reason, /child/);
  });

  test("an alert of the rule on another process does not count", () => {
    const t = by("psexec_like_service");
    assert.equal(t.verdict, "NOT_FIRED");
    assert.equal(t.rule_alerts_in_window, 1);
  });

  test("a captured process whose bucket already has the rule's alert is DEDUPLICATED", () => {
    const t = by("system_binary_masquerading");
    assert.equal(t.verdict, "DEDUPLICATED");
    assert.deepEqual(
      t.alerts.map((a) => a.alert_id),
      ["a5"],
    );
  });

  test("a trigger Defender detected and simulate.ps1 could not run is BLOCKED, not a finding", () => {
    const t = by("deceptive_executable_name");
    assert.equal(t.verdict, "BLOCKED");
    assert.match(t.reason, /HackTool:Win32\/Mimikatz/);
    assert.match(t.reason, /the copy was blocked/);
    assert.equal(report.rules.find((r) => r.rule_id === "rule.deceptive_executable_name").verdict, "BLOCKED");
    assert.match(formatTriggers(report), /Defender: HackTool:Win32\/Mimikatz/);
  });

  test("a trigger not run, with no Defender detection, is NOT_TRIGGERED with its error", () => {
    const t = by("exec_from_suspicious_folder");
    assert.equal(t.verdict, "NOT_TRIGGERED");
    assert.equal(t.reason, "access denied");
  });

  test("a launched trigger whose Launch is missing and which Defender detected is BLOCKED", () => {
    const g = fixture();
    g.record.triggers = [g.record.triggers[2]];
    g.record.triggers[0].defender = [DEFENDER];
    const r = analyzeTriggers(g.record, expOf(g), { rules: RULE_SET });
    assert.equal(r.triggers[0].verdict, "BLOCKED");
    assert.match(r.triggers[0].reason, /child/);
  });

  test("a rule of the set with no trigger is NOT_EXERCISED, and the run is not ok", () => {
    const r = report.rules.find((x) => x.rule_id === "rule.staged_payload_execution");
    assert.equal(r.verdict, "NOT_EXERCISED");
    assert.equal(report.ok, false);
    assert.match(formatTriggers(report), /NOT ALL FIRED/);
  });

  test("a rule the record lists as not simulated is NOT_SIMULATED with its reason, and does not block ALL FIRED", () => {
    const g = fixture();
    g.record.triggers = g.record.triggers.slice(0, 2);
    g.record.not_simulated = [
      { rule_id: "rule.internal_host_sweep", reason: "needs 25 private addresses" },
      { rule_id: "rule.not_in_the_set", reason: "ignored: not a rule of the set" },
    ];
    const rules = [...RULE_SET.slice(0, 2), { id: "rule.internal_host_sweep", level: "medium", severity_id: 3 }];
    const r = analyzeTriggers(g.record, expOf(g), { rules });
    const sweep = r.rules.find((x) => x.rule_id === "rule.internal_host_sweep");
    assert.equal(sweep.verdict, "NOT_SIMULATED");
    assert.equal(sweep.reason, "needs 25 private addresses");
    assert.equal(r.rules.some((x) => x.rule_id === "rule.not_in_the_set"), false);
    assert.equal(r.ok, true);
    const text = formatTriggers(r);
    assert.match(text, /rules: 2 of 3 fired, 1 not simulated/);
    assert.match(text, /rule\.internal_host_sweep: NOT_SIMULATED: needs 25 private addresses/);
    assert.match(text, /verdict: ALL FIRED \(1 rules not simulated, listed above\)/);
  });

  test("a rule not simulated does not hide another rule NOT_EXERCISED", () => {
    const g = fixture();
    g.record.triggers = g.record.triggers.slice(0, 2);
    g.record.not_simulated = [{ rule_id: "rule.internal_host_sweep", reason: "r" }];
    const rules = [...RULE_SET.slice(0, 3), { id: "rule.internal_host_sweep", level: "medium", severity_id: 3 }];
    const r = analyzeTriggers(g.record, expOf(g), { rules });
    assert.equal(r.rules.find((x) => x.rule_id === "rule.office_spawns_lolbin").verdict, "NOT_EXERCISED");
    assert.equal(r.ok, false);
  });

  test("two alerts of the rule in the window are NOT_ONE_ALERT", () => {
    const g = fixture();
    g.record.triggers = [g.record.triggers[0]];
    g.detections.push(alert("a1b", "rule.credential_theft_tool", "e1", T0 + 1100, "mimikatz.exe", {
      dedup_key: "other",
    }));
    const r = analyzeTriggers(g.record, expOf(g), { rules: [RULE_SET[0]] });
    assert.equal(r.triggers[0].verdict, "NOT_ONE_ALERT");
    assert.equal(r.triggers[0].rule_alerts_in_window, 2);
    assert.equal(r.ok, false);
  });

  test("an alert with another severity than the rule's level gives is WRONG_SEVERITY", () => {
    const g = fixture();
    g.record.triggers = [g.record.triggers[0]];
    g.detections[1].severity_id = 4;
    const r = analyzeTriggers(g.record, expOf(g), { rules: [RULE_SET[0]] });
    assert.equal(r.triggers[0].verdict, "WRONG_SEVERITY");
    assert.equal(r.ok, false);
  });

  test("an alert no incident holds is FIRED_NO_INCIDENT", () => {
    const g = fixture();
    g.record.triggers = [g.record.triggers[0]];
    g.detections = g.detections.filter((d) => d.incident_id !== "i1");
    g.detections[1].incident_ids = [];
    g.detections[1].opened_incident = false;
    const r = analyzeTriggers(g.record, expOf(g), { rules: [RULE_SET[0]] });
    assert.equal(r.triggers[0].verdict, "FIRED_NO_INCIDENT");
  });

  test("every trigger fired, every rule exercised, the export read in time: ok", () => {
    const g = fixture();
    g.record.triggers = g.record.triggers.slice(0, 2);
    const r = analyzeTriggers(g.record, expOf(g), { rules: RULE_SET.slice(0, 2) });
    assert.equal(r.ok, true);
    assert.deepEqual(r.errors, []);
    assert.match(formatTriggers(r), /verdict: ALL FIRED/);
  });

  test("an export read sooner than 120 s after the run's end is refused, even when all fired", () => {
    const g = fixture();
    g.record.triggers = g.record.triggers.slice(0, 2);
    g.meta.read_at_ms = g.record.window.end_ms + 30_000;
    const r = analyzeTriggers(g.record, expOf(g), { rules: RULE_SET.slice(0, 2) });
    assert.ok(r.errors.some((e) => /read 30 s after/.test(e)));
    assert.equal(r.ok, false);
    assert.match(formatTriggers(r), /error: the export was read 30 s/);
  });

  test("an export of another host or agent, or one whose window falls short, is refused", () => {
    const g = fixture();
    g.record.triggers = g.record.triggers.slice(0, 1);
    g.detections[0].hostname = "V-10";
    g.meta.agent_id = "0193e000-0000-7000-8000-000000000002";
    g.meta.to_ms = g.record.window.end_ms - 1;
    const r = analyzeTriggers(g.record, expOf(g), { rules: RULE_SET.slice(0, 1) });
    assert.ok(r.errors.some((e) => /reports host V-10/.test(e)));
    assert.ok(r.errors.some((e) => /is not the export's/.test(e)));
    assert.ok(r.errors.some((e) => /does not cover/.test(e)));
    assert.equal(r.ok, false);
  });

  test("a host named in full matches the record's computer name", () => {
    const g = fixture();
    g.record.triggers = g.record.triggers.slice(0, 1);
    g.detections[0].hostname = "v-11.cglab.internal";
    const r = analyzeTriggers(g.record, expOf(g), { rules: RULE_SET.slice(0, 1) });
    assert.deepEqual(r.errors, []);
  });

  test("a PE record (the lab of 2026-12-20) is read against PE's agent, and its warnings name PE", () => {
    const g = fixture();
    g.record.triggers = g.record.triggers.slice(0, 2);
    g.record.role = "PE";
    g.record.computer_name = "CGLAB-H2";
    g.record.defender = { error: "Get-MpThreatDetection failed", unassigned: [] };
    g.detections[0].hostname = "cglab-h2";
    const r = analyzeTriggers(g.record, expOf(g), { rules: RULE_SET.slice(0, 2) });
    assert.deepEqual(r.errors, []);
    assert.equal(r.ok, true);
    assert.equal(r.hostname, "cglab-h2");
    const warning = "Defender's detections could not be read on CGLAB-H2: Get-MpThreatDetection failed";
    assert.ok(r.warnings.some((w) => w === warning));
    assert.ok(r.warnings.every((w) => !/V-11/.test(w)));
    assert.match(formatTriggers(r), /\(cglab-h2\)/);
    g.detections[0].hostname = "V-11";
    const other = analyzeTriggers(g.record, expOf(g), { rules: RULE_SET.slice(0, 2) });
    assert.ok(other.errors.some((e) => /reports host V-11, the record's is CGLAB-H2/.test(e)));
    assert.equal(other.ok, false);
  });
});

describe("a connection's and a logon's trigger", () => {
  const CURL = path(SYS, "curl.exe");
  const PWSH = path(SYS, "WindowsPowerShell", "v1.0", "powershell.exe");
  const ADMIN = "rule.remote_admin_port_from_unexpected_process";
  const NEWCRED = "rule.new_credentials_logon";
  const rules = [
    { id: ADMIN, level: "low", severity_id: 2 },
    { id: NEWCRED, level: "medium", severity_id: 3 },
  ];
  function netFixture() {
    const f = fixture();
    f.record.triggers = [
      trigger("remote_admin_port_from_unexpected_process", ADMIN, "run", 600, CURL, T0 + 1000, {
        subject: "connection",
        image_suffix: `${B}curl.exe`,
        parent_image_suffix: null,
        dst_port: 445,
        logon_type_id: null,
        status_id: null,
      }),
      trigger("new_credentials_logon", NEWCRED, "run", 700, PWSH, T0 + 31_000, {
        subject: "logon",
        image_suffix: `${B}powershell.exe`,
        parent_image_suffix: null,
        dst_port: null,
        logon_type_id: 9,
        status_id: 1,
      }),
    ];
    f.events = [
      launch("p1", 600, 50, CURL, T0 + 1100),
      { event_id: "c0", class_uid: 4001, activity_id: 1, process_pid: 600, dst_port: 53, net_direction: "outbound", time: ch(T0 + 1150) },
      { event_id: "c1", class_uid: 4001, activity_id: 1, process_pid: 600, dst_port: 445, net_direction: "outbound", time: ch(T0 + 1200) },
      { event_id: "c2", class_uid: 4001, activity_id: 1, process_pid: 4, dst_port: 445, net_direction: "outbound", time: ch(T0 + 1300) },
      launch("p2", 700, 50, PWSH, T0 + 31_100),
      { event_id: "l0", class_uid: 3002, activity_id: 1, process_pid: 0, logon_type_id: 3, status_id: 1, time: ch(T0 + 31_200) },
      { event_id: "l1", class_uid: 3002, activity_id: 1, process_pid: 0, logon_type_id: 9, status_id: 1, time: ch(T0 + 31_400) },
    ];
    const net = (id, eventId, ms) =>
      alert(id, ADMIN, eventId, ms, "", {
        severity_id: 2,
        dedup_key: `${AGENT}::${ADMIN}::net/outbound/445/curl.exe::${Math.floor(ms / 1000 / 300)}`,
        incident_ids: ["k1"],
      });
    const logon = (id, eventId, ms) =>
      alert(id, NEWCRED, eventId, ms, "", {
        severity_id: 3,
        dedup_key: `${AGENT}::${NEWCRED}::logon/9/1::${Math.floor(ms / 1000 / 300)}`,
        incident_ids: ["k2"],
      });
    f.detections = [
      f.detections[0],
      net("n1", "c1", T0 + 1200),
      logon("g1", "l1", T0 + 31_400),
      { kind: "incident", incident_id: "k1", severity_id: 2, alert_ids: ["n1"], created_at: pg(T0 + 9000) },
      { kind: "incident", incident_id: "k2", severity_id: 3, alert_ids: ["g1"], created_at: pg(T0 + 39_000) },
    ];
    return { f, net, logon };
  }

  test("an alert citing the connection of the run's process to its port is FIRED", () => {
    const { f } = netFixture();
    const r = analyzeTriggers(f.record, expOf(f), { rules });
    const t = r.triggers.find((x) => x.trigger_id === "remote_admin_port_from_unexpected_process");
    assert.equal(t.verdict, "FIRED");
    assert.deepEqual(t.captured.subjects.map((s) => s.event_id), ["c1"]);
    assert.equal(t.delay_seconds, 7);
  });

  test("an alert citing a logon of its type and status in the window is FIRED", () => {
    const { f } = netFixture();
    const r = analyzeTriggers(f.record, expOf(f), { rules });
    const t = r.triggers.find((x) => x.trigger_id === "new_credentials_logon");
    assert.equal(t.verdict, "FIRED");
    assert.deepEqual(t.captured.subjects.map((s) => s.event_id), ["l1"]);
    assert.equal(r.ok, true);
  });

  test("an alert on another process's connection does not count; no connection is NOT_CAPTURED", () => {
    const { f, net } = netFixture();
    f.detections[1] = net("n1", "c2", T0 + 1300);
    f.detections[1].dedup_key = f.detections[1].dedup_key.replace("/curl.exe::", "/::");
    let r = analyzeTriggers(f.record, expOf(f), { rules });
    assert.equal(r.triggers[0].verdict, "NOT_FIRED");
    f.events = f.events.filter((e) => e.event_id !== "c1");
    r = analyzeTriggers(f.record, expOf(f), { rules });
    assert.equal(r.triggers[0].verdict, "NOT_CAPTURED");
    assert.match(r.triggers[0].reason, /no connection of pid 600's processes to port 445/);
  });

  test("on PE a connection to PE's own hotspot address is FIRED; no listener is NOT_CAPTURED", () => {
    // The lab of 2026-12-20: e14AdminPortPeer is PE's own address, where PE's Server service
    // answers on 445. The comparison reads the connection by pid and port, whatever its peer.
    const { f } = netFixture();
    f.record.role = "PE";
    f.record.computer_name = "CGLAB-H2";
    f.detections[0].hostname = "cglab-h2";
    const own = "192.168.43.20";
    f.record.triggers[0].connections = [{ protocol: "tcp", destination: own, port: 445, pid: 600 }];
    let r = analyzeTriggers(f.record, expOf(f), { rules });
    assert.deepEqual(r.errors, []);
    assert.equal(r.triggers[0].verdict, "FIRED");
    assert.deepEqual(r.triggers[0].captured.subjects.map((s) => s.event_id), ["c1"]);
    // PE's Server service disabled: curl's connection is refused (exit code 7), no 4001 event.
    f.record.triggers[0].launched.exit_code = 7;
    f.events = f.events.filter((e) => e.event_id !== "c1");
    f.detections = f.detections.filter((d) => d.alert_id !== "n1");
    r = analyzeTriggers(f.record, expOf(f), { rules });
    assert.equal(r.triggers[0].verdict, "NOT_CAPTURED");
    assert.match(r.triggers[0].reason, /no connection of pid 600's processes to port 445/);
  });

  test("no logon of the type in the window is NOT_CAPTURED; an earlier alert of its key is DEDUPLICATED", () => {
    const { f, logon } = netFixture();
    const g = netFixture().f;
    g.events = g.events.filter((e) => e.event_id !== "l1");
    let r = analyzeTriggers(g.record, expOf(g), { rules });
    assert.equal(r.triggers[1].verdict, "NOT_CAPTURED");
    assert.match(r.triggers[1].reason, /no logon of type 9/);
    const bucketStart = Math.floor((T0 + 31_400) / 300_000) * 300_000;
    f.detections[2] = logon("g0", "l-earlier", bucketStart + 1000);
    r = analyzeTriggers(f.record, expOf(f), { rules });
    assert.equal(r.triggers[1].verdict, "DEDUPLICATED");
    assert.deepEqual(r.triggers[1].alerts.map((a) => a.alert_id), ["g0"]);
  });
});

describe("the hour", () => {
  const record = {
    schema: "cg-lab-e14/2",
    mode: "hour",
    run_id: "e14-20261219T090000Z",
    computer_name: "V-11",
    agent_id: AGENT,
    interactive_user_start: `CGLAB${B}user1`,
    interactive_user_end: `CGLAB${B}user1`,
    window: { start_ms: T0, end_ms: T0 + 3_600_000, start_utc: "s", end_utc: "e" },
  };
  const events = [
    launch("b1", 700, 60, path(SYS, "cmd.exe"), T0 + 10_100),
    launch("b2", 701, 700, path("C:", "Users", "Public", "x.exe"), T0 + 500_000),
    { event_id: "b3", class_uid: 3002, activity_id: 1, process_pid: 0, time: ch(T0 + 900_000) },
    launch("b4", 999, 4, path(SYS, "y.exe"), T0 + 7_200_000),
  ];
  const exp = {
    meta: { agent_id: AGENT, from_ms: T0 - 300_000, to_ms: T0 + 3_900_000, read_at_ms: T0 + 3_800_000 },
    agent: { hostname: "V-11" },
    alerts: [
      alert("c1", "rule.exec_from_suspicious_folder", "b2", T0 + 500_000, "x.exe", {
        incident_ids: ["j1"],
        opened_incident: true,
      }),
      alert("c2", "rule.exec_from_suspicious_folder", "zz", T0 + 7_200_000, "y.exe"),
    ],
    incidents: [{ incident_id: "j1", alert_ids: ["c1"] }],
    executions: [],
    events,
    launches: events.filter((r) => r.class_uid === 1007),
  };

  test("each rule's alerts in the hour are counted, each with its source event", () => {
    const r = analyzeHour(record, exp, { rules: RULE_SET });
    const rule = (id) => r.rules.find((x) => x.rule_id === id);
    assert.equal(rule("rule.exec_from_suspicious_folder").alerts, 1);
    assert.equal(rule("rule.exec_from_suspicious_folder").incidents, 1);
    assert.equal(rule("rule.credential_theft_tool").alerts, 0);
    assert.equal(r.false_positives, 1);
    assert.equal(r.alerts[0].source_event.event_id, "b2");
    assert.equal(r.alerts[0].source_event.pid, 701);
    assert.equal(r.events_in_hour, 3);
    assert.deepEqual(r.events_by_class, { 1007: 2, 3002: 1 });
    assert.equal(r.ok, true);
    const text = formatHour(r);
    assert.match(text, /source b2 class 1007/);
    assert.match(text, /false positives: 1/);
    assert.match(text, /verdict: READ/);
  });

  test("an hour shorter than 60 minutes is refused", () => {
    const short = { ...record, window: { ...record.window, end_ms: T0 + 1_800_000 } };
    const r = analyzeHour(short, { ...exp, meta: { ...exp.meta, read_at_ms: T0 + 2_000_000 } }, { rules: RULE_SET });
    assert.ok(r.errors.some((e) => /lasted 30\.0 minutes/.test(e)));
    assert.equal(r.ok, false);
  });
});

describe("simulate.ps1, against the rule set and the plan's P5", () => {
  const text = readFileSync(join(HERE, "simulate.ps1"), "utf8");
  const table = text.slice(text.indexOf("$Triggers = @("), text.indexOf("# ---- End of the trigger table."));
  const ruleIds = rulesFrom(
    readdirSync(RULES)
      .filter((n) => n.endsWith(".yml"))
      .map((n) => readFileSync(join(RULES, n), "utf8")),
  ).map((r) => r.id);
  const entries = [...table.matchAll(/Id = '([^']+)'; Rule = '(rule\.[a-z0-9_]+)'/g)].map((m) => ({
    id: m[1],
    rule: m[2],
  }));

  const notSimulated = [
    ...table.matchAll(/@\{ Rule = '(rule\.[a-z0-9_]+)'\s+Reason = '([^']*)' \}/g),
  ].map((m) => ({ rule: m[1], reason: m[2] }));

  test("every rule of rules/windows has its trigger, named by its id, or a not-simulated line, never both", () => {
    assert.ok(ruleIds.length >= 10);
    for (const id of ruleIds) {
      const own = entries.filter((e) => e.rule === id && `rule.${e.id}` === id);
      const not = notSimulated.filter((n) => n.rule === id);
      assert.equal(own.length + not.length, 1, `rule ${id}: ${own.length} trigger(s), ${not.length} not-simulated line(s)`);
    }
    for (const e of entries) assert.ok(ruleIds.includes(e.rule), `${e.id} names ${e.rule}`);
  });

  test("each not-simulated line names a rule of rules/windows and gives a one-line reason", () => {
    assert.equal(notSimulated.length, [...table.matchAll(/@\{ Rule = '/g)].length);
    for (const n of notSimulated) {
      assert.ok(ruleIds.includes(n.rule), `${n.rule} is not a rule of rules/windows`);
      assert.ok(n.reason.length >= 20, `${n.rule} gives no reason`);
    }
    assert.equal(new Set(notSimulated.map((n) => n.rule)).size, notSimulated.length);
  });

  test("the triggers exercise more of the rules than they leave out", () => {
    const triggered = ruleIds.filter((id) => entries.some((e) => `rule.${e.id}` === id));
    assert.equal(triggered.length + notSimulated.length, ruleIds.length);
    assert.ok(triggered.length > notSimulated.length);
  });

  test("a run trigger runs a System32 binary, and connects only to the lab's e14AdminPortPeer", () => {
    const files = [...table.matchAll(/File = '([^']+)'/g)].map((m) => m[1]);
    assert.ok(files.length >= 2);
    for (const f of files) assert.ok(f.startsWith("{System32}\\"), f);
    const urls = [...table.matchAll(/[a-z]+:\/\/[^\s']*/gi)].map((m) => m[0]);
    assert.deepEqual(urls, ["http://{AdminPortPeer}:445/"]);
    const example = JSON.parse(readFileSync(join(HERE, "lab-params.example.v11.json"), "utf8"));
    assert.ok("e14AdminPortPeer" in example);
    assert.match(text, /\$lacks \+= \(?'e14AdminPortPeer/);
  });

  test("e14AdminPortPeer may be one of the endpoint's own addresses: PE's own hotspot address", () => {
    // The lab of 2026-12-20: PE's own Server service answers on 445, so the guard checks the
    // peer is a private IPv4 address and never compares it with this machine's addresses.
    const guard = text.slice(text.indexOf("function Assert-LabHost"), text.indexOf("# ---- Helpers."));
    assert.match(guard, /Test-PrivateIPv4 \$script:AdminPortPeer/);
    assert.doesNotMatch(text, /Get-NetIPAddress|GetHostAddresses|Win32_NetworkAdapterConfiguration/);
    assert.match(guard, /PE''s own on the hotspot for PE, DC''s on the lab''s network for V-11/);
    assert.doesNotMatch(text, /H1's on the hotspot|H1''s on the hotspot|H1's hotspot address/);
    const readme = readFileSync(join(HERE, "README.md"), "utf8");
    assert.match(readme, /### The connection's peer on PE/);
    assert.doesNotMatch(readme, /The connection's peer on H1/);
  });

  test("it runs on PE (the lab of 2026-12-20) and V-11 (H3's), each with its example parameter file", () => {
    assert.match(text, /^\$Roles = @\('PE', 'V-11'\)\r?$/m);
    const v11 = JSON.parse(readFileSync(join(HERE, "lab-params.example.v11.json"), "utf8"));
    const pe = JSON.parse(readFileSync(join(HERE, "lab-params.example.pe.json"), "utf8"));
    assert.equal(v11.role, "V-11");
    assert.equal(pe.role, "PE");
    assert.deepEqual(Object.keys(pe), Object.keys(v11));
    for (const key of ["evidenceRoot", "version"]) assert.equal(pe[key], v11[key], key);
    assert.equal(pe.e14AdminPortPeer, "<PE's own IPv4 address on the hotspot>");
    const usage = text.slice(text.indexOf("$Usage = @'"), text.indexOf("function Exit-Usage"));
    assert.match(usage, /PE's or V-11's file/);
    const guard = text.slice(text.indexOf("function Assert-LabHost"), text.indexOf("# ---- Helpers."));
    assert.match(guard, /runs on PE or V-11 alone/);
    assert.doesNotMatch(text, /DC synchronizes/);
  });

  test("trigger ids are unique", () => {
    const ids = entries.map((e) => e.id);
    assert.equal(new Set(ids).size, ids.length);
    assert.equal(ids.length, [...table.matchAll(/Id = '/g)].length);
  });

  test("the triggers run 30 s apart after 300 quiet seconds, and the hour lasts 60 minutes", () => {
    assert.match(text, /^\$PauseSeconds = 30\r?$/m);
    assert.match(text, /^\$QuietSeconds = 300\r?$/m);
    assert.match(text, /^\$HourMinutes = 60\r?$/m);
    assert.match(text, /^\$SettleMs = 120000\r?$/m);
  });

  test("the guard reads C:\\cg-lab\\lab-host.json and refuses with exit code 2", () => {
    assert.match(text, /^\$LabMark = 'C:\\cg-lab\\lab-host\.json'\r?$/m);
    const refused = text.slice(text.indexOf("function Exit-Refused"), text.indexOf("$Usage = @'"));
    assert.match(refused, /exit 2/);
    assert.doesNotMatch(text, /exit 3/);
    assert.ok(text.indexOf("if ($List) { Show-List }") < text.indexOf("\nAssert-LabHost"));
  });

  test("the hour's activities are P5.5's", () => {
    const hour = text.slice(text.indexOf("$HourActivities = @("), text.indexOf("# ---- Refusals."));
    for (const what of ["browser", "File Explorer", "Notepad", "Settings", "lock and an unlock", "sign-out and a sign-in", "Windows Update"]) {
      assert.ok(hour.includes(what), what);
    }
  });
});

// cmdrule_ac_012 (SPEC-040 §Data contracts §6): each rule that reads the command line has a trigger
// with a line of lines.json, or a reason. A test names a trigger and never prints its line.
const ROOT = join(HERE, "..", "..", "..");
const LINE = "{Line}";
const POWERSHELL = path(SYS, "WindowsPowerShell", "v1.0", "powershell.exe");
const lineEntries = JSON.parse(readFileSync(join(HERE, "lines.json"), "utf8")).lines;

/** The rules of rules/windows whose file reads the command line. */
const lineRules = readdirSync(RULES)
  .filter((n) => n.endsWith(".yml"))
  .filter((n) => /^\s+CommandLine\|/m.test(readFileSync(join(RULES, n), "utf8")))
  .map((n) => `rule.${n.slice(0, -4)}`);

/** simulate.ps1's trigger table: each entry's fields whose value is a text in single quotes. */
function triggerTable(text) {
  const table = text.slice(text.indexOf("$Triggers = @("), text.indexOf("$NotSimulated = @("));
  const field = /\b([A-Z][A-Za-z]*) = '((?:[^']|'')*)'/g;
  return table
    .split("@{ Id = ")
    .slice(1)
    .map((entry) =>
      Object.fromEntries(
        [...`Id = ${entry}`.matchAll(field)].map((m) => [m[1], m[2].replaceAll("''", "'")]),
      ),
    );
}

/**
 * The processes a trigger starts, the one its alert cites last, as Get-TriggerPlan and
 * Start-Hidden start them: `args` in the place of the trigger's arguments.
 */
function processesOf(entry, args) {
  const folder = path(LAB, entry.Id);
  const inSystem = (p) => p.replace("{System32}", SYS);
  const started = (image, rest) => ({ image, parent: POWERSHELL, line: `"${image}" ${rest}` });
  if (entry.Kind === "direct") return [started(path(folder, entry.Name ?? "cg-lab.exe"), args)];
  if (entry.Kind === "run") return [started(inSystem(entry.File), args)];
  const child = entry.Child ? inSystem(entry.Child) : path(folder, entry.ChildName);
  const own = { image: child, line: `"${child}" ${args}` };
  if (entry.Kind === "chain") {
    const parent = path(folder, entry.Parent);
    return [started(parent, `/d /c ""${child}" ${args}"`), { ...own, parent }];
  }
  assert.equal(entry.Kind, "script");
  const host = path(SYS, "cscript.exe");
  const script = path(folder, "cg-lab-sim.js");
  return [started(host, `//Nologo //B //E:JScript "${script}"`), { ...own, parent: host }];
}

/** What a line of Windows' own PowerShell must be: these switches, then a text that ends first. */
const EXIT_ENCODED = Buffer.from("exit 0", "utf16le").toString("base64");
const ENDS_FIRST = new RegExp(
  `^-NoProfile -NonInteractive (-WindowStyle Hidden )?(-ExecutionPolicy Bypass )?(-EncodedCommand ${EXIT_ENCODED}$|-Command (exit 0$|"exit 0"$|exit 0; |"exit 0; ))`,
);

/** Why `args` of `entry` is of none of the three forms of SPEC-040 §Data contracts §6, or null. */
function formProblem(entry, args) {
  if (!/^[\x20-\x7e]+$/.test(args)) return "a character that is no printable ASCII";
  const ofCmd = /[&|<>^%]/;
  if (entry.Kind === "chain" && ofCmd.test(args)) return "a character cmd acts on";
  if (entry.Copy || entry.ChildCopy) return "a copy of another program than hostname.exe";
  const own = entry.Kind === "run" ? entry.File : entry.Kind === "chain" ? entry.Child : undefined;
  if (own === undefined) {
    return entry.Kind === "direct" || entry.Kind === "chain" ? null : `kind ${entry.Kind}`;
  }
  if (own === "{System32}\\WindowsPowerShell\\v1.0\\powershell.exe") {
    return ENDS_FIRST.test(args) ? null : "PowerShell is not told to end first";
  }
  if (own === "{System32}\\cmd.exe" && entry.Kind === "run") {
    return args.startsWith("/d /c rem ") && !ofCmd.test(args) ? null : "cmd is not told rem";
  }
  return `${own} would read it`;
}

/** The evaluator services/ingest builds, or in `why` what stops it and what to run. */
async function builtEvaluator() {
  const service = join(ROOT, "services", "ingest");
  const built = join(service, "dist", "detect", "engine.js");
  const run =
    "from the repository's root run `pnpm install --frozen-lockfile`, then " +
    "`pnpm --filter @cyberguard/ingest build`, and this file again";
  if (!existsSync(built)) return { why: `services/ingest is not built: ${run}` };
  const source = join(service, "src", "detect");
  const newest = Math.max(...readdirSync(source).map((n) => statSync(join(source, n)).mtimeMs));
  if (newest > statSync(built).mtimeMs) {
    return { why: `services/ingest was built before its source last changed: ${run}` };
  }
  try {
    return await import(pathToFileURL(built).href);
  } catch (e) {
    return { why: `services/ingest's build cannot be loaded (${e.code ?? e.name}): ${run}` };
  }
}

describe("cmdrule_ac_012: the triggers of the rules over the command line", () => {
  const text = readFileSync(join(HERE, "simulate.ps1"), "utf8");
  const table = triggerTable(text);
  const withLine = table.filter((e) => e.Arguments === LINE || e.ChildArgs === LINE);
  const lineOf = new Map(lineEntries.map((l) => [l.trigger, l]));
  const argsOf = (entry) => lineOf.get(entry.Id).arguments;
  let evaluator;
  let rules;
  before(async () => {
    evaluator = await builtEvaluator();
    if (evaluator.why === undefined) rules = evaluator.loadRules(RULES);
  });

  /** The ids of `among` that match a process, asked of the built evaluator. */
  function matching(process, among) {
    const event = {
      classUid: 1007,
      activityId: 1,
      imageFileName: process.image,
      parentImage: process.parent,
      commandLine: process.line,
      kernelRecordUnavailable: false,
    };
    return among.filter((r) => evaluator.evaluateRule(r, event) !== null).map((r) => r.id);
  }

  test("cmdrule_ac_012: each of the 23 rules has a trigger with a line, or a reason", () => {
    assert.equal(lineRules.length, 23);
    const reasons = [...text.matchAll(/@\{ Rule = '(rule\.[a-z0-9_]+)'/g)].map((m) => m[1]);
    for (const id of lineRules) {
      const own = withLine.filter((e) => e.Rule === id && `rule.${e.Id}` === id);
      assert.equal(own.length + reasons.filter((r) => r === id).length, 1, id);
    }
    for (const e of withLine) assert.ok(lineRules.includes(e.Rule), e.Id);
  });

  test("cmdrule_ac_012: lines.json has one line for each of those triggers, with its rule, program and parent", () => {
    assert.deepEqual(lineEntries.map((l) => l.trigger).sort(), withLine.map((e) => e.Id).sort());
    for (const e of withLine) {
      const l = lineOf.get(e.Id);
      const [first, last] = [processesOf(e, "")[0], processesOf(e, "").at(-1)];
      const leaf = (p) => p.split(B).pop();
      assert.equal(l.rule, e.Rule, e.Id);
      assert.equal(l.program, leaf(last.image), e.Id);
      assert.equal(l.parent, first.image === last.image ? null : leaf(first.image), e.Id);
      assert.ok(l.nothing.length >= 20, `${e.Id} does not say why it does nothing`);
      assert.ok(Array.isArray(l.also), e.Id);
    }
  });

  test("cmdrule_ac_012: each is of one of the three forms, which do nothing", () => {
    for (const e of withLine) assert.equal(formProblem(e, argsOf(e)), null, e.Id);
  });

  test("cmdrule_ac_012: the check of the forms refuses what is of none", () => {
    const copy = { Kind: "direct", Name: "tool.exe" };
    const chain = { Kind: "chain", Parent: "app.exe", ChildName: "tool.exe" };
    const powershell = { Kind: "run", File: "{System32}\\WindowsPowerShell\\v1.0\\powershell.exe" };
    const cmd = { Kind: "run", File: "{System32}\\cmd.exe" };
    const quiet = "-NoProfile -NonInteractive";
    assert.equal(formProblem(copy, "one & two"), null);
    assert.equal(formProblem(chain, "one two"), null);
    assert.equal(formProblem(powershell, `${quiet} -Command "exit 0; Get-Date"`), null);
    assert.equal(formProblem(cmd, "/d /c rem one two"), null);
    const refused = [
      [copy, "one\ntwo"],
      [copy, ""],
      [{ ...copy, Copy: "cmd.exe" }, "one"],
      ...["&", "|", "<", ">", "^", "%"].map((c) => [chain, `one ${c} two`]),
      ...["&", "|", "<", ">", "^", "%"].map((c) => [cmd, `/d /c rem one ${c} two`]),
      [cmd, "/c rem one"],
      [cmd, "/d /c echo one"],
      [powershell, `${quiet} -Command "Get-Date; exit 0"`],
      [powershell, `${quiet} -Command "exit 0Get-Date"`],
      [powershell, `${quiet} -EncodedCommand ${EXIT_ENCODED} one`],
      [powershell, '-Command "exit 0"'],
      [{ Kind: "chain", Parent: "app.exe", Child: "{System32}\\reg.exe" }, "one"],
      [{ Kind: "run", File: "{System32}\\curl.exe" }, "one"],
      [{ Kind: "script", Child: "{System32}\\curl.exe" }, "one"],
    ];
    refused.forEach(([entry, args], i) => assert.notEqual(formProblem(entry, args), null, `${i}`));
  });

  test("cmdrule_ac_012: every computer a line names is under .example, which no name server resolves", () => {
    const hosts = /(?:\/\/|\\\\)([^\s\\/:"]+)|\b((?:\d{1,3}\.){3}\d{1,3})\b/g;
    let named = 0;
    for (const l of lineEntries) {
      for (const [, host, address] of l.arguments.matchAll(hosts)) {
        named += 1;
        if (address === undefined) assert.match(host, /^[a-z-]+\.example$/, l.trigger);
        else assert.equal(address, "127.0.0.1", l.trigger);
      }
    }
    assert.ok(named >= 5, `${named} computers named`);
  });

  test("cmdrule_ac_012: no line of a trigger reaches the 1024 units the agent keeps", () => {
    for (const e of withLine) {
      for (const p of processesOf(e, argsOf(e))) assert.ok(p.line.length < 1024, e.Id);
    }
  });

  test("cmdrule_ac_012: no line stands in the script", () => {
    const words = (s) => s.toLowerCase().replace(/["'`^]/g, "").replace(/\s+/g, " ");
    const script = words(text);
    for (const l of lineEntries) assert.equal(script.includes(words(l.arguments)), false, l.trigger);
  });

  test("cmdrule_ac_012: each raises its rule once and no other of the 69 but those it names", () => {
    assert.equal(evaluator.why, undefined, evaluator.why);
    assert.equal(rules.length, 69);
    for (const e of withLine) {
      const raised = processesOf(e, argsOf(e)).map((p) => matching(p, rules));
      assert.ok(raised.at(-1).includes(e.Rule), `${e.Id} does not raise its rule`);
      const others = raised.flat().filter((id) => id !== e.Rule);
      assert.equal(raised.flat().length - others.length, 1, `${e.Id} raises its rule twice`);
      assert.deepEqual([...new Set(others)].sort(), [...lineOf.get(e.Id).also].sort(), e.Id);
    }
  });

  test("cmdrule_ac_012: it is the line's words that raise it, not the name of the trigger's folder", () => {
    assert.equal(evaluator.why, undefined, evaluator.why);
    for (const e of withLine) {
      const p = processesOf(e, argsOf(e)).at(-1);
      const rule = rules.filter((r) => r.id === e.Rule);
      const plain = { ...p, line: `${p.image.split(B).pop()} ${argsOf(e)}` };
      assert.deepEqual(matching(plain, rule), [e.Rule], e.Id);
      assert.deepEqual(matching({ ...p, line: `"${p.image}"` }, rule), [], `${e.Id}, no arguments`);
      assert.deepEqual(matching({ ...p, line: null }, rule), [], `${e.Id}, no line`);
    }
  });

  test("cmdrule_ac_012: the triggers of the older rules raise none of the 23", () => {
    assert.equal(evaluator.why, undefined, evaluator.why);
    const older = table.filter((e) => !withLine.includes(e));
    assert.ok(older.length >= 31);
    const among = rules.filter((r) => lineRules.includes(r.id));
    for (const e of older) {
      const args = (e.Arguments ?? e.ChildArgs ?? "")
        .replace("{AdminPortPeer}", "192.168.43.20")
        .replace("{Script}", path(LAB, e.Id, e.ScriptName ?? ""));
      for (const p of processesOf(e, args)) assert.deepEqual(matching(p, among), [], e.Id);
    }
  });
});

describe("cmdrule_ac_012: the older rules a trigger names", () => {
  const read = (also) => {
    const g = fixture();
    g.record.triggers = [{ ...g.record.triggers[1], also }];
    const report = analyzeTriggers(g.record, expOf(g), { rules: [RULE_SET[1]] });
    return { trigger: report.triggers[0], ok: report.ok, text: formatTriggers(report) };
  };

  test("cmdrule_ac_012: an alert of a rule the trigger does not name is told, and changes no verdict", () => {
    const { trigger, ok, text } = read([]);
    assert.deepEqual(trigger.unnamed_rules, ["rule.system_binary_masquerading"]);
    assert.equal(trigger.verdict, "FIRED");
    assert.equal(ok, true);
    assert.match(text, /not named by the trigger: rule\.system_binary_masquerading/);
  });

  test("cmdrule_ac_012: one it names is not, nor is any of a trigger that names none by its kind", () => {
    for (const also of [["rule.system_binary_masquerading"], null, undefined]) {
      const { trigger, text } = read(also);
      assert.deepEqual(trigger.unnamed_rules, []);
      assert.doesNotMatch(text, /not named by the trigger/);
    }
  });
});

describe("the command line", () => {
  const dir = mkdtempSync(join(tmpdir(), "cg-e14-verify-"));
  after(() => rmSync(dir, { recursive: true, force: true }));
  const f = fixture();
  f.record.triggers = f.record.triggers.slice(0, 2);
  const exportDir = join(dir, "export");
  const rulesDir = join(dir, "rules");
  const recordPath = join(dir, "triggers.json");
  writeFileSync(recordPath, JSON.stringify(f.record));

  test("exit 0 when every trigger fired, 1 when not, 2 on a usage or input error", () => {
    mkdirSync(exportDir, { recursive: true });
    mkdirSync(rulesDir, { recursive: true });
    writeFileSync(join(rulesDir, "a.yml"), "id: rule.credential_theft_tool\nlevel: critical\n");
    writeFileSync(join(rulesDir, "b.yml"), "id: rule.office_spawns_script_host\nlevel: high\n");
    writeFileSync(
      join(exportDir, "detections.jsonl"),
      `${f.detections.map((d) => JSON.stringify(d)).join("\n")}\n`,
    );
    writeFileSync(
      join(exportDir, "events.jsonl"),
      `${f.events.map((d) => JSON.stringify(d)).join("\n")}\n`,
    );
    writeFileSync(join(exportDir, "export.json"), JSON.stringify(f.meta));
    const quiet = { log: console.log, error: console.error };
    console.log = () => {};
    console.error = () => {};
    const args = ["--record", recordPath, "--export", exportDir];
    try {
      assert.equal(main([...args, "--rules-dir", rulesDir]), 0);
      const out = join(dir, "report.json");
      assert.equal(main([...args, "--rules-dir", rulesDir, "--out", out]), 0);
      assert.equal(JSON.parse(readFileSync(out, "utf8")).ok, true);
      assert.equal(main([...args, "--rules-dir", rulesDir, "--out", out]), 2);
      assert.equal(main([...args, "--rules-dir", RULES]), 1);
      assert.equal(main(args), 2);
      assert.equal(main(["--record", join(dir, "absent.json"), "--export", exportDir, "--rules-dir", rulesDir]), 2);
      assert.equal(main(["--record", recordPath, "--export", join(dir, "absent"), "--rules-dir", rulesDir]), 2);
      rmSync(join(exportDir, "events.jsonl"));
      assert.equal(main([...args, "--rules-dir", rulesDir]), 2);
    } finally {
      console.log = quiet.log;
      console.error = quiet.error;
    }
  });
});
