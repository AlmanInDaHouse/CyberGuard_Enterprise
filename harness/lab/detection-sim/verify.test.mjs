// E14's verifier, tested on synthetic records and exports, and the trigger table of
// simulate.ps1 checked against rules/windows/: every rule has a trigger, every trigger a rule.
// Run from the repository's root: node --test harness/lab/detection-sim/verify.test.mjs
import assert from "node:assert/strict";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, describe, test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  analyzeBenign,
  analyzeTriggers,
  chTimeMs,
  formatBenign,
  formatTriggers,
  main,
  parseArgs,
  parseDedupKey,
  parseJsonLines,
  ruleIdsFrom,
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
/** A timestamptz as json_build_object prints it with TimeZone UTC, to the second. */
function pg(ms) {
  return new Date(Math.floor(ms / 1000) * 1000).toISOString().replace(".000Z", "+00:00");
}
function path(...parts) {
  return parts.join(B);
}
function launch(eventId, pid, parentPid, image, ms) {
  const name = image.split(B).pop();
  return {
    event_id: eventId,
    activity_id: 1,
    process_pid: pid,
    process_parent_pid: parentPid,
    process_name: name,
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
    severity_id: 4,
    final_score: 0.8,
    status: "new",
    cg_detection_source: "rule",
    event_time: pg(ms),
    created_at: pg(ms + 9000),
    source_events: [eventId],
    dedup_key: `${AGENT}::${ruleId}::${processName}::${Math.floor(ms / 1000 / 300)}`,
    ...extra,
  };
}
function trigger(id, ruleId, kind, pid, image, startMs, expect, extra = {}) {
  return {
    trigger_id: id,
    rule_id: ruleId,
    kind,
    status: "launched",
    error: null,
    start_ms: startMs,
    end_ms: startMs + 800,
    launched: { pid, image, arguments: "", exit_code: 0, timed_out: false },
    expect,
    children: [],
    ...extra,
  };
}

const LAB = path("C:", "cg-lab", "cg-lab-sim-e14-20261219T100000Z");
const SYS = path("C:", "Windows", "System32");

function fixture() {
  const record = {
    schema: "cg-lab-e14/1",
    mode: "triggers",
    run_id: "e14-20261219T100000Z",
    computer_name: "V-11",
    agent_id: AGENT,
    window: { start_ms: T0, end_ms: T0 + 600_000, start_utc: "s", end_utc: "e" },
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
        T0 + 61_000,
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
        T0 + 121_000,
        { subject: "child", image_suffix: `${B}curl.exe`, parent_image_suffix: `${B}excel.exe` },
      ),
      trigger(
        "psexec_like_service",
        "rule.psexec_like_service",
        "direct",
        400,
        path(LAB, "psexec_like_service", "PSEXESVC.exe"),
        T0 + 181_000,
        { subject: "self", image_suffix: `${B}PSEXESVC.exe`, parent_image_suffix: null },
      ),
      trigger(
        "system_binary_masquerading",
        "rule.system_binary_masquerading",
        "direct",
        500,
        path(LAB, "system_binary_masquerading", "svchost.exe"),
        T0 + 241_000,
        { subject: "self", image_suffix: `${B}svchost.exe`, parent_image_suffix: null },
      ),
      {
        trigger_id: "deceptive_executable_name",
        rule_id: "rule.deceptive_executable_name",
        kind: "direct",
        status: "failed",
        error: "the copy was blocked",
      },
    ],
  };
  const launches = [
    launch("e1", 100, 50, path(LAB, "credential_theft_tool", "mimikatz.exe"), T0 + 1100),
    launch("e2", 200, 50, path(LAB, "office_spawns_script_host", "winword.exe"), T0 + 61_100),
    launch("e3", 201, 200, path(SYS, "WindowsPowerShell", "v1.0", "powershell.exe"), T0 + 61_200),
    launch("e4", 300, 50, path(LAB, "office_spawns_lolbin", "excel.exe"), T0 + 121_100),
    launch("e5", 400, 50, path(LAB, "psexec_like_service", "PSEXESVC.exe"), T0 + 181_100),
    launch("e6", 500, 50, path(LAB, "system_binary_masquerading", "svchost.exe"), T0 + 241_100),
    launch("e9", 900, 4, path(SYS, "RemComSvc.exe"), T0 + 181_300),
  ];
  const bucketStart = Math.floor((T0 + 241_100) / 300_000) * 300_000;
  const detections = [
    { kind: "agent", agent_id: AGENT, hostname: "V-11", revoked_at: null },
    alert("a1", "rule.credential_theft_tool", "e1", T0 + 1100, "mimikatz.exe"),
    alert("a2", "rule.office_spawns_script_host", "e3", T0 + 61_200, "powershell.exe"),
    alert("a3", "rule.system_binary_masquerading", "e2", T0 + 61_100, "winword.exe"),
    alert("a4", "rule.psexec_like_service", "e9", T0 + 181_300, "RemComSvc.exe"),
    alert("a5", "rule.system_binary_masquerading", "e0", bucketStart + 5000, "svchost.exe"),
    {
      kind: "incident",
      incident_id: "i1",
      title: "credential-access",
      status: "open",
      severity_id: 5,
      alert_ids: ["a1"],
      created_at: pg(T0 + 10_000),
    },
    {
      kind: "incident",
      incident_id: "i2",
      title: "execution",
      status: "open",
      severity_id: 4,
      alert_ids: ["a2", "a3"],
      created_at: pg(T0 + 70_000),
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
  return { record, launches, detections, meta };
}

function expOf(f, { withLaunches = true } = {}) {
  const e = { meta: f.meta, agent: null, alerts: [], incidents: [], executions: [], launches: null };
  for (const r of f.detections) {
    if (r.kind === "agent") e.agent = r;
    if (r.kind === "alert") e.alerts.push(r);
    if (r.kind === "incident") e.incidents.push(r);
    if (r.kind === "playbook_execution") e.executions.push(r);
  }
  if (withLaunches) e.launches = f.launches;
  return e;
}

describe("parsing", () => {
  test("parseArgs takes the record, the export and the options, and refuses the rest", () => {
    const a = parseArgs(["--record", "r.json", "--export", "d", "--skew-ms", "500"]);
    assert.equal(a.record, "r.json");
    assert.equal(a.exportDir, "d");
    assert.equal(a.skewMs, 500);
    assert.throws(() => parseArgs(["--record", "r.json"]), /required/);
    assert.throws(() => parseArgs(["--record", "r", "--export", "d", "--skew-ms", "-1"]), /skew/);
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
});

describe("a triggers run", () => {
  const f = fixture();
  const report = analyzeTriggers(f.record, expOf(f), {
    ruleIds: [
      "rule.credential_theft_tool",
      "rule.office_spawns_script_host",
      "rule.office_spawns_lolbin",
      "rule.psexec_like_service",
      "rule.system_binary_masquerading",
      "rule.deceptive_executable_name",
      "rule.exec_from_startup_folder",
    ],
  });
  const by = (id) => report.triggers.find((t) => t.trigger_id === id);

  test("a direct trigger fires when its rule's alert cites its own Launch, with its incident", () => {
    const t = by("credential_theft_tool");
    assert.equal(t.verdict, "FIRED");
    assert.deepEqual(
      t.alerts.map((a) => a.alert_id),
      ["a1"],
    );
    assert.deepEqual(
      t.incidents.map((i) => [i.incident_id, i.dashboard_path]),
      [["i1", "/incidents/i1"]],
    );
    assert.deepEqual(t.playbook_executions[0].steps, ["isolate:would_do", "notify:skipped"]);
    assert.equal(t.alerts[0].seconds_to_alert, 9);
  });

  test("a chain trigger fires on its child, and another rule on its parent is reported", () => {
    const t = by("office_spawns_script_host");
    assert.equal(t.verdict, "FIRED");
    assert.deepEqual(
      t.alerts.map((a) => a.alert_id),
      ["a2"],
    );
    assert.deepEqual(t.also_fired, [{ alert_id: "a3", rule_id: "rule.system_binary_masquerading" }]);
  });

  test("a chain whose child is not in cges_events is NOT_CAPTURED", () => {
    const t = by("office_spawns_lolbin");
    assert.equal(t.verdict, "NOT_CAPTURED");
    assert.match(t.reason, /child/);
  });

  test("an alert of the rule on another process, another name, does not count", () => {
    const t = by("psexec_like_service");
    assert.equal(t.verdict, "NOT_FIRED");
    assert.deepEqual(t.other_alerts_of_rule, ["a4"]);
  });

  test("a captured process whose bucket already has the rule's alert is DEDUPLICATED", () => {
    const t = by("system_binary_masquerading");
    assert.equal(t.verdict, "DEDUPLICATED");
    assert.deepEqual(
      t.alerts.map((a) => a.alert_id),
      ["a5"],
    );
  });

  test("a trigger simulate.ps1 could not run is NOT_TRIGGERED, with its error", () => {
    const t = by("deceptive_executable_name");
    assert.equal(t.verdict, "NOT_TRIGGERED");
    assert.equal(t.reason, "the copy was blocked");
  });

  test("a rule of the set with no trigger is NOT_EXERCISED, and the run is not ok", () => {
    const r = report.rules.find((x) => x.rule_id === "rule.exec_from_startup_folder");
    assert.equal(r.verdict, "NOT_EXERCISED");
    assert.equal(report.ok, false);
    assert.match(formatTriggers(report), /NOT ALL FIRED/);
  });

  test("without launches.jsonl, an alert in the window is FIRED_BY_WINDOW and not ok", () => {
    const g = fixture();
    g.record.triggers = [g.record.triggers[0]];
    const r = analyzeTriggers(g.record, expOf(g, { withLaunches: false }));
    assert.equal(r.triggers[0].verdict, "FIRED_BY_WINDOW");
    assert.equal(r.ok, false);
    assert.ok(r.warnings.some((w) => /launches\.jsonl is absent/.test(w)));
  });

  test("every trigger fired, with its rules listed, is ok", () => {
    const g = fixture();
    g.record.triggers = g.record.triggers.slice(0, 2);
    const r = analyzeTriggers(g.record, expOf(g), {
      ruleIds: ["rule.credential_theft_tool", "rule.office_spawns_script_host"],
    });
    assert.equal(r.ok, true);
    assert.match(formatTriggers(r), /verdict: ALL FIRED/);
  });

  test("an export read too soon, or of another host, is warned about", () => {
    const g = fixture();
    g.meta.read_at_ms = g.record.window.end_ms + 30_000;
    g.detections[0].hostname = "V-10";
    const r = analyzeTriggers(g.record, expOf(g));
    assert.ok(r.warnings.some((w) => /read 30 s after/.test(w)));
    assert.ok(r.warnings.some((w) => /reports host V-10/.test(w)));
  });
});

describe("a benign hour", () => {
  test("alerts are counted per rule, by the activity whose process tree caused them", () => {
    const record = {
      schema: "cg-lab-e14/1",
      mode: "benign",
      run_id: "e14-20261219T110000Z",
      computer_name: "V-11",
      agent_id: AGENT,
      window: { start_ms: T0, end_ms: T0 + 3_600_000, start_utc: "s", end_utc: "e" },
      activities: [
        {
          activity_id: "admin.cscript",
          status: "ran",
          start_ms: T0 + 10_000,
          end_ms: T0 + 12_000,
          launched: { pid: 700 },
          children: [{ pid: 701 }],
        },
        { activity_id: "gui.charmap", status: "skipped", launched: null },
      ],
    };
    const launches = [
      launch("b1", 700, 60, path(SYS, "cscript.exe"), T0 + 10_100),
      launch("b2", 701, 700, path(SYS, "cmd.exe"), T0 + 10_200),
      launch("b3", 702, 701, path(SYS, "WindowsPowerShell", "v1.0", "powershell.exe"), T0 + 10_300),
      launch("b4", 999, 4, path("C:", "Windows", "Tasks", "x.exe"), T0 + 500_000),
    ];
    const exp = {
      meta: { agent_id: AGENT, from_ms: T0, to_ms: T0 + 3_900_000, read_at_ms: T0 + 3_800_000 },
      agent: { hostname: "V-11" },
      alerts: [
        alert("c1", "rule.script_host_spawns_powershell", "b3", T0 + 10_300, "powershell.exe"),
        alert("c2", "rule.exec_from_suspicious_folder", "b4", T0 + 500_000, "x.exe"),
        alert("c3", "rule.exec_from_suspicious_folder", "zz", T0 + 7_200_000, "y.exe"),
      ],
      incidents: [{ incident_id: "j1", alert_ids: ["c1", "c2"] }],
      executions: [],
      launches,
    };
    const r = analyzeBenign(record, exp, { ruleIds: ["rule.credential_theft_tool"] });
    const rule = (id) => r.rules.find((x) => x.rule_id === id);
    assert.deepEqual(rule("rule.script_host_spawns_powershell").by_activity, { "admin.cscript": 1 });
    assert.equal(rule("rule.exec_from_suspicious_folder").alerts, 1);
    assert.equal(rule("rule.exec_from_suspicious_folder").background, 1);
    assert.equal(rule("rule.credential_theft_tool").alerts, 0);
    assert.equal(rule("rule.script_host_spawns_powershell").incidents, 1);
    assert.deepEqual(r.activities_not_run, ["gui.charmap:skipped"]);
    assert.equal(r.launches_in_window, 4);
    assert.match(formatBenign(r), /admin\.cscript 1/);
  });
});

describe("the trigger table and the rule set", () => {
  const text = readFileSync(join(HERE, "simulate.ps1"), "utf8");
  const table = text.slice(text.indexOf("$Triggers = @("), text.indexOf("$Activities = @("));
  const ruleIds = ruleIdsFrom(
    readdirSync(RULES)
      .filter((n) => n.endsWith(".yml"))
      .map((n) => readFileSync(join(RULES, n), "utf8")),
  );

  test("every rule of rules/windows has a trigger, and every trigger names a rule of it", () => {
    const named = new Set([...table.matchAll(/Rule = '(rule\.[a-z_]+)'/g)].map((m) => m[1]));
    assert.ok(ruleIds.length >= 10);
    assert.deepEqual([...named].sort(), [...ruleIds].sort());
  });

  test("trigger ids are unique", () => {
    const ids = [...table.matchAll(/Id = '([^']+)'/g)].map((m) => m[1]);
    assert.equal(new Set(ids).size, ids.length);
  });
});

describe("the command line", () => {
  const dir = mkdtempSync(join(tmpdir(), "cg-e14-verify-"));
  after(() => rmSync(dir, { recursive: true, force: true }));
  const f = fixture();
  f.record.triggers = f.record.triggers.slice(0, 2);
  const exportDir = join(dir, "export");
  const recordPath = join(dir, "triggers.json");
  writeFileSync(recordPath, JSON.stringify(f.record));

  test("exit 0 when every trigger fired, 1 when not, 2 on a usage or input error", () => {
    mkdirSync(exportDir, { recursive: true });
    writeFileSync(
      join(exportDir, "detections.jsonl"),
      `${f.detections.map((d) => JSON.stringify(d)).join("\n")}\n`,
    );
    writeFileSync(
      join(exportDir, "launches.jsonl"),
      `${f.launches.map((d) => JSON.stringify(d)).join("\n")}\n`,
    );
    writeFileSync(join(exportDir, "export.json"), JSON.stringify(f.meta));
    const quiet = { log: console.log, error: console.error };
    console.log = () => {};
    console.error = () => {};
    try {
      assert.equal(main(["--record", recordPath, "--export", exportDir]), 0);
      const out = join(dir, "report.json");
      assert.equal(main(["--record", recordPath, "--export", exportDir, "--out", out]), 0);
      assert.equal(JSON.parse(readFileSync(out, "utf8")).ok, true);
      assert.equal(main(["--record", recordPath, "--export", exportDir, "--out", out]), 2);
      assert.equal(main(["--record", recordPath, "--export", exportDir, "--rules-dir", RULES]), 1);
      assert.equal(main(["--record", join(dir, "absent.json"), "--export", exportDir]), 2);
      assert.equal(main(["--record", recordPath, "--export", join(dir, "absent")]), 2);
      assert.equal(main(["--record", recordPath]), 2);
    } finally {
      console.log = quiet.log;
      console.error = quiet.error;
    }
  });
});
