import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { beforeAll, expect, inject, test } from "vitest";
import { z } from "zod";
import type { Config } from "../src/config.js";
import { loadRules } from "../src/detect/engine.js";
import { runDetectionCycle } from "../src/detect/index.js";
import { enrollTestAgent, getAlerts, getCursor, insertCgesRows } from "./helpers/db.js";
import { RULES_WINDOWS_DIR, detectConfig } from "./helpers/detect.js";

// SPEC-016 rules_ac_003 — scenarios wired (§Data contracts §4), as SPEC-030
// v1det_ac_010 amends it (§Data contracts §9): every
// harness/scenarios/*/scenario.json runs through one runDetectionCycle against the
// whole of rules/windows/, and coverage holds. A scenario's row is of any class: a
// row without `class_uid` is of class 1007; a row of class 4001 or 3002 lists the
// columns the route sets for its class, and the runner inserts it as the route would.
// The runner derives what a scenario leaves out: org_id = the scenario id; one agent
// per scenario and each event_id derived deterministically from the id and the
// event's position; time = a fixed base plus the position in seconds. Alerts are
// counted per agent, not from the cycle's result, so a driver tick that runs the
// cycle first changes nothing.

const SCENARIOS_DIR = join(RULES_WINDOWS_DIR, "..", "..", "harness", "scenarios");

/** The fixed event-time base of every scenario (the position adds seconds). */
const TIME_BASE_MS = Date.parse("2026-09-27T10:00:00Z");

/** SPEC-030's sixteen new rules (§Data contracts §7, P1 to P11, N5 and L4 to L7). */
const NEW_RULES = [
  "rule.uac_bypass_helper_spawns_child",
  "rule.web_or_db_server_spawns_shell",
  "rule.remote_execution_parent_spawns_shell",
  "rule.browser_or_reader_spawns_shell",
  "rule.backup_destruction_binary_from_script_parent",
  "rule.anti_forensics_binary_from_remote_parent",
  "rule.offensive_discovery_tool_names",
  "rule.credential_dumping_dual_use_tools",
  "rule.exfiltration_and_tunnel_tool_names",
  "rule.script_host_spawns_lolbin",
  "rule.script_host_spawns_persistence_tool",
  "rule.inbound_remote_admin_from_public_ip",
  "rule.rdp_logon_from_public_ip",
  "rule.network_logon_from_public_ip",
  "rule.logon_attempt_on_locked_out_account",
  "rule.new_credentials_logon",
];

/** A Process Activity row (SPEC-006 §Data contracts); `class_uid` 1007, or left out. */
const processRow = z
  .object({
    class_uid: z.literal(1007).optional(),
    activity_id: z.number().int(),
    process_name: z.string().min(1),
    image_file_name: z.string().min(1),
    process_pid: z.number().int().nonnegative(),
    process_parent_pid: z.number().int().nonnegative().nullable(),
  })
  .strict();

/** A Network Activity row: `activity_id`, `process_pid` and the six columns of SPEC-019. */
const networkRow = z
  .object({
    class_uid: z.literal(4001),
    activity_id: z.number().int(),
    process_pid: z.number().int().nonnegative(),
    src_ip: z.string(),
    src_port: z.number().int().min(0).max(65535),
    dst_ip: z.string(),
    dst_port: z.number().int().min(0).max(65535),
    net_protocol: z.string(),
    net_direction: z.enum(["outbound", "inbound"]),
  })
  .strict();

/** An Authentication row: the columns of SPEC-020's Storage table the route sets. */
const logonRow = z
  .object({
    class_uid: z.literal(3002),
    activity_id: z.number().int(),
    src_ip: z.string(),
    user_uid: z.string().min(1),
    user_name: z.string().min(1),
    user_domain: z.string().min(1),
    logon_type_id: z.number().int().min(0).max(99),
    status_id: z.union([z.literal(1), z.literal(2)]),
    status_code: z.string(),
    status_detail: z.string(),
    auth_protocol: z.string().min(1),
    auth_protocol_id: z.union([z.literal(0), z.literal(1), z.literal(2), z.literal(99)]),
    src_hostname: z.string(),
    elevated_token: z.boolean().nullable(),
  })
  .strict();

const scenarioSchema = z
  .object({
    id: z.string().regex(/^SC\d{3}$/),
    title: z.string().min(1),
    track: z.enum(["rule", "ml", "hybrid"]),
    expected_detection_source: z.enum(["rule", "ml", "hybrid"]).nullable(),
    rule_id: z.string().min(1),
    description: z.string().min(1),
    input: z
      .object({
        cges_events: z.array(z.union([processRow, networkRow, logonRow])).nonempty(),
      })
      .strict(),
    expected: z
      .object({
        alert: z.boolean(),
        alert_count: z.number().int().nonnegative(),
        rule_id: z.string().min(1).optional(),
        detection_source: z.literal("rule").optional(),
        final_score: z.number().optional(),
      })
      .strict(),
  })
  .strict();

type Scenario = z.infer<typeof scenarioSchema>;
type ScenarioRow = Scenario["input"]["cges_events"][number];

const scenarioDirs = readdirSync(SCENARIOS_DIR, { withFileTypes: true })
  .filter((e) => e.isDirectory())
  .map((e) => e.name)
  .sort();

const scenarios: Array<[string, Scenario]> = scenarioDirs.map((dir) => {
  const raw: unknown = JSON.parse(readFileSync(join(SCENARIOS_DIR, dir, "scenario.json"), "utf-8"));
  return [dir, scenarioSchema.parse(raw)];
});

const rules = loadRules(RULES_WINDOWS_DIR);

/** A deterministic RFC 9562 version-8 UUID derived from `name`. */
function derivedUuid(name: string): string {
  const h = createHash("sha256").update(name).digest("hex");
  const variant = ((Number.parseInt(h.charAt(16), 16) & 0x3) | 0x8).toString(16);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-8${h.slice(13, 16)}-${variant}${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

/** ClickHouse DateTime64(9) literal for the scenario's `position`-th event. */
function eventTime(position: number): string {
  const iso = new Date(TIME_BASE_MS + position * 1000).toISOString();
  return `${iso.slice(0, 10)} ${iso.slice(11, 19)}.000000000`;
}

/**
 * The `cges_events` row of a scenario's row, as the route writes one of its class
 * (SPEC-019, SPEC-020 §Data contracts): the shared columns, the class's own, and a
 * 4001 or 3002 row's process columns without a default set as the route sets them.
 */
function storedRow(
  row: ScenarioRow,
  ids: { agentId: string; orgId: string; eventId: string; time: string },
): Record<string, unknown> {
  const shared = {
    agent_id: ids.agentId,
    org_id: ids.orgId,
    event_id: ids.eventId,
    time: ids.time,
  };
  if (row.class_uid === 4001) {
    return { ...shared, ...row, process_uid: "", process_name: "" };
  }
  if (row.class_uid === 3002) {
    return { ...shared, ...row, process_pid: 0, process_uid: "", process_name: "" };
  }
  return {
    ...shared,
    class_uid: 1007,
    activity_id: row.activity_id,
    process_pid: row.process_pid,
    process_uid: "",
    process_name: row.process_name,
    process_parent_pid: row.process_parent_pid,
    image_file_name: row.image_file_name,
  };
}

let config: Config;

beforeAll(() => {
  config = inject("ingestConfig");
});

test("every scenario is well-formed, named after its id, and consistent with its expectation", () => {
  expect(scenarios.length).toBeGreaterThan(0);
  for (const [dir, s] of scenarios) {
    expect(dir.startsWith(`${s.id}-`), dir).toBe(true);
    expect(s.track, dir).toBe("rule");
    if (s.expected.alert) {
      expect(s.expected.alert_count, dir).toBeGreaterThan(0);
      expect(s.expected_detection_source, dir).toBe("rule");
      expect(s.expected.rule_id, dir).toBe(s.rule_id);
      expect(s.expected.detection_source, dir).toBe("rule");
      expect(s.expected.final_score, dir).toBeDefined();
    } else {
      expect(s.expected.alert_count, dir).toBe(0);
      expect(s.expected_detection_source, dir).toBeNull();
    }
  }
});

test("coverage: every rule has a positive scenario, and every scenario names an existing rule", () => {
  const ruleIds = new Set(rules.map((r) => r.id));
  for (const [dir, s] of scenarios) {
    expect(ruleIds.has(s.rule_id), `${dir} rule_id ${s.rule_id}`).toBe(true);
  }
  for (const id of ruleIds) {
    const positive = scenarios.some(([, s]) => s.expected.alert && s.expected.rule_id === id);
    expect(positive, `positive scenario for ${id}`).toBe(true);
  }
});

test("coverage: each of the sixteen new rules has a positive scenario raising one alert, and a benign one", () => {
  expect(NEW_RULES).toHaveLength(16);
  for (const id of NEW_RULES) {
    const positives = scenarios.filter(([, s]) => s.expected.alert && s.rule_id === id);
    expect(positives.length, `positive scenario for ${id}`).toBeGreaterThan(0);
    for (const [dir, s] of positives) {
      expect(s.expected.alert_count, `${dir} raises exactly one alert`).toBe(1);
    }
    const benign = scenarios.filter(([, s]) => !s.expected.alert && s.rule_id === id);
    expect(benign.length, `benign scenario for ${id}`).toBeGreaterThan(0);
  }
});

test.each(scenarios)("%s passes against the whole rule set", async (_dir, s) => {
  const orgId = s.id;
  const agentId = derivedUuid(`${s.id}/agent`);
  await enrollTestAgent(config, agentId, orgId);
  for (const [position, row] of s.input.cges_events.entries()) {
    const eventId = derivedUuid(`${s.id}/event/${position}`);
    await insertCgesRows(config, [
      storedRow(row, { agentId, orgId, eventId, time: eventTime(position) }),
    ]);
  }

  await runDetectionCycle(detectConfig(config, orgId));

  // The cycle ran over the scenario's org (a zero-alert pass is not vacuous) ...
  expect(await getCursor(config, orgId)).not.toBeNull();
  // ... and the scenario's agent has exactly the expected alerts: none, of any rule,
  // for a benign scenario.
  const alerts = await getAlerts(config, { agentId });
  expect(alerts).toHaveLength(s.expected.alert_count);
  for (const alert of alerts) {
    expect(alert.rule_id).toBe(s.expected.rule_id);
    expect(alert.cg_detection_source).toBe("rule");
    expect(alert.final_score).toBe(s.expected.final_score);
  }
});
