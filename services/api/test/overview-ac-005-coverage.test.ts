import type { FastifyInstance } from "fastify";
import type pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import { buildApp } from "../src/app.js";
import type { Config } from "../src/config.js";
import { type Services, buildServices } from "../src/services.js";
import { insertSuppressionRow } from "./helpers/detection.js";
import {
  getAs,
  seedAgent,
  seedAlert,
  seedRule,
  sessionOf,
  setRuleState,
  suitePool,
  unloadCatalog,
} from "./helpers/overview.js";

// overview_ac_005 — SPEC-033 §Data contracts §5: the coverage, with four loaded rules in
// SPEC-031's catalog, one disabled for the org in its `rule_states` and enabled for another org:
// each rule's `enabled`, `alerts_30d`, `suppressed_30d` and `last_alert_at`; an alert created 31
// days ago is not counted; a tactic named only by the disabled rule is not covered, and is fired
// when that rule alerted; the other org reads that tactic covered; the fourteen tactics in order;
// the techniques; the summary's counts.

const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `overview-005-${PREFIX}`;
const OTHER = `overview-005-other-${PREFIX}`;
const R = {
  a: `rule.overview_005_a_${PREFIX}`,
  b: `rule.overview_005_b_${PREFIX}`,
  c: `rule.overview_005_c_${PREFIX}`,
  d: `rule.overview_005_d_${PREFIX}`,
};

const TACTICS = [
  "reconnaissance",
  "resource-development",
  "initial-access",
  "execution",
  "persistence",
  "privilege-escalation",
  "defense-evasion",
  "credential-access",
  "discovery",
  "lateral-movement",
  "collection",
  "command-and-control",
  "exfiltration",
  "impact",
];

interface Entry {
  rule_ids: string[];
  covered: boolean;
  fired: boolean;
}
interface Coverage {
  catalog: { rules: number; loaded_at: string } | null;
  window_days: number;
  rules: {
    rule_id: string;
    title: string;
    level: string;
    severity_id: number;
    category: string;
    class_uid: number;
    tactics: string[];
    techniques: string[];
    enabled: boolean;
    alerts_30d: number;
    suppressed_30d: number;
    last_alert_at: string | null;
  }[];
  tactics: (Entry & { tactic: string })[];
  techniques: (Entry & { technique: string })[];
  not_loaded: unknown[];
  summary: {
    tactics_covered: number;
    techniques_covered: number;
    rules: number;
    rules_enabled: number;
    rules_fired: number;
  };
}

let config: Config;
let pool: pg.Pool;
let services: Services;
let app: FastifyInstance;
let mine: Coverage;
let others: Coverage;
let lastA = "";

beforeAll(async () => {
  config = inject("apiConfig");
  pool = suitePool(config);
  services = await buildServices(config);
  app = buildApp(services);
  await app.ready();
  await unloadCatalog(pool);
  // a: execution and persistence; b: execution and an unknown tactic; c: impact alone, disabled
  // in ORG; d: discovery, no alert.
  await seedRule(pool, {
    ruleId: R.a,
    title: "Rule A",
    level: "high",
    severityId: 4,
    tactics: ["execution", "persistence"],
    techniques: ["T1059.001", "T1547.001"],
  });
  await seedRule(pool, {
    ruleId: R.b,
    title: "Rule B",
    level: "medium",
    severityId: 3,
    tactics: ["execution", "not-a-tactic"],
    techniques: ["T1059"],
  });
  await seedRule(pool, {
    ruleId: R.c,
    title: "Rule C",
    level: "critical",
    severityId: 5,
    tactics: ["impact"],
    techniques: ["T1486"],
  });
  await seedRule(pool, {
    ruleId: R.d,
    title: "Rule D",
    level: "low",
    severityId: 2,
    tactics: ["discovery"],
    techniques: ["T1059.001", "T1082"],
  });
  await setRuleState(pool, ORG, R.c, false);
  await setRuleState(pool, OTHER, R.c, true);

  const agent = await seedAgent(pool, { orgId: ORG, lastSeen: "now()" });
  const suppression = await insertSuppressionRow(config, { orgId: ORG, ruleId: R.a });
  // a: two alerts, one suppressed, and one 31 days ago; b: only the old one; c: one alert.
  await seedAlert(pool, {
    orgId: ORG,
    agentId: agent,
    ruleId: R.a,
    createdAt: "now() - interval '2 days'",
  });
  await seedAlert(pool, {
    orgId: ORG,
    agentId: agent,
    ruleId: R.a,
    createdAt: "now() - interval '1 day'",
    suppressionId: suppression,
  });
  await seedAlert(pool, {
    orgId: ORG,
    agentId: agent,
    ruleId: R.a,
    createdAt: "now() - interval '31 days'",
  });
  await seedAlert(pool, {
    orgId: ORG,
    agentId: agent,
    ruleId: R.b,
    createdAt: "now() - interval '31 days'",
  });
  await seedAlert(pool, {
    orgId: ORG,
    agentId: agent,
    ruleId: R.c,
    createdAt: "now() - interval '3 days'",
  });
  const r = await pool.query<{ t: Date }>(
    "SELECT max(created_at) AS t FROM ingest.alerts WHERE org_id = $1 AND rule_id = $2",
    [ORG, R.a],
  );
  lastA = (r.rows[0]?.t as Date).toISOString();

  const read = async (org: string) => {
    const res = await getAs(app, await sessionOf(config, org, "viewer"), "/v1/overview/coverage");
    expect(res.statusCode, res.body).toBe(200);
    return res.json() as Coverage;
  };
  mine = await read(ORG);
  others = await read(OTHER);
});
afterAll(async () => {
  await app?.close();
  await services?.close();
  await pool?.end();
});

const tactic = (c: Coverage, name: string) => c.tactics.find((t) => t.tactic === name);
const technique = (c: Coverage, id: string) => c.techniques.find((t) => t.technique === id);

describe("overview_ac_005 — coverage", () => {
  test("each loaded rule, by rule_id, with its org's state and counts; an alert 31 days old is not counted", () => {
    expect(mine.catalog).toMatchObject({ rules: 4 });
    expect(mine.rules.map((r) => r.rule_id)).toEqual([R.a, R.b, R.c, R.d]);
    const [a, b, c, d] = mine.rules;
    expect(a).toEqual({
      rule_id: R.a,
      title: "Rule A",
      level: "high",
      severity_id: 4,
      category: "process_creation",
      class_uid: 1007,
      tactics: ["execution", "persistence"],
      techniques: ["T1059.001", "T1547.001"],
      enabled: true,
      alerts_30d: 1,
      suppressed_30d: 1,
      last_alert_at: lastA,
    });
    expect(b).toMatchObject({ enabled: true, alerts_30d: 0, suppressed_30d: 0 });
    expect(c).toMatchObject({ enabled: false, alerts_30d: 1, suppressed_30d: 0 });
    expect(c?.last_alert_at).toMatch(/Z$/);
    expect(d).toMatchObject({
      enabled: true,
      alerts_30d: 0,
      suppressed_30d: 0,
      last_alert_at: null,
    });
    expect(others.rules.find((r) => r.rule_id === R.c)?.enabled).toBe(true);
    expect(others.rules.every((r) => r.alerts_30d === 0 && r.suppressed_30d === 0)).toBe(true);
  });

  test("the fourteen tactics in ATT&CK's order, an unknown tactic in none", () => {
    expect(mine.tactics.map((t) => t.tactic)).toEqual(TACTICS);
    expect(mine.tactics.flatMap((t) => t.rule_ids)).not.toContain("not-a-tactic");
    expect(tactic(mine, "execution")).toEqual({
      tactic: "execution",
      rule_ids: [R.a, R.b],
      covered: true,
      fired: true,
    });
    expect(tactic(mine, "persistence")).toMatchObject({ covered: true, fired: true });
    expect(tactic(mine, "discovery")).toEqual({
      tactic: "discovery",
      rule_ids: [R.d],
      covered: true,
      fired: false,
    });
    expect(tactic(mine, "reconnaissance")).toEqual({
      tactic: "reconnaissance",
      rule_ids: [],
      covered: false,
      fired: false,
    });
  });

  test("a tactic named only by the disabled rule is not covered, and is fired when that rule alerted; the other org reads it covered", () => {
    expect(tactic(mine, "impact")).toEqual({
      tactic: "impact",
      rule_ids: [R.c],
      covered: false,
      fired: true,
    });
    expect(tactic(others, "impact")).toEqual({
      tactic: "impact",
      rule_ids: [R.c],
      covered: true,
      fired: false,
    });
  });

  test("the techniques, ordered by id", () => {
    expect(mine.techniques).toEqual([
      { technique: "T1059", rule_ids: [R.b], covered: true, fired: false },
      { technique: "T1059.001", rule_ids: [R.a, R.d], covered: true, fired: true },
      { technique: "T1082", rule_ids: [R.d], covered: true, fired: false },
      { technique: "T1486", rule_ids: [R.c], covered: false, fired: true },
      { technique: "T1547.001", rule_ids: [R.a], covered: true, fired: true },
    ]);
    expect(technique(others, "T1486")).toMatchObject({ covered: true, fired: false });
  });

  test("the summary's counts", () => {
    // Covered: execution, persistence, discovery (impact's rule is disabled).
    expect(mine.summary).toEqual({
      tactics_covered: 3,
      techniques_covered: 4,
      rules: 4,
      rules_enabled: 3,
      rules_fired: 2,
    });
    expect(others.summary).toEqual({
      tactics_covered: 4,
      techniques_covered: 5,
      rules: 4,
      rules_enabled: 4,
      rules_fired: 0,
    });
  });
});
