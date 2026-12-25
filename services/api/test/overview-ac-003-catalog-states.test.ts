import type { FastifyInstance } from "fastify";
import type pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import { buildApp } from "../src/app.js";
import type { Config } from "../src/config.js";
import { type Services, buildServices } from "../src/services.js";
import {
  daysAgo,
  getAs,
  seedAgent,
  seedAlert,
  seedRule,
  sessionOf,
  suitePool,
  unloadCatalog,
} from "./helpers/overview.js";

// overview_ac_003 — SPEC-033 §Data contracts §4 and §5: the coverage reads SPEC-031's catalog.
// With `detection_rules` holding a loaded rule and a rule no longer loaded, and alerts of both,
// of a rule it does not hold, and of `ml` with no `rule_id`: the coverage lists the loaded rule
// alone; the second and third under `not_loaded`, with the catalog's title and `null`; the `ml`
// alert in neither, and in the overview's `alerts.total`. With no row loaded, `catalog` is `null`
// and `rules` is empty. An alert of `cg.agent_silent`, a built-in rule (Amendment 2026-12-18), is
// in neither list: `not_loaded` leaves it out, and `alerts.total` counts it.

const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `overview-003-${PREFIX}`;
const LOADED = `rule.overview_003_loaded_${PREFIX}`;
const UNLOADED = `rule.overview_003_unloaded_${PREFIX}`;
const UNKNOWN = `rule.overview_003_unknown_${PREFIX}`;
const BUILT_IN = "cg.agent_silent";

let config: Config;
let pool: pg.Pool;
let services: Services;
let app: FastifyInstance;
let token: string;

interface Coverage {
  catalog: { rules: number; loaded_at: string } | null;
  window_days: number;
  rules: { rule_id: string; title: string }[];
  tactics: { tactic: string; rule_ids: string[] }[];
  techniques: { technique: string; rule_ids: string[] }[];
  not_loaded: {
    rule_id: string;
    title: string | null;
    alerts_30d: number;
    suppressed_30d: number;
    last_alert_at: string | null;
  }[];
  summary: { rules: number };
}

async function coverage(): Promise<Coverage> {
  const res = await getAs(app, token, "/v1/overview/coverage");
  expect(res.statusCode, res.body).toBe(200);
  return res.json() as Coverage;
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = suitePool(config);
  services = await buildServices(config);
  app = buildApp(services);
  await app.ready();
  token = await sessionOf(config, ORG, "viewer");
  await unloadCatalog(pool);
  await seedRule(pool, {
    ruleId: LOADED,
    title: "The loaded rule",
    tactics: ["execution"],
    techniques: ["T1059.001"],
  });
  await seedRule(pool, {
    ruleId: UNLOADED,
    title: "The rule no longer loaded",
    tactics: ["persistence"],
    techniques: ["T1547.001"],
    loaded: false,
  });
  const agent = await seedAgent(pool, { orgId: ORG, lastSeen: "now()" });
  for (const ruleId of [LOADED, UNLOADED, UNKNOWN, BUILT_IN, null]) {
    await seedAlert(pool, {
      orgId: ORG,
      agentId: agent,
      ruleId,
      createdAt: "now() - interval '1 hour'",
    });
  }
});
afterAll(async () => {
  await app?.close();
  await services?.close();
  await pool?.end();
});

describe("overview_ac_003 — the catalog's states", () => {
  test("the coverage lists the loaded rule alone, and the others' alerts under not_loaded", async () => {
    const c = await coverage();
    expect(c.window_days).toBe(30);
    expect(c.rules.map((r) => r.rule_id)).toEqual([LOADED]);
    expect(c.catalog).toMatchObject({ rules: 1 });
    expect(c.summary.rules).toBe(1);
    expect(c.not_loaded).toEqual([
      {
        rule_id: UNKNOWN,
        title: null,
        alerts_30d: 1,
        suppressed_30d: 0,
        last_alert_at: expect.stringMatching(/Z$/),
      },
      {
        rule_id: UNLOADED,
        title: "The rule no longer loaded",
        alerts_30d: 1,
        suppressed_30d: 0,
        last_alert_at: expect.stringMatching(/Z$/),
      },
    ]);
    // Neither the rule no longer loaded nor the one the catalog does not hold names a tactic
    // or a technique of the coverage.
    const named = [
      ...c.tactics.flatMap((t) => t.rule_ids),
      ...c.techniques.flatMap((t) => t.rule_ids),
    ];
    expect(new Set(named)).toEqual(new Set([LOADED]));
    expect(c.techniques.map((t) => t.technique)).toEqual(["T1059.001"]);
  });

  test("the ml alert, with no rule_id, is in neither list and in the overview's alerts.total", async () => {
    const c = await coverage();
    const ids = [...c.rules.map((r) => r.rule_id), ...c.not_loaded.map((r) => r.rule_id)];
    expect(ids).toHaveLength(3);
    expect(ids.every((id) => typeof id === "string" && id.startsWith("rule."))).toBe(true);
    const today = daysAgo(0);
    const yesterday = daysAgo(1);
    const res = await getAs(app, token, `/v1/overview?from=${yesterday}&to=${today}`);
    expect(res.statusCode, res.body).toBe(200);
    const o = res.json() as { alerts: { total: number }; top_rules: { rule_id: string }[] };
    expect(o.alerts.total).toBe(5);
    expect(o.top_rules.map((r) => r.rule_id).sort()).toEqual(
      [LOADED, UNKNOWN, UNLOADED, BUILT_IN].sort(),
    );
  });

  test("a built-in rule's alert is in neither of the coverage's lists", async () => {
    const c = await coverage();
    expect(c.not_loaded.map((r) => r.rule_id)).not.toContain(BUILT_IN);
    expect(c.rules.map((r) => r.rule_id)).not.toContain(BUILT_IN);
  });

  test("with no row loaded, catalog is null and rules is empty", async () => {
    await unloadCatalog(pool);
    const c = await coverage();
    expect(c.catalog).toBeNull();
    expect(c.rules).toEqual([]);
    expect(c.techniques).toEqual([]);
    expect(c.tactics).toHaveLength(14);
    expect(c.tactics.every((t) => t.rule_ids.length === 0)).toBe(true);
    expect(c.not_loaded.map((r) => r.rule_id)).toEqual([LOADED, UNKNOWN, UNLOADED].sort());
  });
});
