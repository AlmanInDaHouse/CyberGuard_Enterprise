import type { FastifyInstance } from "fastify";
import type pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import { buildApp } from "../src/app.js";
import type { Config } from "../src/config.js";
import { type Services, buildServices } from "../src/services.js";
import { insertSuppressionRow } from "./helpers/detection.js";
import { getAs, seedAgent, seedAlert, seedRule, sessionOf, suitePool } from "./helpers/overview.js";

// overview_ac_008 — SPEC-033 §Data contracts §4: the top rules. Twelve rules alerting: ten
// answered, by count then `rule_id`; suppressed alerts counted apart and not ranked; a title
// from the catalog, a rule no longer loaded included, `null` for a rule it does not hold.

const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `overview-008-${PREFIX}`;
const DAY = "2026-11-25";
const rule = (n: number) => `rule.overview_008_${String(n).padStart(2, "0")}_${PREFIX}`;

/** Each rule's alerts without a suppression: 8 and 9 tie at two, and 10 has one. */
const COUNTS: Record<number, number> = {
  1: 10,
  2: 9,
  3: 5,
  4: 5,
  5: 4,
  6: 3,
  7: 3,
  8: 2,
  9: 2,
  10: 1,
  11: 6,
  12: 7,
};

interface TopRule {
  rule_id: string;
  title: string | null;
  alerts: number;
  suppressed: number;
  last_alert_at: string;
}

let config: Config;
let pool: pg.Pool;
let services: Services;
let app: FastifyInstance;
let top: TopRule[];

beforeAll(async () => {
  config = inject("apiConfig");
  pool = suitePool(config);
  services = await buildServices(config);
  app = buildApp(services);
  await app.ready();
  const agent = await seedAgent(pool, { orgId: ORG, lastSeen: "now()" });
  // Rules 1 to 11 in the catalog, 11 no longer loaded; rule 12 not in it.
  for (let n = 1; n <= 11; n++) {
    await seedRule(pool, {
      ruleId: rule(n),
      title: `Top rule ${n}`,
      tactics: ["execution"],
      techniques: ["T1059"],
      loaded: n !== 11,
    });
  }
  for (const [n, count] of Object.entries(COUNTS)) {
    for (let i = 0; i < count; i++) {
      await seedAlert(pool, {
        orgId: ORG,
        agentId: agent,
        ruleId: rule(Number(n)),
        createdAt: `${DAY}T${String(10 + i).padStart(2, "0")}:00:00.000Z`,
      });
    }
  }
  // Suppressed alerts: five of rule 9, which would rank it third if they counted, and two of
  // rule 1, the latest of its alerts.
  for (const [n, count, hour] of [
    [9, 5, 21],
    [1, 2, 20],
  ] as const) {
    const suppression = await insertSuppressionRow(config, { orgId: ORG, ruleId: rule(n) });
    for (let i = 0; i < count; i++) {
      await seedAlert(pool, {
        orgId: ORG,
        agentId: agent,
        ruleId: rule(n),
        createdAt: `${DAY}T${hour}:0${i}:00.000Z`,
        suppressionId: suppression,
      });
    }
  }
  const res = await getAs(
    app,
    await sessionOf(config, ORG, "viewer"),
    `/v1/overview?from=${DAY}&to=${DAY}`,
  );
  expect(res.statusCode, res.body).toBe(200);
  top = (res.json() as { top_rules: TopRule[] }).top_rules;
});
afterAll(async () => {
  await app?.close();
  await services?.close();
  await pool?.end();
});

describe("overview_ac_008 — top rules", () => {
  test("ten answered, by count then rule_id, the suppressed alerts not ranked", () => {
    expect(top.map((r) => [r.rule_id, r.alerts])).toEqual([
      [rule(1), 10],
      [rule(2), 9],
      [rule(12), 7],
      [rule(11), 6],
      [rule(3), 5],
      [rule(4), 5],
      [rule(5), 4],
      [rule(6), 3],
      [rule(7), 3],
      [rule(8), 2],
    ]);
  });

  test("suppressed alerts are counted apart", () => {
    expect(top.find((r) => r.rule_id === rule(1))).toMatchObject({ alerts: 10, suppressed: 2 });
    expect(top.find((r) => r.rule_id === rule(2))).toMatchObject({ alerts: 9, suppressed: 0 });
    expect(top.some((r) => r.rule_id === rule(9))).toBe(false);
  });

  test("a title from the catalog, a rule no longer loaded included, null for a rule it does not hold", () => {
    expect(top.find((r) => r.rule_id === rule(1))?.title).toBe("Top rule 1");
    expect(top.find((r) => r.rule_id === rule(11))?.title).toBe("Top rule 11");
    expect(top.find((r) => r.rule_id === rule(12))?.title).toBeNull();
  });

  test("the last alert of a rule in the period, suppressed or not", () => {
    expect(top.find((r) => r.rule_id === rule(1))?.last_alert_at).toBe(`${DAY}T20:01:00.000Z`);
    expect(top.find((r) => r.rule_id === rule(2))?.last_alert_at).toBe(`${DAY}T18:00:00.000Z`);
  });
});
