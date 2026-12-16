import type { FastifyInstance } from "fastify";
import type pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import { buildApp } from "../src/app.js";
import type { Config } from "../src/config.js";
import { type Services, buildServices } from "../src/services.js";
import { ensureCatalogRule, insertSuppressionRow } from "./helpers/detection.js";
import {
  getAs,
  seedAgent,
  seedAlert,
  seedIncident,
  sessionOf,
  suitePool,
} from "./helpers/overview.js";

// overview_ac_006 — SPEC-033 §Data contracts §4 and §Operational §2: alerts and incidents over a
// period of three days, 2026-11-10 to 2026-11-12: one entry per day, a day with none at zero;
// alerts created at 23:59:59.999 and 00:00:00.000 UTC fall on their two days; an alert with a
// `suppression_id` in `suppressed`, not in `count`, `total` or `by_severity`; an alert whose
// `event_time` is in the period but `created_at` outside is not counted; the incidents'
// severities and statuses, seven and six entries; the backlog counts an incident created before
// the period.

const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `overview-006-${PREFIX}`;
const RULE = `rule.overview_006_${PREFIX}`;

interface Overview {
  period: { from: string; to: string; days: number };
  generated_at: string;
  alerts: {
    total: number;
    suppressed: number;
    per_day: { day: string; count: number; suppressed: number }[];
    by_severity: { severity_id: number; count: number }[];
  };
  incidents: {
    opened: number;
    by_severity: { severity_id: number; count: number }[];
    by_status: { status: string; count: number }[];
    backlog: { status: string; count: number }[];
  };
}

let config: Config;
let pool: pg.Pool;
let services: Services;
let app: FastifyInstance;
let o: Overview;

beforeAll(async () => {
  config = inject("apiConfig");
  pool = suitePool(config);
  services = await buildServices(config);
  app = buildApp(services);
  await app.ready();
  const agent = await seedAgent(pool, { orgId: ORG, lastSeen: "now()" });
  await ensureCatalogRule(config, { ruleId: RULE });
  const suppression = await insertSuppressionRow(config, { orgId: ORG, ruleId: RULE });
  const alert = (
    createdAt: string,
    extra: { severityId?: number; eventTime?: string; suppressionId?: string } = {},
  ) => seedAlert(pool, { orgId: ORG, agentId: agent, ruleId: RULE, createdAt, ...extra });

  // 2026-11-10: two alerts, the last at 23:59:59.999; one suppressed.
  await alert("2026-11-10T08:00:00.000Z", { severityId: 3 });
  await alert("2026-11-10T23:59:59.999Z", { severityId: 5 });
  await alert("2026-11-10T12:00:00.000Z", { severityId: 5, suppressionId: suppression });
  // 2026-11-11: none. 2026-11-12: one at 00:00:00.000.
  await alert("2026-11-12T00:00:00.000Z", { severityId: 5 });
  // Outside the period, either side, one whose event_time is inside.
  await alert("2026-11-09T23:59:59.999Z");
  await alert("2026-11-13T00:00:00.000Z", { eventTime: "2026-11-11T10:00:00.000Z" });

  // Incidents in the period: severities 4, 4 and 6; statuses open, contained, resolved.
  const incident = (createdAt: string, status: string, severityId: number) =>
    seedIncident(pool, { orgId: ORG, agentId: agent, createdAt, status, severityId });
  await incident("2026-11-10T01:00:00.000Z", "open", 4);
  await incident("2026-11-11T01:00:00.000Z", "contained", 4);
  await incident("2026-11-12T23:00:00.000Z", "resolved", 6);
  // Before the period, still open and investigating: the backlog counts them.
  await incident("2026-10-01T00:00:00.000Z", "open", 2);
  await incident("2026-10-02T00:00:00.000Z", "investigating", 3);
  // After it: in the backlog too, not in the period's figures.
  await incident("2026-11-13T00:00:00.000Z", "acknowledged", 1);

  const res = await getAs(
    app,
    await sessionOf(config, ORG, "viewer"),
    "/v1/overview?from=2026-11-10&to=2026-11-12",
  );
  expect(res.statusCode, res.body).toBe(200);
  o = res.json() as Overview;
});
afterAll(async () => {
  await app?.close();
  await services?.close();
  await pool?.end();
});

describe("overview_ac_006 — alerts and incidents", () => {
  test("the period as answered, and the database's time of the read", () => {
    expect(o.period).toEqual({ from: "2026-11-10", to: "2026-11-12", days: 3 });
    expect(o.generated_at).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
  });

  test("one entry per day, a day with none at zero, by the server's created_at", () => {
    expect(o.alerts.per_day).toEqual([
      { day: "2026-11-10", count: 2, suppressed: 1 },
      { day: "2026-11-11", count: 0, suppressed: 0 },
      { day: "2026-11-12", count: 1, suppressed: 0 },
    ]);
  });

  test("a suppressed alert is in suppressed, not in total or by_severity", () => {
    expect(o.alerts.total).toBe(3);
    expect(o.alerts.suppressed).toBe(1);
    expect(o.alerts.by_severity).toEqual([
      { severity_id: 0, count: 0 },
      { severity_id: 1, count: 0 },
      { severity_id: 2, count: 0 },
      { severity_id: 3, count: 1 },
      { severity_id: 4, count: 0 },
      { severity_id: 5, count: 2 },
      { severity_id: 6, count: 0 },
    ]);
  });

  test("the incidents opened, by severity and by status, seven and six entries", () => {
    expect(o.incidents.opened).toBe(3);
    expect(o.incidents.by_severity).toEqual([
      { severity_id: 0, count: 0 },
      { severity_id: 1, count: 0 },
      { severity_id: 2, count: 0 },
      { severity_id: 3, count: 0 },
      { severity_id: 4, count: 2 },
      { severity_id: 5, count: 0 },
      { severity_id: 6, count: 1 },
    ]);
    expect(o.incidents.by_status).toEqual([
      { status: "open", count: 1 },
      { status: "acknowledged", count: 0 },
      { status: "investigating", count: 0 },
      { status: "contained", count: 1 },
      { status: "resolved", count: 1 },
      { status: "false_positive", count: 0 },
    ]);
  });

  test("the backlog counts every incident of the org now in an open status, whatever its creation", () => {
    expect(o.incidents.backlog).toEqual([
      { status: "open", count: 2 },
      { status: "acknowledged", count: 1 },
      { status: "investigating", count: 1 },
      { status: "contained", count: 1 },
    ]);
  });
});
