import type { FastifyInstance } from "fastify";
import type pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import { buildApp } from "../src/app.js";
import type { Config } from "../src/config.js";
import { type Services, buildServices } from "../src/services.js";
import { daysAgo, getAs, seedAgent, sessionOf, suitePool } from "./helpers/overview.js";

// overview_ac_012 — SPEC-033 NFR-033-001: with 90 days holding 100 000 alerts, 10 000 incidents
// and 20 000 history rows in one org, `GET /v1/overview` for 90 days and `GET
// /v1/overview/coverage` answer 200 (on the development host, under 2 seconds, measured and
// recorded in the handoff: the test prints each time). The aggregates read by ingest's migration
// 0014_overview_indexes, whose indexes are checked here.

const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `overview-012-${PREFIX}`;
const RULES = 40;

let config: Config;
let pool: pg.Pool;
let services: Services;
let app: FastifyInstance;
let token: string;

beforeAll(async () => {
  config = inject("apiConfig");
  pool = suitePool(config);
  services = await buildServices(config);
  app = buildApp({ ...services, releaseVersion: "1.2.3" });
  await app.ready();
  token = await sessionOf(config, ORG, "viewer");
  const agent = await seedAgent(pool, { orgId: ORG, lastSeen: "now()", agentVersion: "1.2.3" });
  // 100 000 alerts over the last 90 days, of 40 rules.
  await pool.query(
    `INSERT INTO ingest.alerts
       (alert_id, org_id, agent_id, title, severity_id, cg_detection_source, rule_id,
        source_events, heuristic_score, final_score, dedup_key, event_time, created_at)
     SELECT gen_random_uuid(), $1, $2, 'Volume', g % 7, 'rule',
            'rule.overview_012_' || (g % ${RULES}) || '_' || $3, ARRAY[gen_random_uuid()], 0.9,
            0.9, $1 || '::alert::' || g, t, t
       FROM generate_series(1, 100000) AS g,
            LATERAL (SELECT now() - g * interval '77 seconds' AS t) AS s`,
    [ORG, agent, PREFIX],
  );
  // 10 000 incidents over 81 days, each acknowledged then resolved or in investigation: two
  // history rows each.
  await pool.query(
    `INSERT INTO ingest.incidents
       (incident_id, org_id, agent_id, status, title, severity_id, cg_mitre, alert_ids,
        grouping_key, window_start, created_at)
     SELECT gen_random_uuid(), $1, $2,
            CASE WHEN g % 2 = 0 THEN 'resolved' ELSE 'investigating' END,
            'Volume ' || g, g % 7, '{"tactics":[],"techniques":[]}', ARRAY[gen_random_uuid()],
            $1 || '::incident::' || g, t, t
       FROM generate_series(1, 10000) AS g,
            LATERAL (SELECT now() - g * interval '700 seconds' AS t) AS s`,
    [ORG, agent],
  );
  await pool.query(
    `INSERT INTO ingest.triage_history
       (org_id, object_kind, object_id, field, old_value, new_value, changed_at, changed_by_role)
     SELECT i.org_id, 'incident', i.incident_id, 'status', v.old,
            CASE WHEN v.old = 'open' THEN 'acknowledged' ELSE i.status END,
            i.created_at + v.after, 'cg_api'
       FROM ingest.incidents i,
            (VALUES ('open', interval '5 minutes'),
                    ('acknowledged', interval '2 hours')) AS v(old, after)
      WHERE i.org_id = $1
      ORDER BY i.created_at, v.after`,
    [ORG],
  );
  const history = await pool.query<{ n: number }>(
    "SELECT count(*)::int AS n FROM ingest.triage_history WHERE org_id = $1",
    [ORG],
  );
  expect(history.rows[0]?.n).toBe(20000);
  await pool.query("ANALYZE ingest.alerts, ingest.incidents, ingest.triage_history");
});
afterAll(async () => {
  await app?.close();
  await services?.close();
  await pool?.end();
});

describe("overview_ac_012 — volume", () => {
  test("the indexes of migration 0014_overview_indexes", async () => {
    const r = await pool.query<{ indexname: string; indexdef: string }>(
      `SELECT indexname, indexdef FROM pg_indexes
        WHERE schemaname = 'ingest'
          AND indexname IN ('alerts_org_created', 'incidents_org_created',
                            'playbook_executions_org_started')
        ORDER BY indexname`,
    );
    expect(
      r.rows.map((row) => [row.indexname, row.indexdef.replace(/^.* USING btree /, "")]),
    ).toEqual([
      ["alerts_org_created", "(org_id, created_at)"],
      ["incidents_org_created", "(org_id, created_at)"],
      ["playbook_executions_org_started", "(org_id, started_at, execution_id)"],
    ]);
  });

  test("GET /v1/overview for 90 days answers 200", async () => {
    const started = performance.now();
    const res = await getAs(app, token, `/v1/overview?from=${daysAgo(89)}&to=${daysAgo(0)}`);
    const ms = Math.round(performance.now() - started);
    expect(res.statusCode, res.body).toBe(200);
    const body = res.json() as { alerts: { total: number }; incidents: { opened: number } };
    expect(body.alerts.total).toBeGreaterThan(99_000);
    expect(body.incidents.opened).toBe(10_000);
    process.stdout.write(`overview_ac_012 GET /v1/overview 90 days: ${ms} ms\n`);
  });

  test("GET /v1/overview/coverage answers 200", async () => {
    const started = performance.now();
    const res = await getAs(app, token, "/v1/overview/coverage");
    const ms = Math.round(performance.now() - started);
    expect(res.statusCode, res.body).toBe(200);
    expect((res.json() as { not_loaded: unknown[] }).not_loaded.length).toBe(RULES);
    process.stdout.write(`overview_ac_012 GET /v1/overview/coverage: ${ms} ms\n`);
  });
});
