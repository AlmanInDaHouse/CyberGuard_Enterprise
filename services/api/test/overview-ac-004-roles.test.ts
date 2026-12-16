import { type AddressInfo, type Server, createServer } from "node:net";
import type { FastifyInstance } from "fastify";
import type pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import { buildApp } from "../src/app.js";
import type { Config } from "../src/config.js";
import { type Services, buildServices, createPgPool } from "../src/services.js";
import {
  daysAgo,
  getAs,
  seedAgent,
  seedAlert,
  seedExecution,
  seedIncident,
  sessionOf,
  suitePool,
} from "./helpers/overview.js";

// overview_ac_004 (SPEC-033 §Data contracts §3 and §8, §Operational §1; blocks CI) — the roles.
// Each of the four routes answers 200 to an admin, an analyst and a viewer, with `Cache-Control:
// no-store`, and 401 without a session; a HEAD on the report answers 404 and writes no row. Each
// malformed parameter answers 400 before any store is read (the app's Postgres here answers
// nothing), and a period of 9999-12-30 alone answers 200; a Postgres that cannot answer gives
// 503. Rows of a second org are never counted or listed.

type Role = "admin" | "analyst" | "viewer";
const ROLES: Role[] = ["admin", "analyst", "viewer"];
const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `overview-004-${PREFIX}`;
const OTHER = `overview-004-other-${PREFIX}`;
const OTHER_RULE = `rule.overview_004_other_${PREFIX}`;

const ROUTES = [
  "/v1/overview",
  "/v1/overview/coverage",
  "/v1/playbook-executions",
  "/v1/reports/period",
];

let config: Config;
let pool: pg.Pool;
let services: Services;
let app: FastifyInstance;
let dead: FastifyInstance;
let deadPool: pg.Pool;
let dropper: Server;
const tokens: Record<Role, string> = { admin: "", analyst: "", viewer: "" };
const users: Record<Role, string> = { admin: "", analyst: "", viewer: "" };

async function rowsOf(userId: string): Promise<number> {
  const r = await pool.query("SELECT 1 FROM audit_log WHERE user_id = $1", [userId]);
  return r.rowCount ?? 0;
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = suitePool(config);
  services = await buildServices(config);
  app = buildApp(services);
  await app.ready();
  dropper = await new Promise<Server>((resolve, reject) => {
    const server = createServer((socket) => socket.destroy());
    server.once("error", reject);
    server.listen({ host: "127.0.0.1", port: 0 }, () => resolve(server));
  });
  deadPool = createPgPool(`postgres://u:p@127.0.0.1:${(dropper.address() as AddressInfo).port}/db`);
  dead = buildApp({ ...services, pg: deadPool });
  await dead.ready();
  for (const role of ROLES) {
    users[role] = globalThis.crypto.randomUUID();
    tokens[role] = await sessionOf(config, ORG, role, users[role]);
  }

  // The second org's rows, in today's period.
  const agent = await seedAgent(pool, { orgId: OTHER, lastSeen: "now()", agentVersion: "1.2.3" });
  await seedAlert(pool, { orgId: OTHER, agentId: agent, ruleId: OTHER_RULE, createdAt: "now()" });
  const incident = await seedIncident(pool, { orgId: OTHER, agentId: agent, createdAt: "now()" });
  await seedExecution(pool, {
    orgId: OTHER,
    incidentId: incident,
    agentId: agent,
    playbookId: "pb_other",
    startedAt: "now()",
  });
});
afterAll(async () => {
  await app?.close();
  await dead?.close();
  await deadPool?.end();
  await services?.close();
  await pool?.end();
  await new Promise<void>((resolve) => (dropper ? dropper.close(() => resolve()) : resolve()));
});

describe("overview_ac_004 — the roles", () => {
  for (const route of ROUTES) {
    test(`${route}: 401 without a session`, async () => {
      const res = await getAs(app, null, route);
      expect(res.statusCode).toBe(401);
    });

    for (const role of ROLES) {
      test(`${route}: 200 to ${role === "admin" ? "an" : "a"} ${role}, no-store`, async () => {
        const res = await getAs(app, tokens[role], route);
        expect(res.statusCode, res.body).toBe(200);
        expect(res.headers["cache-control"]).toBe("no-store");
        if (route === "/v1/reports/period") {
          expect(res.headers["content-type"]).toBe("application/pdf");
        } else {
          expect(res.headers["content-type"]).toContain("application/json");
        }
      });
    }
  }

  test("a HEAD on the report answers 404 and writes no row", async () => {
    const userId = globalThis.crypto.randomUUID();
    const token = await sessionOf(config, ORG, "analyst", userId);
    const res = await app.inject({
      method: "HEAD",
      url: "/v1/reports/period",
      cookies: { cgsess: token },
    });
    expect(res.statusCode).toBe(404);
    expect(await rowsOf(userId)).toBe(0);
  });
});

const MALFORMED: [string, string][] = [
  ["a date that is no calendar date", "/v1/overview?from=2026-02-30&to=2026-03-01"],
  ["a date of another shape", "/v1/overview?from=2026-1-01&to=2026-01-02"],
  ["from after to", "/v1/overview?from=2026-03-02&to=2026-03-01"],
  ["367 days", "/v1/overview?from=2025-01-01&to=2026-01-02"],
  ["from alone", "/v1/overview?from=2026-03-01"],
  ["to alone", "/v1/overview?to=2026-03-01"],
  ["a to of 9999-12-31", "/v1/overview?from=9999-12-30&to=9999-12-31"],
  ["a from before 1970", "/v1/overview?from=1969-12-31&to=1970-01-01"],
  ["stale_minutes 1", "/v1/overview?stale_minutes=1"],
  ["stale_minutes 10081", "/v1/overview?stale_minutes=10081"],
  ["stale_minutes not an integer", "/v1/overview?stale_minutes=2.5"],
  ["a repeated date", "/v1/overview?from=2026-03-01&from=2026-03-01&to=2026-03-02"],
  ["a repeated stale_minutes", "/v1/overview?stale_minutes=15&stale_minutes=15"],
  ["the report's from after to", "/v1/reports/period?from=2026-03-02&to=2026-03-01"],
  ["the report's from alone", "/v1/reports/period?from=2026-03-01"],
  ["the report's stale_minutes 1", "/v1/reports/period?stale_minutes=1"],
  ["an unknown status", "/v1/playbook-executions?status=stalled"],
  ["a malformed playbook_id", "/v1/playbook-executions?playbook_id=PB_A"],
  ["a playbook_id without its prefix", "/v1/playbook-executions?playbook_id=notify"],
  ["a malformed since", "/v1/playbook-executions?since=2026-03-01"],
  ["a since that is no instant", "/v1/playbook-executions?since=2026-02-30T00:00:00.000Z"],
  ["a malformed until", "/v1/playbook-executions?until=2026-03-01T00:00:00Z"],
  ["a malformed cursor", "/v1/playbook-executions?cursor=not-a-cursor"],
  ["a repeated status", "/v1/playbook-executions?status=running&status=running"],
  ["a repeated limit", "/v1/playbook-executions?limit=5&limit=5"],
];

describe("overview_ac_004 — the parameters, checked before any store is read", () => {
  test.each(MALFORMED)("%s answers 400", async (_n, url) => {
    // `dead`'s Postgres answers nothing: a route that read it first would answer 503.
    const res = await getAs(dead, tokens.viewer, url);
    expect(res.statusCode, res.body).toBe(400);
    expect(res.json()).toEqual({ error: "bad_request" });
    expect(res.headers["cache-control"]).toBe("no-store");
  });

  test("a refused parameter of the report writes no row", async () => {
    const userId = globalThis.crypto.randomUUID();
    const token = await sessionOf(config, ORG, "admin", userId);
    const res = await getAs(app, token, "/v1/reports/period?from=2026-03-01");
    expect(res.statusCode).toBe(400);
    expect(await rowsOf(userId)).toBe(0);
  });

  test("a period of 9999-12-30 alone answers 200", async () => {
    for (const route of ["/v1/overview", "/v1/reports/period"]) {
      const res = await getAs(app, tokens.viewer, `${route}?from=9999-12-30&to=9999-12-30`);
      expect(res.statusCode, res.body).toBe(200);
    }
    const body = (
      await getAs(app, tokens.viewer, "/v1/overview?from=9999-12-30&to=9999-12-30")
    ).json() as { period: { from: string; to: string; days: number } };
    expect(body.period).toMatchObject({ from: "9999-12-30", to: "9999-12-30", days: 1 });
  });

  test("366 days, both included, answer 200", async () => {
    const res = await getAs(app, tokens.viewer, "/v1/overview?from=2024-01-01&to=2024-12-31");
    expect(res.statusCode, res.body).toBe(200);
    expect((res.json() as { period: { days: number } }).period.days).toBe(366);
  });

  test.each(ROUTES)("%s answers 503 when Postgres cannot answer", async (route) => {
    const res = await getAs(dead, tokens.analyst, route);
    expect(res.statusCode).toBe(503);
    expect(res.json()).toEqual({ error: "unavailable" });
    expect(res.headers["cache-control"]).toBe("no-store");
  });
});

describe("overview_ac_004 — another org's rows", () => {
  test("are never counted or listed", async () => {
    const today = daysAgo(0);
    const overview = (
      await getAs(app, tokens.viewer, `/v1/overview?from=${today}&to=${today}`)
    ).json() as {
      alerts: { total: number; suppressed: number };
      incidents: { opened: number; backlog: { count: number }[] };
      top_rules: unknown[];
      agents: { active: number; silent: number };
      playbooks: { started: number };
    };
    expect(overview.alerts).toMatchObject({ total: 0, suppressed: 0 });
    expect(overview.incidents.opened).toBe(0);
    expect(overview.incidents.backlog.reduce((n, b) => n + b.count, 0)).toBe(0);
    expect(overview.top_rules).toEqual([]);
    expect(overview.agents).toMatchObject({ active: 0, silent: 0 });
    expect(overview.playbooks.started).toBe(0);

    const coverage = (await getAs(app, tokens.viewer, "/v1/overview/coverage")).json() as {
      not_loaded: { rule_id: string }[];
    };
    expect(coverage.not_loaded.map((r) => r.rule_id)).not.toContain(OTHER_RULE);

    const executions = (await getAs(app, tokens.viewer, "/v1/playbook-executions")).json() as {
      items: unknown[];
    };
    expect(executions.items).toEqual([]);
  });
});
