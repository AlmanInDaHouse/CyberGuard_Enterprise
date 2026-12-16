import pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { buildTestApp, insertUserDirect, seedSession } from "./helpers/db.js";
import {
  ensureCatalogRule,
  insertDetectionAlert,
  insertSuppressionRow,
} from "./helpers/detection.js";
import { ensureAgent } from "./helpers/read-schema.js";

// suppressapi_ac_001 (SPEC-031 §Operational §1; blocks CI) — the roles. For each route of §Data
// contracts §4 and each of the three roles, a request with a valid session and CSRF token answers
// as §Operational §1 says: every role reads the rules, the suppressions, the alerts and an
// alert's detail; a suppression's creation, expiry and revocation, a rule's state and the
// controls' history are an admin's. A capability the role lacks answers 403, writes an
// `access.denied` row and changes nothing; each route answers 401 without a session, and each
// mutation 403 without the CSRF token. Every route answers `Cache-Control: no-store`.
//
// An allowed request is answered past its checks: the mutations here meet a state their route
// refuses (the state the rule has, a rule the catalog does not hold, a revoked suppression), so
// that the table holds the same rows for every role.

type Role = "admin" | "analyst" | "viewer";
const ROLES: Role[] = ["admin", "analyst", "viewer"];
const ALL: Role[] = ROLES;
const ADMIN: Role[] = ["admin"];
const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `suppressapi-001-${PREFIX}`;
const RULE = `rule.suppressapi_001_${PREFIX}`;

interface Route {
  method: "GET" | "POST";
  path: string;
  roles: Role[];
  mutation: boolean;
  body?: unknown;
  expect: number;
}

const ROUTES: Route[] = [
  { method: "GET", path: "/v1/rules", roles: ALL, mutation: false, expect: 200 },
  { method: "GET", path: "/v1/rules/:rule_id", roles: ALL, mutation: false, expect: 200 },
  {
    method: "POST",
    path: "/v1/rules/:rule_id/state",
    roles: ADMIN,
    mutation: true,
    body: { enabled: true, reason: "already enabled" },
    expect: 409,
  },
  { method: "GET", path: "/v1/suppressions", roles: ALL, mutation: false, expect: 200 },
  { method: "GET", path: "/v1/suppressions/:id", roles: ALL, mutation: false, expect: 200 },
  {
    method: "POST",
    path: "/v1/suppressions",
    roles: ADMIN,
    mutation: true,
    body: {
      rule_id: "rule.not_in_the_catalog",
      conditions: {},
      days: 30,
      reason: "not in the catalog",
    },
    expect: 400,
  },
  {
    method: "POST",
    path: "/v1/suppressions/:id/expiry",
    roles: ADMIN,
    mutation: true,
    body: { days: 10 },
    expect: 409,
  },
  {
    method: "POST",
    path: "/v1/suppressions/:id/revoke",
    roles: ADMIN,
    mutation: true,
    body: {},
    expect: 409,
  },
  { method: "GET", path: "/v1/alerts", roles: ALL, mutation: false, expect: 200 },
  { method: "GET", path: "/v1/alerts/:id", roles: ALL, mutation: false, expect: 200 },
  { method: "GET", path: "/v1/detection-history", roles: ADMIN, mutation: false, expect: 200 },
];

let apph: Awaited<ReturnType<typeof buildTestApp>>;
let config: Config;
let pool: pg.Pool;
const ids: Record<Role, string> = { admin: "", analyst: "", viewer: "" };
/** A revoked suppression of the org, the `:id` of the suppressions' routes. */
let suppression = "";
let alert = "";

const token = (role: Role) => `tok-suppressapi001-${PREFIX}-${role}`;

function urlOf(route: Route): string {
  return route.path
    .replace(":rule_id", RULE)
    .replace(":id", route.path.startsWith("/v1/alerts") ? alert : suppression);
}

function send(route: Route, opts: { role?: Role; csrf?: boolean }) {
  const cookies = opts.role ? { cgsess: token(opts.role) } : undefined;
  const headers =
    opts.role && opts.csrf !== false ? { "x-csrf-token": `csrf-${token(opts.role)}` } : undefined;
  return apph.app.inject({
    method: route.method,
    url: urlOf(route),
    cookies,
    headers,
    ...(route.method === "POST" ? { payload: route.body ?? {} } : {}),
  });
}

/** What a refusal must leave as it was: the org's controls and their history. */
async function snapshot(): Promise<string> {
  const r = await pool.query(
    `SELECT (SELECT string_agg(rule_id || enabled::text || changed_at::text, ',' ORDER BY rule_id)
               FROM ingest.rule_states WHERE org_id = $1) AS states,
            (SELECT string_agg(suppression_id::text || expires_at::text
                                 || coalesce(revoked_at::text, '-'), ',' ORDER BY suppression_id)
               FROM ingest.alert_suppressions WHERE org_id = $1) AS suppressions,
            (SELECT count(*) FROM ingest.detection_control_history WHERE org_id = $1)::text
              AS history`,
    [ORG],
  );
  return JSON.stringify(r.rows[0]);
}

async function lastAuditId(): Promise<string> {
  const r = await pool.query<{ id: string | null }>("SELECT max(id)::text AS id FROM audit_log");
  return r.rows[0]?.id ?? "0";
}

async function auditSince(id: string) {
  const r = await pool.query<{ action: string; user_id: string; detail: Record<string, string> }>(
    "SELECT action, user_id, detail FROM audit_log WHERE id > $1 ORDER BY id",
    [id],
  );
  return r.rows;
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = new pg.Pool({ connectionString: config.API_PG_URL });
  apph = await buildTestApp(config);
  for (const role of ROLES) {
    ids[role] = await insertUserDirect(config, {
      email: `${role}-${PREFIX}@suppressapi001.test`,
      role,
      orgId: ORG,
    });
    await seedSession(config, { token: token(role), userId: ids[role], role, orgId: ORG });
  }
  await ensureCatalogRule(config, { ruleId: RULE });
  suppression = await insertSuppressionRow(config, {
    orgId: ORG,
    ruleId: RULE,
    createdBy: ids.admin,
    revokedBy: ids.admin,
  });
  const agentId = globalThis.crypto.randomUUID();
  await ensureAgent(config, agentId, ORG);
  alert = await insertDetectionAlert(config, { agentId, orgId: ORG, ruleId: RULE });
});
afterAll(async () => {
  await apph?.close();
  await pool?.end();
});

describe("suppressapi_ac_001 — the routes of §Data contracts §4", () => {
  for (const route of ROUTES) {
    const label = `${route.method} ${route.path}`;

    test(`${label}: 401 without a session, no-store`, async () => {
      const res = await send(route, {});
      expect(res.statusCode).toBe(401);
      expect(res.headers["cache-control"]).toBe("no-store");
    });

    if (route.mutation) {
      test(`${label}: 403 without the CSRF token, nothing changed, no-store`, async () => {
        const before = await snapshot();
        const res = await send(route, { role: "admin", csrf: false });
        expect(res.statusCode).toBe(403);
        expect(res.headers["cache-control"]).toBe("no-store");
        expect(await snapshot()).toBe(before);
      });
    }

    for (const role of ROLES) {
      if (route.roles.includes(role)) {
        test(`${label}: ${role} passes the role check, no-store`, async () => {
          const res = await send(route, { role });
          expect(res.headers["cache-control"]).toBe("no-store");
          expect(res.statusCode, res.body).toBe(route.expect);
        });
      } else {
        test(`${label}: ${role} is refused, 403 with access.denied, nothing changed, no-store`, async () => {
          const before = await snapshot();
          const mark = await lastAuditId();
          const res = await send(route, { role });
          expect(res.statusCode).toBe(403);
          expect(res.json()).toEqual({ error: "forbidden" });
          expect(res.headers["cache-control"]).toBe("no-store");
          expect(await snapshot()).toBe(before);
          expect(await auditSince(mark)).toEqual([
            {
              action: "access.denied",
              user_id: ids[role],
              detail: { reason: "role", route: `${route.method} ${route.path}` },
            },
          ]);
        });
      }
    }
  }
});
