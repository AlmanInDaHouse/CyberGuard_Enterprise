import { Redis } from "ioredis";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { ensureCommandKey } from "../src/response/key.js";
import { buildTestApp, freshCode, insertUserDirect, seedSession } from "./helpers/db.js";
import { type Submission, seedAgent } from "./helpers/response.js";

// responseapi_ac_001 (SPEC-037 §Data contracts §7; blocks CI) — the roles. For each of its routes
// and each of the three roles, a request with a valid session, CSRF token and code answers as §7
// says: every route is an admin's and an analyst's, and a viewer's request is a 403 that writes an
// `access.denied` row, orders nothing and spends no code. Each route answers 401 without a session,
// each order 403 without the CSRF token, and all of them `Cache-Control: no-store`.
//
// The orders here meet an agent and an event the org does not have, so that the table holds the
// same rows for every role.

type Role = "admin" | "analyst" | "viewer";
const ROLES: Role[] = ["admin", "analyst", "viewer"];
const ORDERERS: Role[] = ["admin", "analyst"];
const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `responseapi-001-${PREFIX}`;
const NOBODY = globalThis.crypto.randomUUID();

interface Route {
  method: "GET" | "POST";
  path: string;
  body?: Record<string, unknown>;
  expect: number;
}

const ROUTES: Route[] = [
  {
    method: "POST",
    path: "/v1/response/isolate",
    body: { agent_ids: [NOBODY], reason: "no such host" },
    expect: 200,
  },
  {
    method: "POST",
    path: "/v1/response/release",
    body: { agent_ids: [NOBODY], reason: "no such host" },
    expect: 200,
  },
  {
    method: "POST",
    path: "/v1/response/kill",
    body: { event_id: NOBODY, reason: "no such event" },
    expect: 404,
  },
  { method: "GET", path: "/v1/response/orders", expect: 200 },
  { method: "GET", path: "/v1/response/orders/:id", expect: 200 },
];

let apph: Awaited<ReturnType<typeof buildTestApp>>;
let config: Config;
let pool: pg.Pool;
let redis: Redis;
const ids: Record<Role, string> = { admin: "", analyst: "", viewer: "" };
/** An order of the org, the `:id` of its route. */
let order = "";

const token = (role: Role) => `tok-responseapi001-${PREFIX}-${role}`;

async function send(route: Route, opts: { role?: Role; csrf?: boolean }) {
  const { role } = opts;
  const code = await freshCode(config, role ? ids[role] : NOBODY);
  const res = await apph.app.inject({
    method: route.method,
    url: route.path.replace(":id", order),
    cookies: role ? { cgsess: token(role) } : undefined,
    headers: role && opts.csrf !== false ? { "x-csrf-token": `csrf-${token(role)}` } : undefined,
    ...(route.method === "POST" ? { payload: { ...route.body, totp_code: code } } : {}),
  });
  const spent = role ? (await redis.exists(`totp:replay:${ids[role]}:${code}`)) === 1 : false;
  return { res, spent };
}

async function orders(): Promise<number> {
  const r = await pool.query<{ n: number }>(
    "SELECT count(*)::int AS n FROM ingest.response_orders WHERE org_id = $1",
    [ORG],
  );
  return r.rows[0]?.n ?? -1;
}

async function auditOf(role: Role) {
  const r = await pool.query<{ id: string; action: string; detail: Record<string, string> }>(
    "SELECT id::text, action, detail FROM audit_log WHERE user_id = $1 ORDER BY id",
    [ids[role]],
  );
  return r.rows;
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = new pg.Pool({ connectionString: config.API_PG_URL });
  redis = new Redis(config.API_REDIS_URL);
  apph = await buildTestApp(config);
  for (const role of ROLES) {
    ids[role] = await insertUserDirect(config, {
      email: `${role}-${PREFIX}@responseapi001.test`,
      role,
      orgId: ORG,
    });
    await seedSession(config, { token: token(role), userId: ids[role], role, orgId: ORG });
  }
  const key = await ensureCommandKey(pool, config.API_FORENSIC_PASSPHRASE);
  const agent = await seedAgent(pool, { orgId: ORG, keyId: key.id });
  const made = await apph.app.inject({
    method: "POST",
    url: "/v1/response/isolate",
    cookies: { cgsess: token("admin") },
    headers: { "x-csrf-token": `csrf-${token("admin")}` },
    payload: {
      agent_ids: [agent],
      reason: "the order the reads are of",
      totp_code: await freshCode(config, ids.admin),
    },
  });
  expect(made.statusCode, made.body).toBe(200);
  order = (made.json() as Submission).items[0]?.order?.command_id ?? "";
  expect(order).not.toBe("");
});
afterAll(async () => {
  await apph?.close();
  await redis?.quit();
  await pool?.end();
});

describe("responseapi_ac_001 — the routes of §Data contracts §7", () => {
  for (const route of ROUTES) {
    const label = `${route.method} ${route.path}`;

    test(`${label}: 401 without a session, no-store`, async () => {
      const { res } = await send(route, {});
      expect(res.statusCode).toBe(401);
      expect(res.headers["cache-control"]).toBe("no-store");
    });

    if (route.method === "POST") {
      test(`${label}: 403 without the CSRF token, nothing ordered, the code not spent, no-store`, async () => {
        const before = await orders();
        const { res, spent } = await send(route, { role: "admin", csrf: false });
        expect(res.statusCode).toBe(403);
        expect(res.json()).toEqual({ error: "forbidden" });
        expect(res.headers["cache-control"]).toBe("no-store");
        expect(spent).toBe(false);
        expect(await orders()).toBe(before);
      });
    }

    for (const role of ORDERERS) {
      test(`${label}: ${role} passes the role check, no-store`, async () => {
        const { res, spent } = await send(route, { role });
        expect(res.statusCode, res.body).toBe(route.expect);
        expect(res.headers["cache-control"]).toBe("no-store");
        expect(spent).toBe(route.method === "POST");
      });
    }

    test(`${label}: a viewer is refused, 403 with access.denied, nothing ordered, the code not spent, no-store`, async () => {
      const [before, mark] = [await orders(), (await auditOf("viewer")).length];
      const { res, spent } = await send(route, { role: "viewer" });
      expect(res.statusCode).toBe(403);
      expect(res.json()).toEqual({ error: "forbidden" });
      expect(res.headers["cache-control"]).toBe("no-store");
      expect(spent).toBe(false);
      expect(await orders()).toBe(before);
      const rows = (await auditOf("viewer")).slice(mark);
      expect(rows.map(({ action, detail }) => ({ action, detail }))).toEqual([
        {
          action: "access.denied",
          detail: { reason: "role", route: `${route.method} ${route.path}` },
        },
      ]);
    });
  }

  test("an :id that is not canonical is a 404", async () => {
    const res = await apph.app.inject({
      method: "GET",
      url: `/v1/response/orders/{${order}}`,
      cookies: { cgsess: token("analyst") },
    });
    expect(res.statusCode).toBe(404);
    expect(res.headers["cache-control"]).toBe("no-store");
  });
});
