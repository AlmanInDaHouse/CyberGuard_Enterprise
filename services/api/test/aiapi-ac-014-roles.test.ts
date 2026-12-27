import type { FastifyInstance } from "fastify";
import { Redis } from "ioredis";
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { RECIPIENT, seedCopy, seedFunction } from "./helpers/ai.js";
import { buildTestApp, freshCode } from "./helpers/db.js";
import { type Principal, seedAgent, signedIn } from "./helpers/response.js";

// triage_ac_014 [A] (SPEC-039 §Operational §10; blocks CI): who may use each of the AI's routes. A
// viewer reads the marks and nothing else; the switch and the price are an admin's. A refusal is a
// 403 with its `access.denied` row, spends no code and leaves no row in the schema `ai`. Each route
// answers 401 without a session, each POST 403 without the CSRF token, all of them `no-store`.

type Role = "admin" | "analyst" | "viewer";
const ROLES: Role[] = ["admin", "analyst", "viewer"];
const ORG = `aiapi-014-roles-${globalThis.crypto.randomUUID().slice(0, 8)}`;
const EVENT = globalThis.crypto.randomUUID();

let config: Config;
let app: FastifyInstance;
let close: () => Promise<void>;
let pool: pg.Pool;
let redis: Redis;
let agent = "";
const who = {} as Record<Role, Principal>;

interface Route {
  method: "GET" | "POST";
  path: string;
  /** The request's URL, for the user that sends it. */
  url: (as: Principal | null) => Promise<string>;
  body?: () => Record<string, unknown>;
  roles: Role[];
  expect: number;
}

const ANALYSTS: Role[] = ["admin", "analyst"];
const plain = (path: string) => async () => path;

const ROUTES: Route[] = [
  {
    method: "GET",
    path: "/v1/ai/marks",
    url: async () => `/v1/ai/marks?pairs=${agent}.${EVENT}`,
    roles: ROLES,
    expect: 200,
  },
  { method: "GET", path: "/v1/ai", url: plain("/v1/ai"), roles: ANALYSTS, expect: 200 },
  {
    method: "POST",
    path: "/v1/ai/triage/switch",
    url: plain("/v1/ai/triage/switch"),
    body: () => ({ on: true, ...RECIPIENT, form_version: 1, time_zone: "Europe/Madrid" }),
    roles: ["admin"],
    expect: 200,
  },
  {
    method: "POST",
    path: "/v1/ai/triage/price",
    url: plain("/v1/ai/triage/price"),
    body: () => ({
      input_per_million: "0.04",
      output_per_million: "0",
      currency: "USD",
      notice_amount: null,
    }),
    roles: ["admin"],
    expect: 200,
  },
  {
    method: "POST",
    path: "/v1/ai/copies",
    url: plain("/v1/ai/copies"),
    body: () => ({ agent_id: agent, event_id: EVENT }),
    roles: ANALYSTS,
    expect: 202,
  },
  {
    // Each asks for a request of their own, a viewer's too, so that the role alone refuses it.
    method: "GET",
    path: "/v1/ai/copies/:id",
    url: async (as) => {
      const r = await pool.query<{ request_id: string }>(
        `INSERT INTO ai.copy_requests (org_id, user_id, agent_id, event_id)
         VALUES ($1, $2, $3, $4) RETURNING request_id`,
        [ORG, as?.userId ?? globalThis.crypto.randomUUID(), agent, EVENT],
      );
      const requestId = r.rows[0]?.request_id as string;
      await seedCopy(pool, { requestId, orgId: ORG, reason: "no_text" });
      return `/v1/ai/copies/${requestId}`;
    },
    roles: ANALYSTS,
    expect: 200,
  },
  {
    method: "GET",
    path: "/v1/agents/:id/ai",
    url: async () => `/v1/agents/${agent}/ai`,
    roles: ANALYSTS,
    expect: 200,
  },
];

async function send(route: Route, as: Principal | null, csrf = true) {
  const url = await route.url(as);
  const code = as ? await freshCode(config, as.userId) : "000000";
  const body = route.body?.();
  const before = await rows();
  const res = await app.inject({
    method: route.method,
    url,
    cookies: as ? { cgsess: as.token } : undefined,
    headers: as && csrf ? { "x-csrf-token": `csrf-${as.token}` } : undefined,
    ...(body ? { payload: body.on === true ? { ...body, totp_code: code } : body } : {}),
  });
  const spent = as ? (await redis.exists(`totp:replay:${as.userId}:${code}`)) === 1 : false;
  return { res, spent, wrote: (await rows()) - before };
}

/** The rows the api may write in the schema `ai`, of this org. */
async function rows(): Promise<number> {
  const r = await pool.query<{ n: number }>(
    `SELECT ((SELECT count(*) FROM ai.switches WHERE org_id = $1)
             + (SELECT count(*) FROM ai.prices WHERE org_id = $1)
             + (SELECT count(*) FROM ai.copy_requests WHERE org_id = $1))::int AS n`,
    [ORG],
  );
  return r.rows[0]?.n ?? -1;
}

async function denials(as: Principal) {
  const r = await pool.query<{ detail: Record<string, string> }>(
    "SELECT detail FROM audit_log WHERE user_id = $1 AND action = 'access.denied' ORDER BY id",
    [as.userId],
  );
  return r.rows.map((row) => row.detail);
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = new pg.Pool({ connectionString: config.API_PG_URL });
  redis = new Redis(config.API_REDIS_URL);
  ({ app, close } = await buildTestApp(config));
  for (const role of ROLES) who[role] = await signedIn(config, ORG, role);
  agent = await seedAgent(pool, { orgId: ORG });
});
beforeEach(() => seedFunction(pool));
afterAll(async () => {
  await close?.();
  await redis?.quit();
  await pool?.end();
});

describe("triage_ac_014 — the roles of the AI's routes", () => {
  for (const route of ROUTES) {
    const label = `${route.method} ${route.path}`;

    test(`triage_ac_014 (roles) ${label}: 401 without a session, no-store`, async () => {
      const { res, wrote } = await send(route, null);
      expect(res.statusCode).toBe(401);
      expect(res.headers["cache-control"]).toBe("no-store");
      expect(wrote).toBe(0);
    });

    if (route.method === "POST") {
      test(`triage_ac_014 (roles) ${label}: 403 without the CSRF token, nothing written, the code not spent`, async () => {
        const { res, spent, wrote } = await send(route, who.admin, false);
        expect(res.statusCode).toBe(403);
        expect(res.json()).toEqual({ error: "forbidden" });
        expect(res.headers["cache-control"]).toBe("no-store");
        expect(spent).toBe(false);
        expect(wrote).toBe(0);
      });
    }

    for (const role of ROLES) {
      if (route.roles.includes(role)) {
        test(`triage_ac_014 (roles) ${label}: ${role} is answered, no-store`, async () => {
          const { res } = await send(route, who[role]);
          expect(res.statusCode, res.body).toBe(route.expect);
          expect(res.headers["cache-control"]).toBe("no-store");
        });
      } else {
        test(`triage_ac_014 (roles) ${label}: ${role} is refused, 403 with access.denied, nothing written, the code not spent`, async () => {
          const mark = (await denials(who[role])).length;
          const { res, spent, wrote } = await send(route, who[role]);
          expect(res.statusCode).toBe(403);
          expect(res.json()).toEqual({ error: "forbidden" });
          expect(res.headers["cache-control"]).toBe("no-store");
          expect(spent).toBe(false);
          expect(wrote).toBe(0);
          expect((await denials(who[role])).slice(mark)).toEqual([
            { reason: "role", route: `${route.method} ${route.path}` },
          ]);
        });
      }
    }
  }
});
