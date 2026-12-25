import type { FastifyInstance } from "fastify";
import { Redis } from "ioredis";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { ensureCommandKey } from "../src/response/key.js";
import { buildTestApp, freshCode } from "./helpers/db.js";
import {
  type Principal,
  type Submission,
  ordersOf,
  request,
  seedAgent,
  seedLaunch,
  signedIn,
} from "./helpers/response.js";

// responseapi_ac_002, the orders' half — SPEC-037 §Operational §2: an isolation, a release and the
// end of a process each take a fresh code of the session's user. A wrong code and a used one answer
// `403 totp_rejected`, make no order and write one row of the act's own action, outcome `denied`,
// with no target and no detail; the sixth in 15 minutes answers `429`; the session stands. The code
// is checked before the hosts and the event, and one code is one submission, whatever its hosts.
// (The acts on users: responseapi-ac-002-user-acts.test.ts, on the same counter.)

const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `responseapi-002-orders-${PREFIX}`;
const WRONG = "000000";
const ACTS = ["isolate", "release", "kill"] as const;
type Act = (typeof ACTS)[number];

let config: Config;
let pool: pg.Pool;
let redis: Redis;
let app: FastifyInstance;
let close: () => Promise<void>;
let keyId = "";

/** A host that takes orders, and the start of a process on it. */
async function host(): Promise<{ agentId: string; eventId: string }> {
  const agentId = await seedAgent(pool, { orgId: ORG, keyId });
  return { agentId, eventId: await seedLaunch(config, { orgId: ORG, agentId }) };
}

function send(
  who: Principal,
  act: Act,
  on: { agentId: string; eventId: string },
  code: string | undefined,
) {
  return request(app, who, "POST", `/v1/response/${act}`, {
    ...(act === "kill" ? { event_id: on.eventId } : { agent_ids: [on.agentId] }),
    reason: "the code's test",
    ...(code === undefined ? {} : { totp_code: code }),
  });
}

async function auditOf(who: Principal) {
  const r = await pool.query<Record<string, unknown>>(
    `SELECT action, outcome, target_id, detail, org_id FROM audit_log
      WHERE user_id = $1 ORDER BY id`,
    [who.userId],
  );
  return r.rows;
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = new pg.Pool({ connectionString: config.API_PG_URL });
  redis = new Redis(config.API_REDIS_URL);
  ({ app, close } = await buildTestApp(config));
  keyId = (await ensureCommandKey(pool, config.API_FORENSIC_PASSPHRASE)).id;
});
afterAll(async () => {
  await close?.();
  await redis?.quit();
  await pool?.end();
});

describe.each(ACTS)("responseapi_ac_002 — %s", (act) => {
  test("with no code, or one that is not six digits, is a 400 that counts and writes nothing", async () => {
    const who = await signedIn(config, ORG);
    const on = await host();
    for (const code of [undefined, "", "12345", "1234567", "12345a"]) {
      const res = await send(who, act, on, code);
      expect(res.statusCode, String(code)).toBe(400);
      expect(res.json()).toEqual({ error: "bad_request" });
    }
    expect(await redis.exists(`rl:order:${who.userId}`)).toBe(0);
    expect(await auditOf(who)).toEqual([]);
    expect(await ordersOf(pool, on.agentId)).toEqual([]);
  });

  test("a wrong code is 403 totp_rejected: no order, one denied row without a target, the session standing", async () => {
    const who = await signedIn(config, ORG);
    const on = await host();
    const res = await send(who, act, on, WRONG);
    expect(res.statusCode, res.body).toBe(403);
    expect(res.json()).toEqual({ error: "totp_rejected" });
    expect(res.headers["cache-control"]).toBe("no-store");
    expect(await ordersOf(pool, on.agentId)).toEqual([]);
    expect(await auditOf(who)).toEqual([
      { action: `response.${act}`, outcome: "denied", target_id: null, detail: null, org_id: ORG },
    ]);
    const right = await send(who, act, on, await freshCode(config, who.userId));
    expect(right.statusCode, right.body).toBe(act === "kill" ? 201 : 200);
  });

  test("a right code orders once: the same code again is refused and makes no second order", async () => {
    const who = await signedIn(config, ORG);
    const on = await host();
    const code = await freshCode(config, who.userId);
    expect((await send(who, act, on, code)).statusCode).toBe(act === "kill" ? 201 : 200);
    expect(await redis.exists(`rl:order:${who.userId}`)).toBe(0);
    const again = await send(who, act, on, code);
    expect(again.statusCode).toBe(403);
    expect(again.json()).toEqual({ error: "totp_rejected" });
    expect(await ordersOf(pool, on.agentId)).toHaveLength(1);
    expect((await auditOf(who)).map((r) => r.outcome)).toEqual(["ok", "denied"]);
  });

  test("a disabled user's code is refused as a wrong one, whatever session outlived it", async () => {
    const who = await signedIn(config, ORG);
    const on = await host();
    await pool.query("UPDATE users SET status = 'disabled' WHERE user_id = $1", [who.userId]);
    const res = await send(who, act, on, await freshCode(config, who.userId));
    expect(res.statusCode).toBe(403);
    expect(res.json()).toEqual({ error: "totp_rejected" });
    expect(await ordersOf(pool, on.agentId)).toEqual([]);
  });
});

describe("responseapi_ac_002 — the orders together", () => {
  test("after five refused codes, of any act, the sixth is a 429 with a right code, unspent and unrecorded", async () => {
    const who = await signedIn(config, ORG);
    const on = await host();
    for (const act of ["isolate", "release", "kill", "isolate", "kill"] as const) {
      expect((await send(who, act, on, WRONG)).statusCode).toBe(403);
    }
    const code = await freshCode(config, who.userId);
    for (const act of ACTS) {
      const res = await send(who, act, on, code);
      expect(res.statusCode).toBe(429);
      expect(res.json()).toEqual({ error: "rate_limited" });
    }
    expect(await redis.exists(`totp:replay:${who.userId}:${code}`)).toBe(0);
    expect(await ordersOf(pool, on.agentId)).toEqual([]);
    expect(await auditOf(who)).toHaveLength(5);
  });

  test("the counter is the acts' on users too", async () => {
    const who = await signedIn(config, ORG, "admin");
    const on = await host();
    for (let i = 0; i < 5; i++)
      expect((await send(who, "isolate", on, WRONG)).statusCode).toBe(403);
    const invite = await request(app, who, "POST", "/v1/users", {
      email: `blocked-${PREFIX}@responseapi002.test`,
      role: "analyst",
      totp_code: await freshCode(config, who.userId),
    });
    expect(invite.statusCode).toBe(429);
  });

  test("one code is one submission, for three hosts too; two at once with one code, one orders", async () => {
    const who = await signedIn(config, ORG);
    const hosts = [await host(), await host(), await host()];
    const code = await freshCode(config, who.userId);
    const body = {
      agent_ids: hosts.map((h) => h.agentId),
      reason: "three hosts",
      totp_code: code,
    };
    const answers = await Promise.all(
      [1, 2].map(() => request(app, who, "POST", "/v1/response/isolate", body)),
    );
    expect(answers.map((r) => r.statusCode).sort()).toEqual([200, 403]);
    const ordered = answers.find((r) => r.statusCode === 200)?.json() as Submission;
    expect(ordered.items.map((item) => item.refused)).toEqual([null, null, null]);
    for (const h of hosts) expect(await ordersOf(pool, h.agentId)).toHaveLength(1);
  });

  test("the code comes before the host and the event: a wrong one says nothing of either", async () => {
    const who = await signedIn(config, ORG);
    const nobody = {
      agentId: globalThis.crypto.randomUUID(),
      eventId: globalThis.crypto.randomUUID(),
    };
    for (const act of ACTS) {
      const res = await send(who, act, nobody, WRONG);
      expect(res.json()).toEqual({ error: "totp_rejected" });
    }
  });

  test("a body its schema refuses spends no code", async () => {
    const who = await signedIn(config, ORG);
    const { agentId, eventId } = await host();
    const code = await freshCode(config, who.userId);
    const hosts = { agent_ids: [agentId], reason: "r" };
    const malformed: [Act, Record<string, unknown>][] = [
      ["isolate", { ...hosts, agent_ids: [] }],
      ["isolate", { ...hosts, agent_ids: ["not-a-uuid"] }],
      ["isolate", { ...hosts, agent_ids: [agentId, agentId] }],
      ["release", { ...hosts, agent_ids: [agentId, agentId.toUpperCase()] }],
      [
        "isolate",
        { ...hosts, agent_ids: Array.from({ length: 101 }, () => globalThis.crypto.randomUUID()) },
      ],
      ["release", { ...hosts, reason: "" }],
      ["release", { ...hosts, reason: "x".repeat(501) }],
      ["release", { ...hosts, reason: `nul${String.fromCharCode(0)}byte` }],
      ["isolate", { ...hosts, event_id: eventId }],
      // A process is named by its event, never by a pid or a path (§Operational §2).
      ["kill", { event_id: eventId, reason: "r", pid: 4312 }],
      ["kill", { event_id: eventId, reason: "r", image_path: "C:\\x.exe" }],
      ["kill", { agent_ids: [agentId], reason: "r" }],
      ["kill", { event_id: "not-a-uuid", reason: "r" }],
    ];
    for (const [act, body] of malformed) {
      const res = await request(app, who, "POST", `/v1/response/${act}`, {
        ...body,
        totp_code: code,
      });
      expect(res.statusCode, `${act} ${JSON.stringify(body).slice(0, 120)}`).toBe(400);
    }
    expect(await ordersOf(pool, agentId)).toEqual([]);
    const res = await request(app, who, "POST", "/v1/response/isolate", {
      ...hosts,
      totp_code: code,
    });
    expect(res.statusCode, res.body).toBe(200);
  });
});
