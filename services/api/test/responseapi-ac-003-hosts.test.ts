import type { FastifyInstance } from "fastify";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { ensureCommandKey } from "../src/response/key.js";
import { buildTestApp } from "./helpers/db.js";
import {
  type Principal,
  type Submission,
  ordersOf,
  seedAgent,
  seedOrder,
  signedIn,
  submit,
} from "./helpers/response.js";

// responseapi_ac_003 — SPEC-037 §Data contracts §7 and §Operational §2: a submission on several
// hosts makes one order per host, each in its own transaction, and answers one item per id in the
// request's order, an order or a code. An agent's sequence is one more than the greater of its
// highest order and the last it reported; two orders at once take two.

const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `responseapi-003-${PREFIX}`;
const OTHER_ORG = `${ORG}-other`;
const OTHER_KEY = `sha256:${"cd".repeat(32)}`;

let config: Config;
let pool: pg.Pool;
let app: FastifyInstance;
let close: () => Promise<void>;
let keyId = "";
let analyst: Principal;

const ready = (extra: { sequence?: number; orgId?: string } = {}) =>
  seedAgent(pool, { orgId: ORG, keyId, ...extra });

async function isolate(agentIds: string[], act: "isolate" | "release" = "isolate") {
  const res = await submit(config, app, analyst, act, { agent_ids: agentIds });
  expect(res.statusCode, res.body).toBe(200);
  return (res.json() as Submission).items;
}

const sequencesOf = async (agentId: string) =>
  (await ordersOf(pool, agentId)).map((o) => Number(o.sequence));

/** While `body` runs, the first `times` inserts of an order for `agentId` meet the constraint two
 *  orders at once meet, as if another had just taken the sequence; with another `code`, that
 *  failure of the store instead. */
async function colliding(
  agentId: string,
  times: number,
  body: () => Promise<void>,
  code = "23505",
): Promise<number> {
  const name = `test_collision_${globalThis.crypto.randomUUID().slice(0, 8)}`;
  await pool.query(`CREATE SEQUENCE public.${name}`);
  await pool.query(`
    CREATE FUNCTION public.${name}_fn() RETURNS trigger LANGUAGE plpgsql AS $f$
    BEGIN
      IF NEW.agent_id = '${agentId}' AND nextval('public.${name}') <= ${times} THEN
        RAISE EXCEPTION 'another order took the sequence'
          USING ERRCODE = '${code}', CONSTRAINT = 'response_orders_agent_sequence';
      END IF;
      RETURN NEW;
    END $f$`);
  await pool.query(`CREATE TRIGGER ${name} BEFORE INSERT ON ingest.response_orders
    FOR EACH ROW EXECUTE FUNCTION public.${name}_fn()`);
  try {
    await body();
    // A sequence's values survive the transactions that failed: the inserts tried.
    const r = await pool.query<{ n: number }>(
      `SELECT CASE WHEN is_called THEN last_value ELSE 0 END::int AS n FROM public.${name}`,
    );
    return r.rows[0]?.n ?? -1;
  } finally {
    await pool.query(`DROP TRIGGER ${name} ON ingest.response_orders`);
    await pool.query(`DROP FUNCTION public.${name}_fn()`);
    await pool.query(`DROP SEQUENCE public.${name}`);
  }
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = new pg.Pool({ connectionString: config.API_PG_URL });
  ({ app, close } = await buildTestApp(config));
  keyId = (await ensureCommandKey(pool, config.API_FORENSIC_PASSPHRASE)).id;
  analyst = await signedIn(config, ORG);
});
afterAll(async () => {
  await close?.();
  await pool?.end();
});

describe("responseapi_ac_003 — several hosts", () => {
  test("of five, one ready, one revoked, one without the channel, one without a key and one of another org: one order and four codes", async () => {
    const hosts = {
      revoked: await seedAgent(pool, { orgId: ORG, keyId, revoked: true }),
      noChannel: await seedAgent(pool, { orgId: ORG }),
      ready: await ready(),
      noKey: await seedAgent(pool, { orgId: ORG, keyId: null }),
      elsewhere: await ready({ orgId: OTHER_ORG }),
    };
    const items = await isolate(Object.values(hosts));
    expect(items.map(({ agent_id, refused }) => ({ agent_id, refused }))).toEqual([
      { agent_id: hosts.revoked, refused: "agent_revoked" },
      { agent_id: hosts.noChannel, refused: "no_channel" },
      { agent_id: hosts.ready, refused: null },
      { agent_id: hosts.noKey, refused: "no_key" },
      { agent_id: hosts.elsewhere, refused: "unknown_agent" },
    ]);
    for (const { agent_id, order, refused } of items) {
      expect(order === null, refused ?? "ordered").toBe(refused !== null);
      expect(await ordersOf(pool, agent_id)).toHaveLength(refused === null ? 1 : 0);
    }
    expect(items[2]?.order).toMatchObject({ agent_id: hosts.ready, action: "isolate" });
  });

  test("an agent of another key, and one no org has, are refused by their own codes", async () => {
    const other = await seedAgent(pool, { orgId: ORG, keyId: OTHER_KEY });
    const nobody = globalThis.crypto.randomUUID();
    const items = await isolate([other, nobody], "release");
    expect(items).toEqual([
      { agent_id: other, order: null, refused: "other_key" },
      { agent_id: nobody, order: null, refused: "unknown_agent" },
    ]);
  });

  test("100 hosts are ordered at once, the ids read in lowercase", async () => {
    const agent = await ready();
    const ids = [
      agent.toUpperCase(),
      ...Array.from({ length: 99 }, () => globalThis.crypto.randomUUID()),
    ];
    const items = await isolate(ids);
    expect(items.map((item) => item.agent_id)).toEqual(ids.map((id) => id.toLowerCase()));
    expect(items[0]?.order?.agent_id).toBe(agent);
  });

  test("a host is ordered however long it has been silent", async () => {
    const agent = await ready();
    await pool.query(
      "UPDATE ingest.agents SET last_seen = now() - interval '30 days' WHERE agent_id = $1",
      [agent],
    );
    expect((await isolate([agent]))[0]?.refused).toBeNull();
  });

  test("16 orders with no outcome and not expired are too many; the ended and the expired do not count", async () => {
    const agent = await ready();
    const past = {
      createdAt: "now() - interval '1 hour'",
      expiresAt: "now() - interval '45 minutes'",
    };
    for (let i = 1; i <= 15; i++)
      await seedOrder(config, { orgId: ORG, agentId: agent, sequence: i });
    for (let i = 16; i <= 20; i++) {
      await seedOrder(config, { orgId: ORG, agentId: agent, sequence: i, outcome: "done" });
      await seedOrder(config, { orgId: ORG, agentId: agent, sequence: i + 10, ...past });
    }
    expect((await isolate([agent]))[0]?.refused).toBeNull();
    expect((await isolate([agent]))[0]).toEqual({
      agent_id: agent,
      order: null,
      refused: "too_many_pending",
    });
    expect((await sequencesOf(agent)).at(-1)).toBe(31);
  });
});

describe("responseapi_ac_003 — the sequence", () => {
  test("an agent's orders count from one, or from the last it reported", async () => {
    const fresh = await ready();
    await isolate([fresh]);
    await isolate([fresh], "release");
    expect(await sequencesOf(fresh)).toEqual([1, 2]);
    // As after a restore: the agent's mark is above every order the database holds.
    const restored = await ready({ sequence: 41 });
    await seedOrder(config, {
      orgId: ORG,
      agentId: restored,
      sequence: 7,
      outcome: "done",
    });
    await isolate([restored]);
    await isolate([restored]);
    expect(await sequencesOf(restored)).toEqual([7, 42, 43]);
  });

  test("two orders at once for one host take two sequences", async () => {
    const agent = await ready();
    const others = [await signedIn(config, ORG, "admin"), await signedIn(config, ORG)];
    const answers = await Promise.all(
      others.map((who, i) =>
        submit(config, app, who, i === 0 ? "isolate" : "release", { agent_ids: [agent] }),
      ),
    );
    const orders = answers.map((r) => (r.json() as Submission).items[0]?.order);
    expect(orders.every((order) => order !== null)).toBe(true);
    expect(await sequencesOf(agent)).toEqual([1, 2]);
  });

  test("an order that met another is tried again, three times in all", async () => {
    const agent = await ready();
    const tried = await colliding(agent, 2, async () => {
      expect((await isolate([agent]))[0]?.order?.agent_id).toBe(agent);
    });
    expect(tried).toBe(3);
    expect(await sequencesOf(agent)).toEqual([1]);
  });

  test("then the host is unavailable, with no order, and the others are ordered", async () => {
    const agent = await ready();
    const [before, after] = [await ready(), await ready()];
    const tried = await colliding(agent, 99, async () => {
      const items = await isolate([before, agent, after]);
      expect(items.map((item) => item.refused)).toEqual([null, "unavailable", null]);
      expect(items[1]).toEqual({ agent_id: agent, order: null, refused: "unavailable" });
    });
    expect(tried).toBe(3);
    expect(await sequencesOf(agent)).toEqual([]);
    expect(await sequencesOf(before)).toEqual([1]);
    expect(await sequencesOf(after)).toEqual([1]);
    const audit = await pool.query("SELECT 1 FROM audit_log WHERE target_id = $1", [agent]);
    expect(audit.rows).toEqual([]);
  });

  test("a host whose agent reports the last sequence there is cannot be ordered, and stops no other", async () => {
    // Whoever is SYSTEM on a host can have its agent report any sequence.
    const spent = await ready({ sequence: Number.MAX_SAFE_INTEGER });
    const [before, after] = [await ready(), await ready()];
    const items = await isolate([before, spent, after]);
    expect(items.map((item) => item.refused)).toEqual([null, "unavailable", null]);
    expect(await sequencesOf(spent)).toEqual([]);
    expect(await sequencesOf(before)).toEqual([1]);
    expect(await sequencesOf(after)).toEqual([1]);
  });

  test("a store that fails leaves that host and the ones after it unavailable, untried", async () => {
    const [before, agent, after] = [await ready(), await ready(), await ready()];
    const tried = await colliding(
      agent,
      99,
      async () => {
        const items = await isolate([before, agent, after]);
        expect(items.map((item) => item.agent_id)).toEqual([before, agent, after]);
        expect(items.map((item) => item.refused)).toEqual([null, "unavailable", "unavailable"]);
        expect(items[0]?.order?.agent_id).toBe(before);
      },
      // disk_full
      "53100",
    );
    expect(tried).toBe(1);
    expect(await sequencesOf(before)).toEqual([1]);
    expect(await sequencesOf(agent)).toEqual([]);
    expect(await sequencesOf(after)).toEqual([]);
  });
});
