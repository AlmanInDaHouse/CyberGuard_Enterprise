import type pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test, vi } from "vitest";
import type { Config } from "../src/config.js";
import { getCgesEvents, getHeartbeats } from "./helpers/db.js";
import {
  type RenewAnswer,
  type RenewHarness,
  ageAgentCert,
  buildRenewRequest,
  postRenew,
  processEvent,
  startRenewHarness,
  withPair,
} from "./helpers/renew.js";
import {
  type Command,
  buildCommand,
  commandResult,
  commandState,
  databaseNowMs,
  enrolled,
  heartbeat,
  insertOrder,
  orderInsert,
  orderRow,
  statementsDuring,
} from "./helpers/response.js";
import {
  type AgentIdentity,
  buildSignedEnvelope,
  generateKeyPair,
  postHeartbeat,
} from "./helpers/test-client.js";
import {
  bootstrapChDatabase,
  createChDatabase,
  dropChDatabase,
  withChClient,
} from "./helpers/throwaway.js";

// responseingest_ac_001 — SPEC-037 §Data contracts §3 and §Operational §3: an answer to a request
// that passed every check of its agent carries the agent's own orders, unexpired and without
// outcome, in sequence, at most 8 and at most 48 KiB together; in a 200, and in the 503 and the
// 500 of a store that failed. It carries none for a body without `command_state`, for one going
// offline, in a refusal, or in a renewal's answer. `first_sent_at` is set once. With nothing
// changed it costs one read, and nothing for an older agent.

const CH_DB = "responseingest_ac_001";
const STATE = { command_state: commandState() };

let config: Config;
let harness: RenewHarness;
/** The harness's pool, which the test's own statements use too. */
let pool: pg.Pool;

beforeAll(async () => {
  config = inject("ingestConfig");
  harness = await startRenewHarness(config);
  pool = harness.services.pool;
});

afterAll(async () => {
  await harness?.close();
});

/** `sizes.length` kills for the agent, in sequence, each command's JSON of the bytes given. */
async function insertSized(agentId: string, sizes: number[]): Promise<Command[]> {
  const now = await databaseNowMs(pool);
  const commands: Command[] = [];
  for (const [i, size] of sizes.entries()) {
    const order = { agentId, sequence: i + 1, action: "kill" as const, imagePath: "" };
    const bare = buildCommand(order, now);
    const pad = size - Buffer.byteLength(JSON.stringify(bare));
    // Two bytes each in UTF-8, so that a bound counted in characters would let twice as much by.
    const command = buildCommand(
      { ...order, imagePath: "\u00f1".repeat(Math.floor(pad / 2)) + "x".repeat(pad % 2) },
      now,
    );
    expect(Buffer.byteLength(JSON.stringify(command))).toBe(size);
    const { text, values } = orderInsert(command);
    await pool.query(text, values);
    commands.push(command);
  }
  return commands;
}

describe("responseingest_ac_001 — the orders of an answer", () => {
  test("a 200 carries the agent's own orders, whole, unexpired and without outcome, in sequence", async () => {
    const identity = await enrolled(harness, config);
    const other = await enrolled(harness, config);
    const { agentId } = identity;
    // Written out of their order; the fourth has expired and the third has its outcome.
    const fifth = await insertOrder(pool, { agentId, sequence: 5, action: "release" });
    await insertOrder(pool, { agentId, sequence: 4, issuedInMs: -50_000, lifeMs: 1000 });
    const third = await insertOrder(pool, { agentId, sequence: 3 });
    await pool.query(
      "UPDATE response_orders SET outcome = 'done', outcome_at = now() WHERE command_id = $1",
      [third.command_id],
    );
    const second = await insertOrder(pool, {
      agentId,
      sequence: 2,
      action: "kill",
      imagePath: "C:\\Users\\\u00cd\u00f1igo\\\u5b9f\u9a13\\\u{1f9a4}.exe",
    });
    const first = await insertOrder(pool, { agentId, sequence: 1 });
    const others = await insertOrder(pool, { agentId: other.agentId, sequence: 1 });

    const answer = await heartbeat(harness, identity, { body: STATE });
    expect(answer).toEqual({
      status: 200,
      body: { status: "ok", commands: [first, second, fifth] },
    });
    expect((await heartbeat(harness, other, { body: STATE })).body.commands).toEqual([others]);
  });

  test("the member is absent when there is no order", async () => {
    const identity = await enrolled(harness, config);
    const answer = await heartbeat(harness, identity, { body: STATE });
    expect(answer).toEqual({ status: 200, body: { status: "ok" } });
  });

  test("at most 8, the lowest sequences first", async () => {
    const identity = await enrolled(harness, config);
    for (let sequence = 1; sequence <= 10; sequence++) {
      await insertOrder(pool, { agentId: identity.agentId, sequence });
    }
    const answer = await heartbeat(harness, identity, { body: STATE });
    expect(answer.body.commands?.map((c) => c.sequence)).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
    // The two left out were not sent, and say so.
    const unsent = await pool.query<{ sequence: string }>(
      `SELECT sequence FROM response_orders WHERE agent_id = $1 AND first_sent_at IS NULL
        ORDER BY sequence`,
      [identity.agentId],
    );
    expect(unsent.rows.map((r) => r.sequence)).toEqual(["9", "10"]);
  });

  test("at most 48 KiB of JSON together, in bytes; the first always fits", async () => {
    const KIB = 1024;
    // The array's brackets and its comma are of the 48 KiB.
    for (const [sizes, sent] of [
      [[40 * KIB], [1]],
      [
        [40 * KIB, 8 * KIB - 3],
        [1, 2],
      ],
      [[40 * KIB, 8 * KIB - 2], [1]],
      // An order that does not fit holds the later ones back, so that they are not passed over
      // by the agent's sequence.
      [[20 * KIB, 30 * KIB, KIB], [1]],
    ]) {
      const identity = await enrolled(harness, config);
      const commands = await insertSized(identity.agentId, sizes as number[]);
      const answer = await heartbeat(harness, identity, { body: STATE });
      expect(answer.status).toBe(200);
      expect(answer.body.commands, String(sizes)).toEqual(commands.slice(0, sent?.length));
      expect(Buffer.byteLength(JSON.stringify(answer.body.commands))).toBeLessThanOrEqual(48 * KIB);
    }
  });

  test("one that no answer can hold is logged and passed over, and the next ones go", async () => {
    const identity = await enrolled(harness, config);
    const [large, next] = await insertSized(identity.agentId, [48 * 1024 - 1, 2048]);
    const answer = await heartbeat(harness, identity, { body: STATE });
    expect(answer.body.commands).toEqual([next]);
    expect(await orderRow(pool, String(large?.command_id))).toMatchObject({ first_sent_at: null });
    expect(harness.logs.filter((l) => l.msg === "response order too large to send")).toEqual([
      expect.objectContaining({
        level: 50,
        agent_id: identity.agentId,
        command_id: large?.command_id,
      }),
    ]);
  });

  test("first_sent_at is set once, by the database's clock, and an order goes on being sent", async () => {
    const identity = await enrolled(harness, config);
    const order = await insertOrder(pool, { agentId: identity.agentId, sequence: 1 });
    expect((await orderRow(pool, order.command_id)).first_sent_at).toBeNull();
    const before = await databaseNowMs(pool);
    expect((await heartbeat(harness, identity, { body: STATE })).body.commands).toEqual([order]);
    const first = (await orderRow(pool, order.command_id)).first_sent_at as Date;
    expect(first.getTime()).toBeGreaterThanOrEqual(before - 1000);
    expect((await heartbeat(harness, identity, { body: STATE })).body.commands).toEqual([order]);
    expect((await orderRow(pool, order.command_id)).first_sent_at).toEqual(first);
  });

  test("an order reported in the same body is not sent again", async () => {
    const identity = await enrolled(harness, config);
    const order = await insertOrder(pool, { agentId: identity.agentId, sequence: 1 });
    const next = await insertOrder(pool, { agentId: identity.agentId, sequence: 2 });
    const answer = await heartbeat(harness, identity, {
      body: {
        command_state: commandState({ last_sequence: 1 }),
        command_results: [commandResult(order.command_id)],
      },
    });
    expect(answer.body.commands).toEqual([next]);
  });
});

describe("responseingest_ac_001 — a store that failed", () => {
  /** A listener whose ClickHouse database is its own, so that a table can be taken from it. */
  let failing: RenewHarness;

  beforeAll(async () => {
    await createChDatabase(config, CH_DB);
    await bootstrapChDatabase(config, CH_DB);
    failing = await startRenewHarness({ ...config, INGEST_CH_DB: CH_DB });
  });

  afterAll(async () => {
    await failing?.close();
    await dropChDatabase(config, CH_DB);
  });

  /** Runs `body` with `table` away from the listener's database. */
  async function without(table: string, body: () => Promise<void>): Promise<void> {
    const rename = (from: string, to: string) =>
      withChClient(config, CH_DB, (ch) =>
        ch.command({ query: `RENAME TABLE ${from} TO ${to}` }).then(() => undefined),
      );
    await rename(table, `${table}_away`);
    try {
      await body();
    } finally {
      await rename(`${table}_away`, table);
    }
  }

  async function ordered(): Promise<{ identity: AgentIdentity; order: Command }> {
    const identity = await enrolled(harness, config);
    return { identity, order: await insertOrder(pool, { agentId: identity.agentId, sequence: 1 }) };
  }

  test("the 503 of a heartbeat ClickHouse did not store", async () => {
    const { identity, order } = await ordered();
    await without("heartbeats", async () => {
      expect(await heartbeat(failing, identity, { body: STATE })).toEqual({
        status: 503,
        body: { error: "unavailable", commands: [order] },
      });
    });
    expect((await orderRow(pool, order.command_id)).first_sent_at).not.toBeNull();
  });

  test("the 500 of events ClickHouse did not store", async () => {
    const { identity, order } = await ordered();
    const events = [processEvent(globalThis.crypto.randomUUID())];
    await without("cges_events", async () => {
      expect(await heartbeat(failing, identity, { body: STATE, events })).toEqual({
        status: 500,
        body: { error: "cges_events insert failed", commands: [order] },
      });
    });
  });

  test("the 503 of a ClickHouse lost before the events, with its Retry-After", async () => {
    const { identity, order } = await ordered();
    const events = [processEvent(globalThis.crypto.randomUUID())];
    const ch = failing.services.ch;
    const insert = ch.insert.bind(ch);
    const spy = vi
      .spyOn(ch, "insert")
      .mockImplementation((params) =>
        params.table === "cges_events"
          ? Promise.reject(Object.assign(new Error("connect"), { code: "ECONNREFUSED" }))
          : insert(params),
      );
    try {
      expect(await heartbeat(failing, identity, { body: STATE, events })).toEqual({
        status: 503,
        retryAfter: "5",
        body: { error: "cges_events persistence unavailable; retry", commands: [order] },
      });
    } finally {
      spy.mockRestore();
    }
  });

  test("the 503 of a ClickHouse nothing listens for", async () => {
    const { identity, order } = await ordered();
    const down = await startRenewHarness({ ...config, INGEST_CH_URL: "http://127.0.0.1:1" });
    try {
      expect(await heartbeat(down, identity, { body: STATE })).toEqual({
        status: 503,
        body: { error: "unavailable", commands: [order] },
      });
    } finally {
      await down.close();
    }
  });

  test("the 503 of a promotion Postgres did not record", async () => {
    const current = await enrolled(harness, config);
    const old = await ageAgentCert(config, harness.ca, current, 40);
    const newKeys = await generateKeyPair();
    const renewal = await postRenew(harness.heartbeatUrl, {
      caCertPem: harness.caCertPem,
      identity: old,
      envelope: await buildRenewRequest(old, newKeys),
    });
    const pending = (JSON.parse(renewal.bodyText) as RenewAnswer).client_certificate;
    const fresh = await withPair(old, pending, newKeys);
    const order = await insertOrder(pool, { agentId: fresh.agentId, sequence: 1 });
    await statementsDuring(
      harness,
      async () => {
        expect(await heartbeat(harness, fresh, { body: STATE })).toEqual({
          status: 503,
          body: { error: "unavailable", commands: [order] },
        });
      },
      (text) => text.includes("SET last_seen = now()"),
    );
  });

  test.each([
    ["the orders' read", "SELECT", "FROM response_orders"],
    ["the mark of the first send", "UPDATE response_orders", "first_sent_at"],
  ])("a failure of %s is logged, and the request goes on without orders", async (_name, a, b) => {
    const { identity, order } = await ordered();
    const event = processEvent(globalThis.crypto.randomUUID());
    const logged = harness.logs.length;
    await statementsDuring(
      harness,
      async () => {
        expect(await heartbeat(harness, identity, { body: STATE, events: [event] })).toEqual({
          status: 200,
          body: { status: "ok" },
        });
      },
      (text) => text.includes(a) && text.includes(b),
    );
    expect(harness.logs.slice(logged).filter((l) => l.msg === "response orders not read")).toEqual([
      expect.objectContaining({ level: 50, agent_id: identity.agentId }),
    ]);
    expect(await getHeartbeats(config, identity.agentId)).toHaveLength(1);
    expect(await getCgesEvents(config, identity.agentId)).toHaveLength(1);
    expect((await orderRow(pool, order.command_id)).first_sent_at).toBeNull();
  });
});

describe("responseingest_ac_001 — the answers that carry no order", () => {
  async function ordered(): Promise<{ identity: AgentIdentity; order: Command }> {
    const identity = await enrolled(harness, config);
    return { identity, order: await insertOrder(pool, { agentId: identity.agentId, sequence: 1 }) };
  }

  async function notSent(order: Command): Promise<void> {
    expect((await orderRow(pool, order.command_id)).first_sent_at).toBeNull();
  }

  test("a body without command_state, which an older agent sends", async () => {
    const { identity, order } = await ordered();
    expect(await heartbeat(harness, identity)).toEqual({ status: 200, body: { status: "ok" } });
    await notSent(order);
  });

  test("a body going offline", async () => {
    const { identity, order } = await ordered();
    const answer = await heartbeat(harness, identity, { status: "going_offline", body: STATE });
    expect(answer).toEqual({ status: 200, body: { status: "ok" } });
    await notSent(order);
  });

  test("a revoked agent's", async () => {
    const { identity, order } = await ordered();
    await pool.query(
      "UPDATE agents SET revoked_at = now(), revocation_reason = 'test' WHERE agent_id = $1",
      [identity.agentId],
    );
    expect(await heartbeat(harness, identity, { body: STATE })).toEqual({
      status: 403,
      body: { error: "agent_revoked" },
    });
    await notSent(order);
  });

  test("a refusal of the time, of the signature and of the nonce", async () => {
    const { identity, order } = await ordered();
    const sentAt = new Date(Date.now() - 6 * 60_000).toISOString();
    expect(await heartbeat(harness, identity, { body: STATE, sentAt })).toEqual({
      status: 422,
      body: { error: "stale_timestamp" },
    });
    const envelope = await buildSignedEnvelope(identity, { body: STATE });
    const tampered = await postHeartbeat(harness.heartbeatUrl, {
      caCertPem: harness.caCertPem,
      identity,
      envelope,
      tamperSignature: true,
    });
    expect([tampered.status, tampered.bodyText]).toEqual([401, '{"error":"bad_signature"}']);
    // Its nonce is spent: the same envelope, well signed, is a replay.
    const replayed = await postHeartbeat(harness.heartbeatUrl, {
      caCertPem: harness.caCertPem,
      identity,
      envelope,
    });
    expect([replayed.status, replayed.bodyText]).toEqual([409, '{"error":"replay"}']);
    await notSent(order);
  });

  test("a renewal's", async () => {
    const { identity, order } = await ordered();
    const old = await ageAgentCert(config, harness.ca, identity, 40);
    const renewal = await postRenew(harness.heartbeatUrl, {
      caCertPem: harness.caCertPem,
      identity: old,
      envelope: await buildRenewRequest(old, await generateKeyPair()),
    });
    expect(renewal.status, renewal.bodyText).toBe(200);
    expect(Object.keys(JSON.parse(renewal.bodyText)).sort()).toEqual([
      "agent_id",
      "client_certificate",
      "envelope_version",
      "expires_at",
      "issued_at",
    ]);
    await notSent(order);
  });
});

describe("responseingest_ac_001 — what it costs (NFR-037-003)", () => {
  /** The statements of a heartbeat, but the read of the agent's row and its last update. */
  async function added(identity: AgentIdentity, body?: Record<string, unknown>) {
    const texts = await statementsDuring(harness, async () => {
      const answer = await heartbeat(harness, identity, body === undefined ? {} : { body });
      expect(answer.status).toBe(200);
    });
    expect(texts[0]).toContain("FROM agents");
    expect(texts.at(-1)).toContain("SET last_seen = now()");
    return texts.slice(1, -1);
  }

  test("one read while nothing changes, and nothing for an older agent", async () => {
    const identity = await enrolled(harness, config);
    expect(await added(identity)).toEqual([]);
    const body = { command_state: commandState({ last_sequence: 3 }) };
    // The first body with the state writes it.
    expect(await added(identity, body)).toHaveLength(2);
    const [read, ...rest] = await added(identity, body);
    expect(rest).toEqual([]);
    expect(read).toContain("FROM response_orders");
    // An order sent already, still without outcome, is read and marked no more.
    await insertOrder(pool, { agentId: identity.agentId, sequence: 4 });
    expect(await added(identity, body)).toHaveLength(2);
    expect(await added(identity, body)).toHaveLength(1);
  });

  test("the read goes by the index of the orders without outcome", async () => {
    const identity = await enrolled(harness, config);
    let read = "";
    await statementsDuring(harness, async () => {
      await heartbeat(harness, identity, { body: STATE });
    }).then((texts) => {
      read = texts.find((t) => t.includes("FROM response_orders")) ?? "";
    });
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      // 1,000 agents with 20 past orders each, 2 of them never reported.
      await client.query(
        `INSERT INTO agents (agent_id, org_id, pubkey, cert_pem, expires_at)
         SELECT gen_random_uuid(), 'nfr-037-003', '\\x00', 'c', now() + interval '1 day'
           FROM generate_series(1, 1000)`,
      );
      await client.query("SET LOCAL session_replication_role = replica");
      await client.query(
        `INSERT INTO response_orders
           (command_id, org_id, agent_id, sequence, action, command, reason, ordered_by, issued_at,
            expires_at, created_at, created_by_role, outcome, outcome_at, recorded_at)
         SELECT gen_random_uuid(), a.org_id, a.agent_id, s, 'isolate', '{}', 'r',
                gen_random_uuid(), now(), now() - interval '1 day', now(), 'cg_api',
                CASE WHEN s > 2 THEN 'done' END, CASE WHEN s > 2 THEN now() END,
                CASE WHEN s > 2 THEN now() END
           FROM agents a, generate_series(1, 20) AS s WHERE a.org_id = 'nfr-037-003'`,
      );
      await client.query("ANALYZE response_orders");
      const plan = await client.query<{ "QUERY PLAN": string }>(`EXPLAIN (ANALYZE) ${read}`, [
        identity.agentId,
      ]);
      const text = plan.rows.map((r) => r["QUERY PLAN"]).join("\n");
      expect(text).toContain("response_orders_pending");
      expect(text).not.toContain("Seq Scan");
    } finally {
      await client.query("ROLLBACK");
      client.release();
    }
  });
});
