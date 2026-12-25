import type pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { getCgesEvents, getHeartbeats } from "./helpers/db.js";
import { type RenewHarness, processEvent, startRenewHarness } from "./helpers/renew.js";
import {
  KEY_ID,
  channelRow,
  commandResult,
  commandState,
  databaseNowMs,
  enrolled,
  heartbeat,
  insertOrder,
  orderRow,
  statementsDuring,
} from "./helpers/response.js";

// responseingest_ac_003 — SPEC-037 §Data contracts §2 and §4, §Operational §3: the agent's row
// follows the `command_state` of its bodies, with ClickHouse down too, and is written only when a
// value changes, `command_state_at` the database's time of that change. A refusal for the
// signature sets `command_signature_refused_at` and is logged at `error`, whatever its id: a
// forged order has no row. A state of another form is logged and not written, and neither the
// request nor the orders wait for it: the agent is ours and signed it, so it is a defect or a
// newer agent's word, and its events, its reports and a release matter more than the state.

const SINCE = "2026-12-25T09:59:58.765Z";
const EMPTY = {
  command_key_id: null,
  command_sequence: null,
  isolation: null,
  isolation_since: null,
  command_state_at: null,
  command_signature_refused_at: null,
};

let config: Config;
let harness: RenewHarness;
let pool: pg.Pool;

beforeAll(async () => {
  config = inject("ingestConfig");
  harness = await startRenewHarness(config);
  pool = harness.services.pool;
});

afterAll(async () => {
  await harness?.close();
});

describe("responseingest_ac_003 — the state", () => {
  test("the columns follow the body, and stay empty for an agent without the channel", async () => {
    const identity = await enrolled(harness, config);
    const { agentId } = identity;
    expect((await heartbeat(harness, identity)).status).toBe(200);
    expect(await channelRow(pool, agentId)).toEqual(EMPTY);

    const before = await databaseNowMs(pool);
    for (const [state, columns] of [
      [
        commandState(),
        { command_key_id: KEY_ID, command_sequence: "0", isolation: "none", isolation_since: null },
      ],
      [
        commandState({
          last_sequence: Number.MAX_SAFE_INTEGER,
          isolation: "isolated",
          isolation_since: SINCE,
        }),
        {
          command_key_id: KEY_ID,
          command_sequence: "9007199254740991",
          isolation: "isolated",
          isolation_since: new Date(SINCE),
        },
      ],
      // The pin removed, and the filters unreadable.
      [
        commandState({ key_id: null, last_sequence: 5, isolation: "unknown" }),
        {
          command_key_id: null,
          command_sequence: "5",
          isolation: "unknown",
          isolation_since: null,
        },
      ],
    ] as const) {
      const answer = await heartbeat(harness, identity, { body: { command_state: state } });
      expect(answer).toEqual({ status: 200, body: { status: "ok" } });
      const row = await channelRow(pool, agentId);
      expect(row).toMatchObject({ ...columns, command_signature_refused_at: null });
      expect(row.command_state_at?.getTime()).toBeGreaterThanOrEqual(before - 1000);
    }
  });

  test("each of the six states is taken", async () => {
    const identity = await enrolled(harness, config);
    for (const isolation of [
      "none",
      "isolated",
      "partial",
      "released_locally",
      "undone",
      "unknown",
    ]) {
      const state = commandState({ isolation, isolation_since: SINCE });
      await heartbeat(harness, identity, { body: { command_state: state } });
      expect((await channelRow(pool, identity.agentId)).isolation).toBe(isolation);
    }
  });

  test("they are written only when a value changes", async () => {
    const identity = await enrolled(harness, config);
    const state = commandState({ last_sequence: 2, isolation: "isolated", isolation_since: SINCE });
    const writes = async (members: Record<string, unknown>) => {
      const texts = await statementsDuring(harness, async () => {
        const body = { command_state: { ...state, ...members } };
        expect((await heartbeat(harness, identity, { body })).status).toBe(200);
      });
      return texts.filter((t) => t.includes("command_state_at"));
    };
    // The read of the agent's row does not name the time.
    expect(await writes({})).toHaveLength(1);
    const first = await channelRow(pool, identity.agentId);
    expect(await writes({})).toEqual([]);
    expect(await channelRow(pool, identity.agentId)).toEqual(first);
    // Each of the four alone is a change.
    let last = first.command_state_at as Date;
    for (const members of [
      { key_id: null },
      { last_sequence: 3 },
      { isolation: "partial" },
      { isolation_since: "2026-12-25T09:59:58.766Z" },
      {},
    ]) {
      expect(await writes(members), JSON.stringify(members)).toHaveLength(1);
      const at = (await channelRow(pool, identity.agentId)).command_state_at as Date;
      expect(at, JSON.stringify(members)).not.toEqual(last);
      last = at;
    }
  });

  test("they are written with ClickHouse down", async () => {
    const identity = await enrolled(harness, config);
    const down = await startRenewHarness({ ...config, INGEST_CH_URL: "http://127.0.0.1:1" });
    try {
      const state = commandState({ isolation: "isolated", isolation_since: SINCE });
      const answer = await heartbeat(down, identity, { body: { command_state: state } });
      expect(answer.status).toBe(503);
    } finally {
      await down.close();
    }
    expect(await channelRow(pool, identity.agentId)).toMatchObject({
      command_key_id: KEY_ID,
      isolation: "isolated",
      isolation_since: new Date(SINCE),
    });
  });

  test("when they cannot be written the answer is 503 and nothing is inserted", async () => {
    const identity = await enrolled(harness, config);
    const events = [processEvent(globalThis.crypto.randomUUID())];
    const texts = await statementsDuring(
      harness,
      async () => {
        const answer = await heartbeat(harness, identity, {
          events,
          body: { command_state: commandState() },
        });
        expect(answer).toEqual({ status: 503, body: { error: "unavailable" } });
      },
      (text) => text.includes("command_state_at"),
    );
    expect(texts.filter((t) => t.includes("command_state_at"))).toHaveLength(1);
    expect(await getHeartbeats(config, identity.agentId)).toEqual([]);
    expect(await getCgesEvents(config, identity.agentId)).toEqual([]);
  });

  test.each<[string, unknown]>([
    ["null", null],
    ["a string", "isolated"],
    ["a key's id of another form", commandState({ key_id: "56475aa7" })],
    ["no key's id", { last_sequence: 0, isolation: "none", isolation_since: null }],
    ["a negative sequence", commandState({ last_sequence: -1 })],
    ["a sequence past 2^53 - 1", commandState({ last_sequence: 2 ** 53 })],
    ["a sequence that is text", commandState({ last_sequence: "3" })],
    ["a state that is no word of ours", commandState({ isolation: "quarantined" })],
    ["a time of another form", commandState({ isolation_since: "yesterday" })],
  ])(
    "one of another form (%s) is logged and not written, and the rest goes on",
    async (_name, state) => {
      const identity = await enrolled(harness, config);
      const { agentId } = identity;
      const known = commandState({
        last_sequence: 1,
        isolation: "isolated",
        isolation_since: SINCE,
      });
      await heartbeat(harness, identity, { body: { command_state: known } });
      const recorded = await channelRow(pool, agentId);
      const reported = await insertOrder(pool, { agentId, sequence: 1 });
      const release = await insertOrder(pool, { agentId, sequence: 2, action: "release" });

      const from = harness.logs.length;
      const answer = await heartbeat(harness, identity, {
        events: [processEvent(globalThis.crypto.randomUUID())],
        body: { command_state: state, command_results: [commandResult(reported.command_id)] },
      });
      expect(answer).toEqual({ status: 200, body: { status: "ok", commands: [release] } });
      expect(await channelRow(pool, agentId)).toEqual(recorded);
      expect((await orderRow(pool, reported.command_id)).outcome).toBe("done");
      expect(await getCgesEvents(config, agentId)).toHaveLength(1);
      const lines = harness.logs.slice(from).filter((l) => l.msg === "command state dropped");
      expect(lines).toEqual([
        expect.objectContaining({ level: 40, agent_id: agentId, reason: "malformed_state" }),
      ]);
      expect(JSON.stringify(lines)).not.toContain("quarantined");
    },
  );
});

describe("responseingest_ac_003 — a refusal for the signature", () => {
  const FORGED = { outcome: "refused", step: "signature" };

  function errors(from: number) {
    return harness.logs.slice(from).filter((l) => l.msg === "command_signature_refused");
  }

  test("sets its time and is logged, with an order's id, whose outcome it is", async () => {
    const identity = await enrolled(harness, config);
    const order = await insertOrder(pool, { agentId: identity.agentId, sequence: 1 });
    const before = await databaseNowMs(pool);
    const from = harness.logs.length;
    const answer = await heartbeat(harness, identity, {
      body: {
        command_state: commandState(),
        command_results: [commandResult(order.command_id, FORGED)],
      },
    });
    expect(answer).toEqual({ status: 200, body: { status: "ok" } });
    const row = await channelRow(pool, identity.agentId);
    expect(row.command_signature_refused_at?.getTime()).toBeGreaterThanOrEqual(before - 1000);
    expect(await orderRow(pool, order.command_id)).toMatchObject({
      outcome: "refused",
      outcome_step: "signature",
    });
    expect(errors(from)).toEqual([
      expect.objectContaining({
        level: 50,
        agent_id: identity.agentId,
        command_id: order.command_id,
      }),
    ]);
  });

  test("sets its time and is logged with an id no order has, and with another agent's", async () => {
    const identity = await enrolled(harness, config);
    const other = await enrolled(harness, config);
    const theirs = await insertOrder(pool, { agentId: other.agentId, sequence: 1 });
    let last: Date | null = null;
    for (const id of [globalThis.crypto.randomUUID(), theirs.command_id]) {
      const from = harness.logs.length;
      const answer = await heartbeat(harness, identity, {
        body: { command_state: commandState(), command_results: [commandResult(id, FORGED)] },
      });
      expect(answer.status).toBe(200);
      const at = (await channelRow(pool, identity.agentId)).command_signature_refused_at;
      expect(at).not.toBeNull();
      expect(at).not.toEqual(last);
      last = at;
      expect(errors(from)).toEqual([
        expect.objectContaining({ level: 50, agent_id: identity.agentId, command_id: id }),
      ]);
    }
    expect((await orderRow(pool, theirs.command_id)).outcome).toBeNull();
    expect((await channelRow(pool, other.agentId)).command_signature_refused_at).toBeNull();
  });

  test("counts beside the report of the order whose id it copies, in the same body", async () => {
    const identity = await enrolled(harness, config);
    const order = await insertOrder(pool, { agentId: identity.agentId, sequence: 1 });
    const from = harness.logs.length;
    const answer = await heartbeat(harness, identity, {
      body: {
        command_state: commandState({ last_sequence: 1 }),
        command_results: [
          commandResult(order.command_id),
          commandResult(order.command_id, { ...FORGED, at: "2026-12-25T10:00:02.000Z" }),
        ],
      },
    });
    expect(answer).toEqual({ status: 200, body: { status: "ok" } });
    expect((await orderRow(pool, order.command_id)).outcome).toBe("done");
    const row = await channelRow(pool, identity.agentId);
    expect(row.command_signature_refused_at).not.toBeNull();
    expect(errors(from)).toEqual([
      expect.objectContaining({
        level: 50,
        agent_id: identity.agentId,
        command_id: order.command_id,
      }),
    ]);
  });

  test("no other refusal, and no other outcome, sets it", async () => {
    const identity = await enrolled(harness, config);
    const from = harness.logs.length;
    const results = [
      ...["agent", "time", "replay", "form"].map((step) =>
        commandResult(globalThis.crypto.randomUUID(), { outcome: "refused", step }),
      ),
      commandResult(globalThis.crypto.randomUUID()),
    ];
    const answer = await heartbeat(harness, identity, {
      body: { command_state: commandState(), command_results: results },
    });
    expect(answer.status).toBe(200);
    expect((await channelRow(pool, identity.agentId)).command_signature_refused_at).toBeNull();
    expect(errors(from)).toEqual([]);
  });
});
