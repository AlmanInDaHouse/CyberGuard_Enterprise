import type pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { getCgesEvents, getHeartbeats } from "./helpers/db.js";
import { type RenewHarness, processEvent, startRenewHarness } from "./helpers/renew.js";
import {
  commandResult,
  commandState,
  databaseNowMs,
  enrolled,
  heartbeat,
  insertOrder,
  orderRow,
} from "./helpers/response.js";
import type { AgentIdentity } from "./helpers/test-client.js";

// responseingest_ac_002 — SPEC-037 §Data contracts §2 and §Operational §3: a report is written to
// the order of its id and of the request's agent, once. A second one and another agent's change
// nothing; an id that is no order of the agent's and an element of another form are logged with
// the agent's id and dropped, and the request goes on, so that no report holds the agent's events
// back. When Postgres cannot be written the answer is 503 before anything is inserted: a 2xx
// always means that the reports it answered are recorded.

const UNREPORTED = {
  outcome: null,
  outcome_detail: null,
  outcome_step: null,
  outcome_at: null,
  recorded_at: null,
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

/** A heartbeat with these reports, and the log's lines of its request that drop something. */
async function report(identity: AgentIdentity, results: unknown, events: object[] = []) {
  const from = harness.logs.length;
  const answer = await heartbeat(harness, identity, {
    events: events as Record<string, unknown>[],
    body: { command_state: commandState(), command_results: results },
  });
  const dropped = harness.logs.slice(from).filter((l) => l.msg === "command result dropped");
  return { answer, dropped };
}

describe("responseingest_ac_002 — a report", () => {
  test("is recorded whole, with the agent's time and the database's", async () => {
    const identity = await enrolled(harness, config);
    const { agentId } = identity;
    const failed = await insertOrder(pool, { agentId, sequence: 1 });
    const refused = await insertOrder(pool, { agentId, sequence: 2 });
    const done = await insertOrder(pool, { agentId, sequence: 3, action: "kill" });
    const before = await databaseNowMs(pool);
    const { answer, dropped } = await report(identity, [
      commandResult(failed.command_id, { outcome: "failed", detail: "filtering_platform" }),
      commandResult(refused.command_id, { outcome: "refused", step: "replay" }),
      commandResult(done.command_id, { at: "2026-12-25T10:00:09.876Z" }),
    ]);
    expect(answer).toEqual({ status: 200, body: { status: "ok" } });
    expect(dropped).toEqual([]);
    const at = new Date("2026-12-25T10:00:01.234Z");
    expect(await orderRow(pool, failed.command_id)).toMatchObject({
      outcome: "failed",
      outcome_detail: "filtering_platform",
      outcome_step: null,
      outcome_at: at,
    });
    expect(await orderRow(pool, refused.command_id)).toMatchObject({
      outcome: "refused",
      outcome_detail: null,
      outcome_step: "replay",
      outcome_at: at,
    });
    const row = await orderRow(pool, done.command_id);
    expect(row).toMatchObject({
      outcome: "done",
      outcome_detail: null,
      outcome_step: null,
      outcome_at: new Date("2026-12-25T10:00:09.876Z"),
    });
    expect(row.recorded_at?.getTime()).toBeGreaterThanOrEqual(before - 1000);
  });

  test("is recorded once: a second changes nothing, in another body or in the same one", async () => {
    const identity = await enrolled(harness, config);
    const order = await insertOrder(pool, { agentId: identity.agentId, sequence: 1 });
    const twice = await report(identity, [
      commandResult(order.command_id),
      commandResult(order.command_id, { outcome: "interrupted" }),
    ]);
    expect(twice.answer.status).toBe(200);
    const first = await orderRow(pool, order.command_id);
    expect(first.outcome).toBe("done");
    // Sent again as it was, its answer lost; and again with another outcome.
    for (const members of [{}, { outcome: "failed", detail: "server_unreachable" }]) {
      const again = await report(identity, [commandResult(order.command_id, members)]);
      expect(again.answer.status).toBe(200);
      expect(again.dropped).toEqual([]);
      expect(await orderRow(pool, order.command_id)).toEqual(first);
    }
  });

  test("that comes after the order's expiry is its one outcome", async () => {
    const identity = await enrolled(harness, config);
    const order = await insertOrder(pool, {
      agentId: identity.agentId,
      sequence: 1,
      issuedInMs: -50_000,
      lifeMs: 1000,
    });
    expect((await report(identity, [commandResult(order.command_id)])).answer.status).toBe(200);
    expect((await orderRow(pool, order.command_id)).outcome).toBe("done");
  });

  test("of an agent going offline is recorded too", async () => {
    const identity = await enrolled(harness, config);
    const order = await insertOrder(pool, { agentId: identity.agentId, sequence: 1 });
    const answer = await heartbeat(harness, identity, {
      status: "going_offline",
      body: {
        command_state: commandState(),
        command_results: [commandResult(order.command_id, { outcome: "interrupted" })],
      },
    });
    expect(answer.status).toBe(200);
    expect((await orderRow(pool, order.command_id)).outcome).toBe("interrupted");
  });

  test("from another agent changes nothing, and is logged as an unknown id is", async () => {
    const identity = await enrolled(harness, config);
    const other = await enrolled(harness, config);
    const order = await insertOrder(pool, { agentId: identity.agentId, sequence: 1 });
    const stranger = globalThis.crypto.randomUUID();
    const mine = await insertOrder(pool, { agentId: other.agentId, sequence: 1 });
    const event = processEvent(globalThis.crypto.randomUUID());
    const { answer, dropped } = await report(
      other,
      [
        commandResult(order.command_id),
        commandResult(stranger, { outcome: "refused", step: "time" }),
        commandResult(mine.command_id),
      ],
      [event],
    );
    expect(answer.status).toBe(200);
    expect(await orderRow(pool, order.command_id)).toMatchObject(UNREPORTED);
    expect((await orderRow(pool, mine.command_id)).outcome).toBe("done");
    expect(dropped).toEqual(
      [order.command_id, stranger].map((id) =>
        expect.objectContaining({
          level: 40,
          agent_id: other.agentId,
          reason: "unknown_order",
          command_id: id,
        }),
      ),
    );
    expect(await getCgesEvents(config, other.agentId)).toHaveLength(1);
  });
});

describe("responseingest_ac_002 — an element of another form", () => {
  const PATH = "C:\\Users\\Somebody\\secret.exe";
  const ELEMENTS: [string, (id: string) => unknown][] = [
    ["no object", (id) => id],
    ["null", () => null],
    ["an array", (id) => [commandResult(id)]],
    ["an id in capitals", (id) => commandResult(id.toUpperCase())],
    ["an id that is no UUID", () => commandResult("forged")],
    ["an outcome that is no word of ours", (id) => commandResult(id, { outcome: "expired" })],
    ["a detail that is a path", (id) => commandResult(id, { outcome: "failed", detail: PATH })],
    ["a step that is a path", (id) => commandResult(id, { outcome: "refused", step: PATH })],
    ["a time without milliseconds", (id) => commandResult(id, { at: "2026-12-25T10:00:01Z" })],
    ["a time that is none", (id) => commandResult(id, { at: "2026-02-30T10:00:01.234Z" })],
    ["a number for its time", (id) => commandResult(id, { at: 1798192800 })],
    ["no time", (id) => ({ command_id: id, outcome: "done", detail: null, step: null })],
  ];

  test.each(ELEMENTS)("%s is dropped and logged, and the request goes on", async (_name, make) => {
    const identity = await enrolled(harness, config);
    const order = await insertOrder(pool, { agentId: identity.agentId, sequence: 1 });
    const good = await insertOrder(pool, { agentId: identity.agentId, sequence: 2 });
    const event = processEvent(globalThis.crypto.randomUUID());
    const { answer, dropped } = await report(
      identity,
      [make(order.command_id), commandResult(good.command_id)],
      [event],
    );
    // The order it does not report goes on being sent.
    expect(answer).toEqual({ status: 200, body: { status: "ok", commands: [order] } });
    expect(await orderRow(pool, order.command_id)).toMatchObject(UNREPORTED);
    expect((await orderRow(pool, good.command_id)).outcome).toBe("done");
    expect(await getHeartbeats(config, identity.agentId)).toHaveLength(1);
    expect(await getCgesEvents(config, identity.agentId)).toHaveLength(1);
    expect(dropped).toEqual([
      expect.objectContaining({
        level: 40,
        agent_id: identity.agentId,
        reason: "malformed_result",
        index: 0,
      }),
    ]);
    // Nothing of the element is in the line.
    const line = JSON.stringify(dropped);
    expect(line).not.toContain("Somebody");
    expect(line).not.toContain("forged");
  });

  test.each<[string, unknown]>([
    ["an object", { command_id: "x" }],
    ["a string", "done"],
    ["null", null],
  ])("command_results that is no array (%s) is dropped whole", async (_name, results) => {
    const identity = await enrolled(harness, config);
    const { answer, dropped } = await report(identity, results);
    expect(answer).toEqual({ status: 200, body: { status: "ok" } });
    expect(dropped).toEqual([
      expect.objectContaining({
        level: 40,
        agent_id: identity.agentId,
        reason: "malformed_results",
      }),
    ]);
  });

  test("of more than 16 reports the first 16 are taken", async () => {
    const identity = await enrolled(harness, config);
    const orders = [];
    for (let sequence = 1; sequence <= 17; sequence++) {
      orders.push(await insertOrder(pool, { agentId: identity.agentId, sequence }));
    }
    const { answer, dropped } = await report(
      identity,
      orders.map((o) => commandResult(o.command_id)),
    );
    expect(answer.body.commands?.map((c) => c.sequence)).toEqual([17]);
    expect(dropped).toEqual([
      expect.objectContaining({ level: 40, reason: "too_many_results", count: 17 }),
    ]);
  });

  test("without command_state nothing of the channel is read", async () => {
    const identity = await enrolled(harness, config);
    const order = await insertOrder(pool, { agentId: identity.agentId, sequence: 1 });
    const answer = await heartbeat(harness, identity, {
      body: { command_results: [commandResult(order.command_id)] },
    });
    expect(answer).toEqual({ status: 200, body: { status: "ok" } });
    expect(await orderRow(pool, order.command_id)).toMatchObject(UNREPORTED);
  });
});

describe("responseingest_ac_002 — a store that fails", () => {
  /** A listener whose Postgres reads and does not write, as a standby taken for the primary. */
  let readOnly: RenewHarness;

  beforeAll(async () => {
    readOnly = await startRenewHarness({
      ...config,
      INGEST_PG_URL: `${config.INGEST_PG_URL}%20-c%20default_transaction_read_only%3Don`,
    });
  });

  afterAll(async () => {
    await readOnly?.close();
  });

  test("when Postgres cannot be written the answer is 503 and ClickHouse holds no row of the request", async () => {
    const identity = await enrolled(harness, config);
    // The state is recorded before, so that the report alone is left to write.
    await heartbeat(harness, identity, { body: { command_state: commandState() } });
    const order = await insertOrder(pool, { agentId: identity.agentId, sequence: 1 });
    const opts = () => ({
      events: [processEvent(globalThis.crypto.randomUUID())],
      body: {
        command_state: commandState(),
        command_results: [commandResult(order.command_id)],
      },
    });
    expect(await heartbeat(readOnly, identity, opts())).toEqual({
      status: 503,
      body: { error: "unavailable" },
    });
    expect(await getHeartbeats(config, identity.agentId)).toHaveLength(1);
    expect(await getCgesEvents(config, identity.agentId)).toEqual([]);
    expect(await orderRow(pool, order.command_id)).toMatchObject(UNREPORTED);
    // Sent again to one that writes, it is recorded and the events are stored.
    expect((await heartbeat(harness, identity, opts())).status).toBe(200);
    expect((await orderRow(pool, order.command_id)).outcome).toBe("done");
    expect(await getCgesEvents(config, identity.agentId)).toHaveLength(1);
  });

  test("with nothing to record, a Postgres that cannot be written still answers 200", async () => {
    // SPEC-004 §Behavior cross-store, third fork: the agent's row is a cache.
    const identity = await enrolled(harness, config);
    await heartbeat(harness, identity, { body: { command_state: commandState() } });
    for (const body of [{}, { command_state: commandState() }]) {
      expect(await heartbeat(readOnly, identity, { body })).toEqual({
        status: 200,
        body: { status: "ok" },
      });
    }
    expect(await getHeartbeats(config, identity.agentId)).toHaveLength(3);
  });

  test("a report is recorded while ClickHouse is down", async () => {
    const identity = await enrolled(harness, config);
    const order = await insertOrder(pool, { agentId: identity.agentId, sequence: 1 });
    const down = await startRenewHarness({ ...config, INGEST_CH_URL: "http://127.0.0.1:1" });
    try {
      const answer = await heartbeat(down, identity, {
        body: {
          command_state: commandState(),
          command_results: [commandResult(order.command_id)],
        },
      });
      expect(answer).toEqual({ status: 503, body: { error: "unavailable" } });
    } finally {
      await down.close();
    }
    expect((await orderRow(pool, order.command_id)).outcome).toBe("done");
  });
});
