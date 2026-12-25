import type pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test, vi } from "vitest";
import type { Config } from "../src/config.js";
import { HealthGuard } from "../src/silence/health.js";
import {
  type RenewHarness,
  buildRenewRequest,
  postRenew,
  processEvent,
  startRenewHarness,
} from "./helpers/renew.js";
import { commandState, enrolled, heartbeat, statementsDuring } from "./helpers/response.js";
import {
  type ScanHarness,
  type SilenceDatabase,
  builtInAlerts,
  emptied,
  hostState,
  incidentsOf,
  insertAgent,
  minutes,
  scanHarness,
  silenceDatabase,
  silencesOf,
} from "./helpers/silence.js";
import { type AgentIdentity, generateKeyPair } from "./helpers/test-client.js";

// silent_ac_008 — SPEC-036 §Operational §2, the health guard: `healthy_since` starts again at each
// failure of a store that keeps an agent's `last_seen` from moving, and at no other refusal; and a
// scan raises a silence only once the stretch is as old as the silence's own time, so that no store's
// fault reads as every agent's silence. The guard's clock is the test's; the faults are injected into
// the heartbeat route's stores alone.

let db: SilenceDatabase;
let config: Config;
let harness: RenewHarness;
let pool: pg.Pool;
/** Ingest's monotonic clock, in milliseconds. */
let mono = 0;

beforeAll(async () => {
  db = await silenceDatabase(inject("ingestConfig"), "008");
  ({ config, pool } = db);
  harness = await startRenewHarness(config);
  harness.services.health = new HealthGuard(() => mono);
});
afterAll(async () => {
  await harness?.close();
  await db?.drop();
});

/** Whether the guard starts again during `body`, an hour after it last did. */
async function resets(body: () => Promise<void>): Promise<boolean> {
  harness.services.health.reset();
  mono += 3_600_000;
  await body();
  const healthy = harness.services.health.healthyMs();
  expect([0, 3_600_000]).toContain(healthy);
  return healthy === 0;
}

/** A ClickHouse error of `code`, as its client gives it. */
const clickHouseError = (code: string) => Object.assign(new Error("refused"), { code });

/** Refuses, during `body`, the inserts into the tables `error` gives an error for. */
async function refusingInserts(
  error: (table: string, rows: number) => Error | undefined,
  body: () => Promise<void>,
): Promise<void> {
  const { ch } = harness.services;
  const insert = ch.insert.bind(ch);
  const spy = vi.spyOn(ch, "insert").mockImplementation(((params: {
    table: string;
    values: unknown[];
  }) => {
    const refusal = error(params.table, params.values.length);
    return refusal === undefined ? insert(params as never) : Promise.reject(refusal);
  }) as never);
  try {
    await body();
  } finally {
    spy.mockRestore();
  }
}

const events = (n = 1) =>
  Array.from({ length: n }, () => processEvent(globalThis.crypto.randomUUID()));

describe("silent_ac_008 — what starts the guard again", () => {
  let identity: AgentIdentity;

  beforeAll(async () => {
    identity = await enrolled(harness, config);
  });

  const status = async (opts: Parameters<typeof heartbeat>[2] = {}) =>
    (await heartbeat(harness, identity, opts)).status;

  test.each<[string, number, (body: () => Promise<void>) => Promise<unknown>]>([
    [
      "Postgres, reading the agent",
      503,
      (body) => statementsDuring(harness, body, (t) => t.includes("SELECT pubkey")),
    ],
    [
      "Redis, taking the nonce",
      503,
      async (body) => {
        const spy = vi
          .spyOn(harness.services.redis, "set")
          .mockRejectedValue(new Error("a test's injected Redis failure"));
        await body().finally(() => spy.mockRestore());
      },
    ],
    [
      "Postgres, recording the agent's response state",
      503,
      (body) => statementsDuring(harness, body, (t) => t.includes("command_state_at = now()")),
    ],
    [
      "ClickHouse, inserting the heartbeat",
      503,
      (body) =>
        refusingInserts(
          (table) => (table === "heartbeats" ? clickHouseError("ECONNREFUSED") : undefined),
          body,
        ),
    ],
    [
      "ClickHouse's state, refusing the events",
      503,
      (body) =>
        refusingInserts(
          (table) => (table === "cges_events" ? clickHouseError("252") : undefined),
          body,
        ),
    ],
    [
      "ClickHouse, refusing the events for want of a right",
      500,
      (body) =>
        refusingInserts(
          (table) => (table === "cges_events" ? clickHouseError("497") : undefined),
          body,
        ),
    ],
    [
      "ClickHouse, refusing the rows kept apart",
      500,
      (body) =>
        refusingInserts(
          (table) =>
            table === "cges_events"
              ? clickHouseError("27")
              : table === "cges_quarantine"
                ? clickHouseError("60")
                : undefined,
          body,
        ),
    ],
    [
      "Postgres, updating the agent's row",
      200,
      (body) => statementsDuring(harness, body, (t) => t.includes("SET last_seen = now()")),
    ],
  ])("%s", async (_name, answer, fault) => {
    let answered: number | undefined;
    const reset = await resets(async () => {
      await fault(async () => {
        answered = await status({ events: events(), body: { command_state: commandState() } });
      });
    });
    expect(answered).toBe(answer);
    expect(reset).toBe(true);
  });

  test("a fault of the route that nothing expected, answered 500", async () => {
    // The row's key cannot be read: the check that follows throws, outside every catch.
    const services = harness.services;
    const real = services.pool.query.bind(services.pool) as (...args: unknown[]) => unknown;
    const spy = vi.spyOn(services.pool, "query").mockImplementation((async (...args: unknown[]) => {
      const result = (await real(...args)) as { rows: Record<string, unknown>[] };
      if (!String(args[0]).includes("SELECT pubkey")) return result;
      const row = { ...result.rows[0] };
      Object.defineProperty(row, "pubkey", {
        get() {
          throw new Error("a test's injected fault");
        },
      });
      return { ...result, rows: [row] };
    }) as never);
    try {
      let answered: number | undefined;
      expect(
        await resets(async () => {
          answered = await status();
        }),
      ).toBe(true);
      expect(answered).toBe(500);
    } finally {
      spy.mockRestore();
    }
  });

  test("a store that fails a renewal fails the heartbeats too", async () => {
    let answered: number | undefined;
    const reset = await resets(async () => {
      await statementsDuring(
        harness,
        async () => {
          const answer = await postRenew(harness.heartbeatUrl, {
            caCertPem: harness.caCertPem,
            identity,
            envelope: await buildRenewRequest(identity, await generateKeyPair()),
          });
          answered = answer.status;
        },
        (t) => t.includes("SELECT pubkey"),
      );
    });
    expect(answered).toBe(503);
    expect(reset).toBe(true);
  });
});

describe("silent_ac_008 — what does not", () => {
  test("a heartbeat accepted, and one whose refused element is kept apart", async () => {
    const identity = await enrolled(harness, config);
    expect(
      await resets(async () => {
        expect((await heartbeat(harness, identity, { events: events(2) })).status).toBe(200);
      }),
    ).toBe(false);
    // The two together and one of them alone are refused for the data; the other is stored.
    let alone = 0;
    expect(
      await resets(() =>
        refusingInserts(
          (table, rows) => {
            if (table !== "cges_events") return undefined;
            if (rows === 1) alone += 1;
            return rows === 2 || alone === 1 ? clickHouseError("27") : undefined;
          },
          async () => {
            const answer = await heartbeat(harness, identity, { events: events(2) });
            expect(answer.status).toBe(200);
          },
        ),
      ),
    ).toBe(false);
    expect(alone).toBe(2);
  });

  test("a client's 4xx", async () => {
    const identity = await enrolled(harness, config);
    const nonceB64url = Buffer.alloc(16, 7).toString("base64url");
    const post = async (opts: Parameters<typeof heartbeat>[2]) =>
      (await heartbeat(harness, identity, opts)).status;
    expect(
      await resets(async () => {
        expect(await post({ nonceB64url })).toBe(200);
        expect(await post({ nonceB64url })).toBe(409);
        expect(await post({ body: { status: "asleep" } })).toBe(400);
        expect(await post({ sentAt: new Date(Date.now() - 6 * 60_000).toISOString() })).toBe(422);
        expect(await post({ agentIdOverride: globalThis.crypto.randomUUID() })).toBe(401);
        await pool.query(
          "UPDATE agents SET revoked_at = now(), revocation_reason = 'r' WHERE agent_id = $1",
          [identity.agentId],
        );
        expect(await post({})).toBe(403);
      }),
    ).toBe(false);
  });

  test("a promotion the database did not record, and orders it could not read", async () => {
    const identity = await enrolled(harness, config);
    // The certificate it presents is the pending one, and is not by the time it is promoted.
    await pool.query(
      "UPDATE agents SET pending_cert_pem = cert_pem, cert_pem = 'superseded' WHERE agent_id = $1",
      [identity.agentId],
    );
    const { ch } = harness.services;
    const insert = ch.insert.bind(ch);
    const spy = vi.spyOn(ch, "insert").mockImplementation((async (params: never) => {
      await pool.query("UPDATE agents SET pending_cert_pem = NULL WHERE agent_id = $1", [
        identity.agentId,
      ]);
      return insert(params);
    }) as never);
    try {
      expect(
        await resets(async () => {
          expect((await heartbeat(harness, identity)).status).toBe(503);
        }),
      ).toBe(false);
    } finally {
      spy.mockRestore();
    }
    const other = await enrolled(harness, config);
    expect(
      await resets(async () => {
        await statementsDuring(
          harness,
          async () => {
            const answer = await heartbeat(harness, other, {
              body: { command_state: commandState() },
            });
            expect(answer.status).toBe(200);
          },
          (t) => t.includes("FROM response_orders"),
        );
      }),
    ).toBe(false);
  });
});

// An hour of ingest, a store's fault of 30 minutes, and its recovery, 30 seconds at a time: agents B
// and C report at each step through the route, a scan runs at each second one, and the time that goes
// by is ingest's two clocks moved ahead and every time of the database's moved back. Agent A stopped reporting 5
// minutes before the fault.
describe("silent_ac_008 — a store's fault is nobody's silence", () => {
  const STEP_MS = 30_000;
  let live: AgentIdentity[];
  let gone: AgentIdentity;

  beforeAll(async () => {
    live = [await enrolled(harness, config), await enrolled(harness, config)];
    gone = await enrolled(harness, config);
  });

  interface Fault {
    /** The status the live agents' requests are answered with while it lasts. */
    answer: number;
    withEvents?: boolean;
    during(body: () => Promise<void>): Promise<unknown>;
  }

  /** A fault of the scan's own read: how old the guard may grow between two, and whether one came. */
  interface ScanFault {
    maxMs: number;
    failed: boolean;
  }

  async function simulate(fault: Fault, scanFault?: ScanFault): Promise<void> {
    await pool.query("DELETE FROM agent_silences");
    await pool.query(
      "UPDATE agents SET last_seen = NULL, last_silence_since = NULL, last_silence_until = NULL, last_silence_ended = NULL, last_silence_taken = NULL",
    );
    const h: ScanHarness = scanHarness(pool, { healthyMs: 3_600_000 });
    const before = harness.services.health;
    harness.services.health = h.health;
    const report = async (identity: AgentIdentity) =>
      (
        await heartbeat(harness, identity, {
          body: { host_state: hostState({ kind: "server" }) },
          ...(fault.withEvents ? { events: events() } : {}),
        })
      ).status;
    const step = async (expected: number) => {
      for (const identity of live) expect(await report(identity)).toBe(expected);
      h.clock.mono += STEP_MS;
      h.clock.wall += STEP_MS;
      await pool.query(
        `UPDATE agents SET last_seen = last_seen - interval '30 seconds',
                last_silence_since = last_silence_since - interval '30 seconds',
                last_silence_until = last_silence_until - interval '30 seconds'`,
      );
      await pool.query(
        `UPDATE agent_silences SET silent_since = silent_since - interval '30 seconds',
                resumed_at = resumed_at - interval '30 seconds'`,
      );
    };
    const raised = async () =>
      (
        await pool.query<{ agent_id: string }>(
          "SELECT agent_id FROM alerts WHERE rule_id LIKE 'cg.%' AND agent_id = ANY($1::uuid[])",
          [[gone, ...live].map((i) => i.agentId)],
        )
      ).rows.map((r) => r.agent_id);
    try {
      // A's last request, then 5 minutes of the others'.
      expect(await report(gone)).toBe(200);
      for (let i = 0; i < 10; i++) {
        await step(200);
        if (i % 2 === 1) await h.scan();
      }
      // 30 minutes of the fault.
      let lastFailure = 0;
      for (let i = 0; i < 60; i++) {
        await fault.during(async () => {
          await step(fault.answer);
          if (i % 2 === 1) await h.scan();
        });
        if (scanFault === undefined) lastFailure = h.clock.mono - STEP_MS;
        else if (scanFault.failed) lastFailure = h.clock.mono;
        if (scanFault !== undefined) scanFault.failed = false;
        // The scans fail from the first one on, at the second step.
        if (scanFault === undefined || i > 0) {
          expect(h.health.healthyMs()).toBeLessThanOrEqual(scanFault?.maxMs ?? 2 * STEP_MS);
        }
      }
      expect(await raised()).toEqual([]);
      // The recovery: nothing until 15 minutes after the last failure, then A alone.
      for (let i = 0; h.clock.mono - lastFailure < 15 * 60_000; i++) {
        await step(200);
        if (h.clock.mono - lastFailure < 15 * 60_000) {
          await h.scan();
          expect(await raised(), `${i} steps after`).toEqual([]);
        }
      }
      await h.scan();
      expect(await raised()).toEqual([gone.agentId]);
      for (let i = 0; i < 4; i++) {
        await step(200);
        await h.scan();
      }
      expect(await raised()).toEqual([gone.agentId]);
      expect((await silencesOf(pool)).map((s) => s.agent_id)).toEqual([gone.agentId]);
    } finally {
      harness.services.health = before;
      await emptiedOfSilences();
    }
  }

  /** The alerts, incidents and silences of a run taken out, the enrolled agents left. */
  async function emptiedOfSilences(): Promise<void> {
    await pool.query("DELETE FROM agent_silences");
    await pool.query("DELETE FROM incidents");
    await pool.query("DELETE FROM alerts");
  }

  test.each<[string, Fault]>([
    [
      "Postgres, reading the agent",
      {
        answer: 503,
        during: (body) => statementsDuring(harness, body, (t) => t.includes("SELECT pubkey")),
      },
    ],
    [
      "ClickHouse's heartbeats",
      {
        answer: 503,
        during: (body) =>
          refusingInserts(
            (table) => (table === "heartbeats" ? clickHouseError("ECONNREFUSED") : undefined),
            body,
          ),
      },
    ],
    [
      "Redis",
      {
        answer: 503,
        during: async (body) => {
          const spy = vi
            .spyOn(harness.services.redis, "set")
            .mockRejectedValue(new Error("a test's injected Redis failure"));
          await body().finally(() => spy.mockRestore());
        },
      },
    ],
    [
      "the agent's row, answered 200",
      {
        answer: 200,
        during: (body) =>
          statementsDuring(harness, body, (t) => t.includes("SET last_seen = now()")),
      },
    ],
    [
      "every POST with events answered 500",
      {
        answer: 500,
        withEvents: true,
        during: (body) =>
          refusingInserts(
            (table) => (table === "cges_events" ? clickHouseError("497") : undefined),
            body,
          ),
      },
    ],
  ])("%s", async (_name, fault) => {
    await simulate(fault);
  });

  test.each([
    ["the returns'", "last_silence_taken = true", 2 * STEP_MS],
    // Read from a guard of 5 minutes on, the first line's time.
    ["the candidates'", "WITH judged AS", 5 * 60_000],
  ])("the scan's own read, %s", async (_name, statement, maxMs) => {
    const scanFault: ScanFault = { maxMs, failed: false };
    // The scan reads on a pool of its own; the route's works.
    const fault: Fault = {
      answer: 200,
      during: async (body) => {
        const spy = vi.spyOn(pool, "query").mockImplementation(((...args: unknown[]) => {
          if (!String(args[0]).includes(statement)) return query(...args);
          scanFault.failed = true;
          return Promise.reject(new Error("a test's injected Postgres failure"));
        }) as never);
        await body().finally(() => spy.mockRestore());
      },
    };
    const query = pool.query.bind(pool) as (...args: unknown[]) => unknown;
    await simulate(fault, scanFault);
  });
});

describe("silent_ac_008 — the scans' own times", () => {
  test("a scan more than 120 s after the last one ended, by the wall clock, starts the guard again", async () => {
    await emptied(pool);
    await insertAgent(pool, { ago: minutes(20) });
    const h = scanHarness(pool, { healthyMs: 14 * 60_000 });
    await h.scan();
    // Two minutes to the millisecond are not more than two minutes.
    h.clock.mono += 120_000;
    h.clock.wall += 120_000;
    await h.scan();
    expect(h.health.healthyMs()).toBe(16 * 60_000);
    await emptied(pool);
    await insertAgent(pool, { ago: minutes(20) });
    // The host slept: the monotonic clock did not go on.
    h.clock.wall += 10 * 60_000;
    await h.scan();
    expect(await builtInAlerts(pool)).toEqual([]);
    expect(h.health.healthyMs()).toBe(0);
    for (let i = 0; i < 15; i++) {
      expect(await incidentsOf(pool), `${i} minutes`).toEqual([]);
      h.clock.mono += 60_000;
      h.clock.wall += 60_000;
      await h.scan();
    }
    expect(await incidentsOf(pool)).toHaveLength(1);
  });

  test("a scan 120 s after the last one, and a wall clock stepped back, start nothing again", async () => {
    await emptied(pool);
    await insertAgent(pool, { ago: minutes(20) });
    const h = scanHarness(pool, { healthyMs: 13 * 60_000 });
    await h.scan();
    h.clock.mono += 120_000;
    h.clock.wall += 120_000;
    await h.scan();
    expect(h.health.healthyMs()).toBe(15 * 60_000);
    expect(await incidentsOf(pool)).toHaveLength(1);
    h.clock.wall -= 3_600_000;
    await h.scan();
    expect(h.health.healthyMs()).toBe(15 * 60_000);
  });

  test("each line waits for a stretch as old as its own time", async () => {
    await emptied(pool);
    const stopped = await insertAgent(pool, { ago: minutes(60), leaving: "stop" });
    const silent = await insertAgent(pool, { ago: minutes(60) });
    await insertAgent(pool, { ago: minutes(60), kind: "workstation" });
    const h = scanHarness(pool, { healthyMs: 5 * 60_000 - 1 });
    const raised = async () => (await builtInAlerts(pool)).map((a) => a.agent_id);
    await h.scan();
    expect([await raised(), await silencesOf(pool)]).toEqual([[], []]);
    h.clock.mono += 1;
    await h.scan();
    expect(await raised()).toEqual([stopped]);
    h.clock.mono += 10 * 60_000 - 1;
    await h.scan();
    expect(await raised()).toEqual([stopped]);
    // Nor is a workstation's silence recorded, which may be the store's.
    expect(await silencesOf(pool)).toHaveLength(1);
    h.clock.mono += 1;
    await h.scan();
    expect(await raised()).toEqual([stopped, silent]);
    expect(await silencesOf(pool)).toHaveLength(3);
  });
});
