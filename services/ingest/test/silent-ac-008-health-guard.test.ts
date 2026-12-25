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
import { type SilenceDatabase, silenceDatabase } from "./helpers/silence.js";
import { type AgentIdentity, generateKeyPair } from "./helpers/test-client.js";

// silent_ac_008 — SPEC-036 §Operational §2, the health guard: `healthy_since` starts again at each
// failure of a store that keeps an agent's `last_seen` from moving, and at no other refusal. The
// guard's clock is the test's; the faults are injected into the heartbeat route's stores alone.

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
