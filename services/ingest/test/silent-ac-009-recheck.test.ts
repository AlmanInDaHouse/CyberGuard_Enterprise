import type pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, inject, test, vi } from "vitest";
import type { Config } from "../src/config.js";
import { type RenewHarness, startRenewHarness } from "./helpers/renew.js";
import { enrolled, heartbeat } from "./helpers/response.js";
import {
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
  silentFor,
} from "./helpers/silence.js";

// silent_ac_009 — SPEC-036 §Operational §1, step 1: the agent's row is read again, locked, inside the
// transaction, so that a heartbeat or a revocation between the candidates' read and the transaction
// raises nothing, and one that comes during it waits.

let db: SilenceDatabase;
let config: Config;
let pool: pg.Pool;
let harness: RenewHarness;

beforeAll(async () => {
  db = await silenceDatabase(inject("ingestConfig"), "009");
  ({ config, pool } = db);
  harness = await startRenewHarness(config);
});
beforeEach(() => emptied(pool));
afterAll(async () => {
  await harness?.close();
  await db?.drop();
});

describe("silent_ac_009 — the re-check", () => {
  /** A scan over one silent agent, `change` made between the read and the transaction. */
  async function scanned(
    agent: Parameters<typeof insertAgent>[1],
    change: (agentId: string) => Promise<unknown>,
  ): Promise<number> {
    const agentId = await insertAgent(pool, agent);
    const seen: string[][] = [];
    const h = scanHarness(pool, {
      beforeTransaction: async (ids) => {
        seen.push(ids);
        await change(agentId);
      },
    });
    await h.scan();
    expect(seen).toEqual([[agentId]]);
    expect(h.lines).toEqual([]);
    const counts = [await builtInAlerts(pool), await incidentsOf(pool), await silencesOf(pool)].map(
      (rows) => rows.length,
    );
    expect(new Set(counts).size, String(counts)).toBe(1);
    return counts[0] as number;
  }

  const SERVER = { ago: minutes(16) };
  const STOPPED = { ago: minutes(6), leaving: "stop" } as const;

  test.each([
    ["silent", SERVER],
    ["stopped", STOPPED],
  ])("a %s agent that reports, or is revoked, in between raises nothing", async (_name, agent) => {
    expect(await scanned(agent, async () => {})).toBe(1);
    await emptied(pool);
    expect(
      await scanned(agent, (id) =>
        pool.query("UPDATE agents SET last_seen = now(), leaving = NULL WHERE agent_id = $1", [id]),
      ),
    ).toBe(0);
    await emptied(pool);
    expect(
      await scanned(agent, (id) =>
        pool.query(
          "UPDATE agents SET revoked_at = now(), revocation_reason = 'r' WHERE agent_id = $1",
          [id],
        ),
      ),
    ).toBe(0);
  });

  test("an admin's mark in between counts", async () => {
    expect(
      await scanned(SERVER, (id) =>
        pool.query("UPDATE agents SET always_on = false WHERE agent_id = $1", [id]),
      ),
    ).toBe(0);
  });

  test("a heartbeat during the transaction waits for it, and succeeds", async () => {
    const identity = await enrolled(harness, config);
    const report = () =>
      heartbeat(harness, identity, { body: { host_state: hostState({ kind: "server" }) } });
    await report();
    await silentFor(pool, identity.agentId, minutes(16));
    // The silence's insert takes a second, the agent's row locked meanwhile.
    await pool.query(
      `CREATE OR REPLACE FUNCTION test_slow() RETURNS trigger LANGUAGE plpgsql AS $$
       BEGIN PERFORM pg_sleep(1); RETURN NEW; END $$`,
    );
    await pool.query(
      "CREATE TRIGGER test_slow BEFORE INSERT ON agent_silences FOR EACH ROW EXECUTE FUNCTION test_slow()",
    );
    const h = scanHarness(pool);
    try {
      const scan = h.scan();
      await vi.waitFor(
        async () => {
          const r = await pool.query(
            "SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event = 'PgSleep'",
          );
          expect(r.rows).toHaveLength(1);
        },
        { timeout: 10_000, interval: 20 },
      );
      expect(await builtInAlerts(pool)).toEqual([]);
      const answer = await report();
      expect(answer.status).toBe(200);
      // Its update waited for the commit.
      expect(await builtInAlerts(pool)).toHaveLength(1);
      await scan;
    } finally {
      await pool.query("DROP TRIGGER test_slow ON agent_silences");
    }
    // And its silence, whose start is that of the alert, ended with that request.
    await h.scan();
    expect(await silencesOf(pool)).toEqual([
      expect.objectContaining({ open: false, ended: "reached_again" }),
    ]);
  });
});
