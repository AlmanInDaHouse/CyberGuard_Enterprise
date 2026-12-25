import type pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import type { HostState } from "../src/schemas.js";
import { type RenewHarness, startRenewHarness } from "./helpers/renew.js";
import { enrolled, heartbeat } from "./helpers/response.js";
import {
  type SilenceDatabase,
  builtInAlerts,
  emptied,
  hostState,
  insertAgent,
  insertAgents,
  minutes,
  scanHarness,
  silenceDatabase,
  silencesOf,
  silentFor,
} from "./helpers/silence.js";
import type { AgentIdentity } from "./helpers/test-client.js";

// silent_ac_015 — SPEC-036 Amendment 2026-12-25 §3: which silences have a row, and for how long. When
// a person shuts their computer down or closes it is not the product's to keep.

let db: SilenceDatabase;
let config: Config;
let pool: pg.Pool;
let harness: RenewHarness;

beforeAll(async () => {
  db = await silenceDatabase(inject("ingestConfig"), "015");
  ({ config, pool } = db);
  harness = await startRenewHarness(config);
});
beforeEach(() => emptied(pool));
afterAll(async () => {
  await harness?.close();
  await db?.drop();
});

const HOUR = 3600;

describe("silent_ac_015 — the rows", () => {
  const post = async (identity: AgentIdentity, state: HostState) => {
    const answer = await heartbeat(harness, identity, { body: { host_state: state } });
    expect(answer.status).toBe(200);
  };

  test.each(["shutdown", "suspend"] as const)(
    "an announced absence (%s) leaves none, but for one that ended agent_started",
    async (leaving) => {
      const back = {
        reached_again: hostState(),
        windows_started: hostState({ windows_seconds: 30, agent_seconds: 20 }),
        agent_started: hostState({ agent_seconds: 20 }),
      };
      for (const [ended, state] of Object.entries(back)) {
        await emptied(pool);
        const identity = await enrolled(harness, config);
        await post(identity, hostState({ leaving }));
        await silentFor(pool, identity.agentId, 10 * HOUR);
        const h = scanHarness(pool);
        await h.scan();
        expect(await silencesOf(pool)).toEqual([]);
        await post(identity, state);
        await h.scan();
        const rows = await silencesOf(pool);
        if (ended === "agent_started") {
          expect(rows).toEqual([
            expect.objectContaining({ leaving, ended, open: false, alert_id: expect.any(String) }),
          ]);
        } else {
          expect(rows, ended).toEqual([]);
          expect(h.lines).toEqual([]);
        }
      }
    },
  );

  test("a silence without a goodbye has one from 15 minutes on, and one after a stop from 5 on", async () => {
    const [short, long, , stopped] = await insertAgents(pool, [
      { kind: "workstation", ago: minutes(14) },
      { kind: "workstation", ago: minutes(16) },
      { kind: "workstation", ago: minutes(4), leaving: "stop" },
      { kind: "workstation", ago: minutes(6), leaving: "stop" },
    ]);
    expect(short).toBeDefined();
    const h = scanHarness(pool);
    await h.scan();
    await h.scan();
    expect((await silencesOf(pool)).map((s) => [s.agent_id, s.leaving])).toEqual([
      [long, null],
      [stopped, "stop"],
    ]);
  });

  test("a return seen before the scan of a silence too short leaves none", async () => {
    const identity = await enrolled(harness, config);
    await post(identity, hostState());
    await silentFor(pool, identity.agentId, minutes(14));
    await post(identity, hostState());
    await scanHarness(pool).scan();
    expect(await silencesOf(pool)).toEqual([]);
  });
});

describe("silent_ac_015 — their life", () => {
  const days = (n: number) => minutes(60 * 24 * n);

  /** Ends the agent's silence `ago` seconds ago. */
  const ended = (agentId: string, ago: number) =>
    pool.query(
      `UPDATE agent_silences SET resumed_at = now() - make_interval(secs => $2), ended = 'unknown'
        WHERE agent_id = $1`,
      [agentId, ago],
    );

  test("one without an alert goes 30 days after its end; one with an alert, or that goes on, stays", async () => {
    const [plain, alerted] = await insertAgents(pool, [
      { kind: "workstation", ago: days(40) },
      { ago: days(41) },
    ]);
    const still = await insertAgent(pool, { kind: "workstation", ago: days(400) });
    const h = scanHarness(pool);
    await h.scan();
    const left = async () => (await silencesOf(pool)).map((s) => s.agent_id).sort();
    expect(await left()).toEqual([plain, alerted, still].sort());
    // Both came back, and are heard.
    await pool.query("UPDATE agents SET last_seen = now() WHERE agent_id = ANY($1::uuid[])", [
      [plain, alerted],
    ]);
    await ended(plain as string, days(30) - 60);
    await ended(alerted as string, days(39));
    await h.scan();
    expect(await left()).toEqual([plain, alerted, still].sort());
    expect(h.logged("agent_silences_expired")).toEqual([]);
    await ended(plain as string, days(30) + 1);
    await h.scan();
    expect(h.logged("agent_silences_expired").map((l) => l.fields)).toEqual([{ rows: 1 }]);
    expect(await left()).toEqual([alerted, still].sort());
    expect(await builtInAlerts(pool)).toHaveLength(1);
  });

  test("one without an alert goes 30 days after its agent was revoked", async () => {
    const agentId = await insertAgent(pool, { kind: "workstation", ago: days(50) });
    const h = scanHarness(pool);
    await h.scan();
    const revoked = async (ago: number) => {
      // The database dates a revocation: its trigger is put aside to write an older one.
      await pool.query("ALTER TABLE agents DISABLE TRIGGER agents_write_once");
      await pool.query(
        `UPDATE agents SET revoked_at = now() - make_interval(secs => $2), revocation_reason = 'r'
          WHERE agent_id = $1`,
        [agentId, ago],
      );
      await pool.query("ALTER TABLE agents ENABLE TRIGGER agents_write_once");
    };
    await revoked(days(29));
    await h.scan();
    expect(await silencesOf(pool)).toHaveLength(1);
    await revoked(days(30) + 1);
    await h.scan();
    expect(await silencesOf(pool)).toEqual([]);
  });
});
