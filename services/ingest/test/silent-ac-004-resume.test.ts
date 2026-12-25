import type pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { type RenewHarness, startRenewHarness } from "./helpers/renew.js";
import { enrolled, heartbeat } from "./helpers/response.js";
import {
  type SilenceDatabase,
  builtInAlerts,
  hostState,
  incidentsOf,
  scanHarness,
  silenceDatabase,
  silencesOf,
} from "./helpers/silence.js";

// silent_ac_004 — SPEC-036 §Data contracts §3 and §Operational §1, and Amendment 2026-12-25 §3: a
// silence starts and ends at the exact values of `last_seen`, to the microsecond, its return made
// through the heartbeat route; and a second silence is another one.

let db: SilenceDatabase;
let config: Config;
let harness: RenewHarness;
let pool: pg.Pool;

beforeAll(async () => {
  db = await silenceDatabase(inject("ingestConfig"), "004");
  ({ config, pool } = db);
  harness = await startRenewHarness(config);
});
afterAll(async () => {
  await harness?.close();
  await db?.drop();
});

const MICROSECONDS = `'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'`;

describe("silent_ac_004 — the return and a second silence", () => {
  test("silent_since and resumed_at are the row's, to the microsecond; then a second alert", async () => {
    const identity = await enrolled(harness, config);
    const state = hostState({ kind: "server" });
    const report = () => heartbeat(harness, identity, { body: { host_state: state } });
    expect((await report()).status).toBe(200);
    const away = () =>
      pool.query(
        `UPDATE agents SET last_seen = date_trunc('second', now() - interval '16 minutes')
                                       + interval '0.123456 seconds'`,
      );
    const seen = async () =>
      (
        await pool.query<{ t: string }>(
          `SELECT to_char(last_seen AT TIME ZONE 'UTC', ${MICROSECONDS}) AS t FROM agents`,
        )
      ).rows[0]?.t as string;
    const ends = async () =>
      (
        await pool.query<{ since: string; until: string | null; ended: string | null }>(
          `SELECT to_char(silent_since AT TIME ZONE 'UTC', ${MICROSECONDS}) AS since,
                  to_char(resumed_at AT TIME ZONE 'UTC', ${MICROSECONDS}) AS until, ended
             FROM agent_silences ORDER BY silent_since`,
        )
      ).rows;

    await away();
    const since = await seen();
    expect(since).toMatch(/[.]123456Z$/);
    const h = scanHarness(pool);
    await h.scan();
    expect(await ends()).toEqual([{ since, until: null, ended: null }]);
    await h.scan();
    expect(await builtInAlerts(pool)).toHaveLength(1);
    expect(h.lines).toEqual([]);

    expect((await report()).status).toBe(200);
    const until = await seen();
    expect(until).toMatch(/[.][0-9]{6}Z$/);
    await h.scan();
    expect(await ends()).toEqual([{ since, until, ended: "reached_again" }]);
    expect(h.logged("agent_silence_resumed")).toEqual([
      {
        level: "info",
        event: "agent_silence_resumed",
        fields: {
          agent_id: identity.agentId,
          org_id: "default",
          silent_since: since,
          resumed_at: until,
          ended: "reached_again",
        },
      },
    ]);
    expect(await builtInAlerts(pool)).toHaveLength(1);
    await h.scan();
    expect(h.logged("agent_silence_resumed")).toHaveLength(1);

    // It goes silent again, less than a minute after its first silence began.
    await pool.query("UPDATE agents SET last_seen = now() - interval '15 minutes 5 seconds'");
    const second = await seen();
    await h.scan();
    expect(await ends()).toEqual([
      { since, until, ended: "reached_again" },
      { since: second, until: null, ended: null },
    ]);
    expect(await builtInAlerts(pool)).toHaveLength(2);
    expect(await incidentsOf(pool)).toHaveLength(2);
    const silences = await silencesOf(pool);
    expect(new Set(silences.map((s) => s.alert_id)).size).toBe(2);
    expect(new Set(silences.map((s) => s.incident_id)).size).toBe(2);
  });

  test("a silence whose reading a second one replaced ends unknown, where the second began", async () => {
    const identity = await enrolled(harness, config);
    const report = () =>
      heartbeat(harness, identity, { body: { host_state: hostState({ kind: "server" }) } });
    const back = (seconds: number) =>
      pool.query(
        "UPDATE agents SET last_seen = now() - make_interval(secs => $2) WHERE agent_id = $1",
        [identity.agentId, seconds],
      );
    await report();
    await back(3600);
    const h = scanHarness(pool);
    await h.scan();
    await report();
    // Scans failing meanwhile, a silence of 10 minutes follows, and its reading takes the place.
    await back(600);
    await report();
    await h.scan();
    const rows = await pool.query(
      `SELECT s.ended, s.resumed_at = a.last_silence_since AS at_second, a.last_silence_taken
         FROM agent_silences s JOIN agents a USING (agent_id) WHERE agent_id = $1`,
      [identity.agentId],
    );
    expect(rows.rows).toEqual([{ ended: "unknown", at_second: true, last_silence_taken: true }]);
  });
});
