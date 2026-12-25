import type pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, inject, test } from "vitest";
import {
  type SilenceDatabase,
  builtInAlerts,
  emptied,
  incidentsOf,
  insertAgent,
  insertAgents,
  minutes,
  scanHarness,
  silenceDatabase,
  silencesOf,
} from "./helpers/silence.js";

// silent_ac_002 — SPEC-036 §Operational §3: a silence is recorded once, whatever scans find it: a
// scan repeated, one after a restart, and two processes scanning together.

let db: SilenceDatabase;
let pool: pg.Pool;

beforeAll(async () => {
  db = await silenceDatabase(inject("ingestConfig"), "002");
  pool = db.pool;
});
beforeEach(() => emptied(pool));
afterAll(async () => {
  await db?.drop();
});

/** How many alerts, incidents and silences there are. */
async function recorded(): Promise<number[]> {
  return [
    (await builtInAlerts(pool)).length,
    (await incidentsOf(pool)).length,
    (await silencesOf(pool)).length,
  ];
}

describe("silent_ac_002 — once per silence", () => {
  test("three scans, then a new scanner", async () => {
    await insertAgent(pool, { ago: minutes(16) });
    const first = scanHarness(pool);
    for (let i = 0; i < 3; i++) await first.scan();
    expect(await recorded()).toEqual([1, 1, 1]);
    const restarted = scanHarness(pool);
    await restarted.scan();
    expect(await recorded()).toEqual([1, 1, 1]);
    expect([...first.lines, ...restarted.lines]).toEqual([]);
  });

  test("two scanners together", async () => {
    // Ten rounds, so that the two meet at the row in more than one order.
    for (let round = 0; round < 10; round++) {
      await emptied(pool);
      await insertAgent(pool, { ago: minutes(16) });
      const both = [scanHarness(pool), scanHarness(pool)];
      await Promise.all(both.map((h) => h.scan()));
      expect(await recorded()).toEqual([1, 1, 1]);
      expect(both.flatMap((h) => h.lines)).toEqual([]);
    }
  });

  test("two scanners together over a group", async () => {
    for (let round = 0; round < 5; round++) {
      await emptied(pool);
      await insertAgents(
        pool,
        Array.from({ length: 6 }, (_, i) => ({ ago: minutes(16) + i })),
      );
      const both = [scanHarness(pool), scanHarness(pool)];
      await Promise.all(both.map((h) => h.scan()));
      expect(await recorded()).toEqual([1, 1, 6]);
      expect(both.flatMap((h) => h.lines)).toEqual([]);
    }
  });
});
