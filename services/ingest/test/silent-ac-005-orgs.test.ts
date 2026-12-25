import type pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import {
  type SilenceDatabase,
  builtInAlerts,
  incidentsOf,
  insertAgents,
  minutes,
  scanHarness,
  silenceDatabase,
  silencesOf,
} from "./helpers/silence.js";

// silent_ac_005 — SPEC-036 §Operational §5: a scan reads every org's agents, and each row it writes
// carries its agent's org, by which the api scopes what it serves.

let db: SilenceDatabase;
let pool: pg.Pool;

beforeAll(async () => {
  db = await silenceDatabase(inject("ingestConfig"), "005");
  pool = db.pool;
});
afterAll(async () => {
  await db?.drop();
});

describe("silent_ac_005 — orgs", () => {
  test("each alert, incident and silence carries its agent's org, and a scoped read holds no other's", async () => {
    const [a1, b1, a2] = await insertAgents(pool, [
      { orgId: "a", ago: minutes(16) },
      { orgId: "b", ago: minutes(17) },
      { orgId: "a", ago: minutes(6), leaving: "stop" },
    ]);
    await scanHarness(pool).scan();
    const orgOf = { [a1 as string]: "a", [b1 as string]: "b", [a2 as string]: "a" };
    for (const rows of [
      await builtInAlerts(pool),
      await incidentsOf(pool),
      await silencesOf(pool),
    ]) {
      expect(rows).toHaveLength(3);
      for (const row of rows) expect(row.org_id).toBe(orgOf[row.agent_id]);
    }
    for (const table of ["alerts", "incidents"]) {
      const read = async (org: string) =>
        (
          await pool.query<{ agent_id: string }>(
            `SELECT agent_id FROM ${table} WHERE org_id = $1 ORDER BY created_at`,
            [org],
          )
        ).rows.map((r) => r.agent_id);
      expect((await read("a")).sort()).toEqual([a1, a2].sort());
      expect(await read("b")).toEqual([b1]);
    }
  });
});
