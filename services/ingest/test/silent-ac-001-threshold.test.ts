import type pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, inject, test } from "vitest";
import {
  type SilenceDatabase,
  builtInAlerts,
  emptied,
  insertAgent,
  insertAgents,
  minutes,
  scanHarness,
  silenceDatabase,
  silencesOf,
} from "./helpers/silence.js";

// silent_ac_001 — SPEC-036 §Data contracts §1 and §2, on always-on computers: an agent silent for 15
// minutes raises one alert, whose every value is the contract's.

let db: SilenceDatabase;
let pool: pg.Pool;

beforeAll(async () => {
  db = await silenceDatabase(inject("ingestConfig"), "001");
  pool = db.pool;
});
beforeEach(() => emptied(pool));
afterAll(async () => {
  await db?.drop();
});

describe("silent_ac_001 — the threshold and the alert", () => {
  test("14 minutes, 16 minutes, never seen, revoked: one alert", async () => {
    const [, silent] = await insertAgents(pool, [
      { ago: minutes(14) },
      { ago: minutes(16) },
      { ago: null },
      { ago: minutes(16), revoked: true },
    ]);
    await scanHarness(pool).scan();
    expect((await builtInAlerts(pool)).map((a) => a.agent_id)).toEqual([silent]);
    expect((await silencesOf(pool)).map((s) => s.agent_id)).toEqual([silent]);
  });

  test("the alert's values", async () => {
    const agentId = await insertAgent(pool, { orgId: "org-a", ago: minutes(16) });
    // A start whose microseconds a `Date` would cut.
    await pool.query(
      `UPDATE agents SET last_seen = date_trunc('second', last_seen) + interval '0.987654 seconds'
        WHERE agent_id = $1`,
      [agentId],
    );
    await scanHarness(pool).scan();
    const seen = await pool.query<{ us: string }>(
      "SELECT (extract(epoch FROM last_seen) * 1000000)::bigint::text AS us FROM agents",
    );
    const ms = BigInt(seen.rows[0]?.us as string) / 1000n;
    const r = await pool.query<Record<string, unknown>>(
      `SELECT alerts.*, alerts.event_time = agents.last_seen AS at_last_seen
         FROM alerts JOIN agents USING (agent_id)`,
    );
    expect(r.rows).toEqual([
      {
        alert_id: expect.stringMatching(
          /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
        ),
        org_id: "org-a",
        agent_id: agentId,
        category_uid: 10,
        class_uid: 10001,
        activity_id: 1,
        cg_kind: "alert",
        title: "Agent stopped reporting",
        description: null,
        severity_id: 3,
        cg_detection_source: "rule",
        rule_id: "cg.agent_silent",
        model_id: null,
        source_events: [],
        heuristic_score: "0.600",
        ueba_score: null,
        ml_score: null,
        final_score: "0.600",
        cg_mitre: { tactics: ["defense-evasion"], techniques: ["T1562.001"] },
        dedup_key: `${agentId}::cg.agent_silent::silence/${ms}::${ms / 300_000n}`,
        status: "new",
        created_at: expect.any(Date),
        updated_at: expect.any(Date),
        event_time: expect.any(Date),
        at_last_seen: true,
        suppression_id: null,
        match_fields: {},
      },
    ]);
  });
});
