import type pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, inject, test } from "vitest";
import {
  type AgentFixture,
  type SilenceDatabase,
  bothChannels,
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

// silent_ac_011 — SPEC-036 Amendment 2026-12-25 §2, *Together*: at least 5 agents of an org, and a
// tenth of those it heard from in the last 24 hours, silent within 2 minutes of the first of them,
// give one alert, one incident and one notification for all.

let db: SilenceDatabase;
let pool: pg.Pool;

beforeAll(async () => {
  db = await silenceDatabase(inject("ingestConfig"), "011");
  pool = db.pool;
});
beforeEach(() => emptied(pool));
afterAll(async () => {
  await db?.drop();
});

const WORKSTATION = { kind: "workstation" } as const;

/** `n` workstations, the first silent the longest: `from` seconds, then `step` less each. */
function falling(
  n: number,
  from: number,
  step: number,
  agent: Partial<AgentFixture> = WORKSTATION,
): AgentFixture[] {
  return Array.from({ length: n }, (_, i) => ({ ...agent, ago: from - i * step }));
}

/** `n` workstations heard 10 seconds ago. */
const reporting = (n: number, agent: Partial<AgentFixture> = {}): AgentFixture[] =>
  Array.from({ length: n }, () => ({ ...WORKSTATION, ago: 10, ...agent }));

describe("silent_ac_011 — together", () => {
  test("5 of 40: one alert, one incident, five rows and one notification", async () => {
    const ids = await insertAgents(pool, [
      ...falling(5, minutes(16), 7),
      ...reporting(35, { orgId: "default" }),
    ]);
    const group = ids.slice(0, 5);
    const sent = bothChannels();
    const h = scanHarness(pool, { notify: sent.notify });
    await h.scan();
    await h.scan();
    const alerts = await builtInAlerts(pool);
    expect(alerts).toEqual([
      expect.objectContaining({
        agent_id: group[0],
        rule_id: "cg.agent_silent",
        title: "5 agents stopped reporting at once",
        severity_id: 3,
      }),
    ]);
    const incidents = await incidentsOf(pool);
    expect(incidents).toEqual([
      expect.objectContaining({
        agent_id: group[0],
        title: "5 agents stopped reporting at once",
        severity_id: 3,
        alert_ids: [alerts[0]?.alert_id],
      }),
    ]);
    expect(
      (await silencesOf(pool)).map((s) => [s.agent_id, s.alert_id, s.incident_id, s.leaving]),
    ).toEqual(group.map((id) => [id, alerts[0]?.alert_id, incidents[0]?.incident_id, null]));
    expect(sent.emails.map((m) => m.subject)).toEqual([
      "[CyberGuard] New incident (severity 3): 5 agents stopped reporting at once",
    ]);
    expect(sent.posts).toEqual([
      expect.objectContaining({ agent_id: group[0], rule_ids: ["cg.agent_silent"] }),
    ]);
    expect(h.lines).toEqual([]);
    // Its time and its keys are those of the agent it carries.
    const keys = await pool.query(
      `SELECT a.event_time = g.last_seen AS at_last_seen,
              a.dedup_key LIKE g.agent_id || '::cg.agent_silent::silence/'
                || floor(extract(epoch FROM g.last_seen) * 1000)::bigint || '::%' AS dedup,
              i.grouping_key LIKE 'default::' || g.agent_id || '::silence/'
                || floor(extract(epoch FROM g.last_seen) * 1000)::bigint || '::%' AS grouping
         FROM alerts a JOIN agents g USING (agent_id) JOIN incidents i USING (agent_id)`,
    );
    expect(keys.rows).toEqual([{ at_last_seen: true, dedup: true, grouping: true }]);
  });

  test.each([
    ["4 of 40", 4, 36],
    ["5 of 60", 5, 55],
    ["5 of 51", 5, 46],
  ])(
    "%s: none for the workstations, whose silences are recorded",
    async (_name, silent, others) => {
      await insertAgents(pool, [...falling(silent, minutes(16), 7), ...reporting(others)]);
      await scanHarness(pool).scan();
      expect(await incidentsOf(pool)).toEqual([]);
      expect((await silencesOf(pool)).map((s) => s.alert_id)).toEqual(Array(silent).fill(null));
    },
  );

  test("silences judged apart are not grouped later, when fewer agents are left to compare with", async () => {
    // A Friday evening: 6 laptops of 200 lose the network at once, and by Saturday the rest are off.
    await insertAgents(pool, [...falling(6, minutes(16), 7), ...reporting(194)]);
    await scanHarness(pool).scan();
    expect(await silencesOf(pool)).toHaveLength(6);
    await pool.query(
      `UPDATE agents SET last_seen = last_seen - interval '26 hours',
              leaving = CASE WHEN last_seen > now() - interval '1 minute' THEN 'shutdown' END`,
    );
    await pool.query("UPDATE agent_silences SET silent_since = silent_since - interval '26 hours'");
    await scanHarness(pool).scan();
    expect(await incidentsOf(pool)).toEqual([]);
    expect(await silencesOf(pool)).toHaveLength(6);
  });

  test("a tenth of those heard from in the last day: 5 of 50, the revoked and the long gone apart", async () => {
    await insertAgents(pool, [
      ...falling(5, minutes(16), 7),
      ...reporting(45),
      ...reporting(20, { revoked: true }),
      ...reporting(20, { leaving: "shutdown", ago: minutes(60 * 25) }),
    ]);
    await scanHarness(pool).scan();
    expect((await incidentsOf(pool)).map((i) => i.title)).toEqual([
      "5 agents stopped reporting at once",
    ]);
  });

  test("8 within 2 minutes, a ninth 3 minutes after the first: one with the 8, and the ninth apart", async () => {
    // 119 seconds from the first to the eighth.
    const ids = await insertAgents(pool, [
      ...falling(8, minutes(19), 17),
      { ago: minutes(16) },
      ...reporting(20),
    ]);
    await scanHarness(pool).scan();
    expect((await incidentsOf(pool)).map((i) => [i.title, i.agent_id])).toEqual([
      ["8 agents stopped reporting at once", ids[0]],
      ["Agent stopped reporting", ids[8]],
    ]);
    const rows = await silencesOf(pool);
    expect(new Set(rows.slice(0, 8).map((s) => s.incident_id)).size).toBe(1);
    expect(rows[8]?.agent_id).toBe(ids[8]);
  });

  test("a ninth that is a workstation, apart, raises nothing", async () => {
    await insertAgents(pool, [
      ...falling(8, minutes(19), 17),
      { ...WORKSTATION, ago: minutes(16) },
      ...reporting(20),
    ]);
    await scanHarness(pool).scan();
    expect(await incidentsOf(pool)).toHaveLength(1);
    expect(await silencesOf(pool)).toHaveLength(9);
  });

  test("when the first reaches its time the others are taken with it, and not before", async () => {
    const early = falling(5, minutes(14) + 55, 25);
    await insertAgents(pool, early);
    await scanHarness(pool).scan();
    expect([await incidentsOf(pool), await silencesOf(pool)]).toEqual([[], []]);
    // The first at 15:01, the last at 13:21.
    await emptied(pool);
    await insertAgents(pool, falling(5, minutes(15) + 1, 25));
    await scanHarness(pool).scan();
    expect(await incidentsOf(pool)).toHaveLength(1);
    expect(await silencesOf(pool)).toHaveLength(5);
  });

  test("150 at once: one incident with the 150, and single silences besides", async () => {
    const singles = Array.from({ length: 3 }, (_, i) => ({ ago: minutes(200) + i * 600 }));
    await insertAgents(pool, [...falling(150, minutes(16), 0.3), ...singles]);
    const sent = bothChannels();
    await scanHarness(pool, { notify: sent.notify }).scan();
    const incidents = await incidentsOf(pool);
    expect(incidents.map((i) => i.title).sort()).toEqual([
      "150 agents stopped reporting at once",
      ...Array(3).fill("Agent stopped reporting"),
    ]);
    const group = incidents.find((i) => i.title.startsWith("150"));
    expect(
      (await silencesOf(pool)).filter((s) => s.incident_id === group?.incident_id),
    ).toHaveLength(150);
    expect(sent.emails).toHaveLength(4);
  });

  test("it carries the always-on agent silent the longest, or the one silent the longest", async () => {
    const ids = await insertAgents(pool, [
      { ...WORKSTATION, ago: minutes(17) },
      { ...WORKSTATION, ago: minutes(17) - 10 },
      { ago: minutes(17) - 20 },
      { ...WORKSTATION, ago: minutes(17) - 30, alwaysOn: true },
      { ago: minutes(17) - 15, alwaysOn: false },
    ]);
    await scanHarness(pool).scan();
    expect((await incidentsOf(pool)).map((i) => i.agent_id)).toEqual([ids[2]]);
    expect(await silencesOf(pool)).toHaveLength(5);
  });

  test("a row says whether its own agent had an alert before", async () => {
    const ids = await insertAgents(pool, falling(5, minutes(16), 5));
    await pool.query(
      `INSERT INTO alerts (alert_id, agent_id, title, severity_id, cg_detection_source, rule_id,
         source_events, heuristic_score, final_score, dedup_key, event_time)
       SELECT gen_random_uuid(), agent_id, 't', 3, 'rule', 'rule.x', ARRAY[gen_random_uuid()], 0.6, 0.6,
              'k', last_seen - interval '5 minutes' FROM agents WHERE agent_id = $1`,
      [ids[3]],
    );
    await scanHarness(pool).scan();
    expect((await silencesOf(pool)).map((s) => s.after_alert)).toEqual([
      false,
      false,
      false,
      true,
      false,
    ]);
  });

  test("one of 5 that reports between the read and the transaction: no group", async () => {
    const ids = await insertAgents(pool, [
      { ago: minutes(17) },
      ...falling(4, minutes(17) - 10, 10),
    ]);
    let changed = false;
    const h = scanHarness(pool, {
      beforeTransaction: async (agentIds) => {
        if (changed) return;
        changed = true;
        expect([...agentIds].sort()).toEqual([...ids].sort());
        await pool.query("UPDATE agents SET last_seen = now() WHERE agent_id = $1", [ids[4]]);
      },
    });
    await h.scan();
    // The server among those left is judged alone; the workstations raise nothing.
    expect((await incidentsOf(pool)).map((i) => [i.title, i.agent_id])).toEqual([
      ["Agent stopped reporting", ids[0]],
    ]);
    expect((await silencesOf(pool)).map((s) => s.agent_id)).toEqual(ids.slice(0, 4));
    expect(h.lines).toEqual([]);
  });

  test("one of 6 that is revoked in between: a group of the 5 left", async () => {
    const ids = await insertAgents(pool, falling(6, minutes(17), 10));
    let changed = false;
    await scanHarness(pool, {
      beforeTransaction: async () => {
        if (changed) return;
        changed = true;
        await pool.query(
          "UPDATE agents SET revoked_at = now(), revocation_reason = 'r' WHERE agent_id = $1",
          [ids[0]],
        );
      },
    }).scan();
    expect((await incidentsOf(pool)).map((i) => [i.title, i.agent_id])).toEqual([
      ["5 agents stopped reporting at once", ids[1]],
    ]);
  });

  test("6 that said stop within 2 minutes: one cg.agent_stopped, 5 minutes in", async () => {
    const stop = { ...WORKSTATION, leaving: "stop" } as const;
    await insertAgents(pool, falling(6, minutes(4) + 55, 20, stop));
    await scanHarness(pool).scan();
    expect(await incidentsOf(pool)).toEqual([]);
    await emptied(pool);
    const ids = await insertAgents(pool, falling(6, minutes(5) + 1, 20, stop));
    const sent = bothChannels();
    await scanHarness(pool, { notify: sent.notify }).scan();
    expect(await builtInAlerts(pool)).toEqual([
      expect.objectContaining({
        agent_id: ids[0],
        rule_id: "cg.agent_stopped",
        title: "6 agents were stopped at once",
        severity_id: 4,
      }),
    ]);
    expect((await incidentsOf(pool)).map((i) => [i.title, i.severity_id])).toEqual([
      ["6 agents were stopped at once", 4],
    ]);
    expect((await silencesOf(pool)).map((s) => s.leaving)).toEqual(Array(6).fill("stop"));
    expect(sent.emails).toHaveLength(1);
  });

  test("3 that said stop and 3 that said nothing: no group", async () => {
    const ids = await insertAgents(pool, [
      ...falling(3, minutes(16), 5, { ...WORKSTATION, leaving: "stop" }),
      ...falling(3, minutes(16) - 2, 5),
    ]);
    await scanHarness(pool).scan();
    const incidents = await incidentsOf(pool);
    expect(incidents.map((i) => i.title)).toEqual(
      Array(3).fill("Agent stopped while the computer was on"),
    );
    expect(incidents.map((i) => i.agent_id).sort()).toEqual(ids.slice(0, 3).sort());
    expect(await silencesOf(pool)).toHaveLength(6);
  });

  test("5 that announced a shutdown are nobody's group", async () => {
    await insertAgents(pool, falling(5, minutes(16), 5, { leaving: "shutdown" }));
    await scanHarness(pool).scan();
    expect([await incidentsOf(pool), await silencesOf(pool)]).toEqual([[], []]);
  });

  test("two orgs: one each, and neither counts for the other", async () => {
    await insertAgents(pool, [
      ...falling(5, minutes(16), 5, { ...WORKSTATION, orgId: "a" }),
      ...falling(6, minutes(16), 5, { ...WORKSTATION, orgId: "b" }),
      ...falling(4, minutes(16), 5, { ...WORKSTATION, orgId: "c" }),
      ...reporting(80, { orgId: "d" }),
    ]);
    await scanHarness(pool).scan();
    expect((await incidentsOf(pool)).map((i) => [i.org_id, i.title]).sort()).toEqual([
      ["a", "5 agents stopped reporting at once"],
      ["b", "6 agents stopped reporting at once"],
    ]);
    for (const row of await silencesOf(pool)) {
      expect(row.incident_id === null, row.org_id).toBe(row.org_id === "c");
    }
  });

  test("a group waits for the health guard as its line does", async () => {
    await insertAgents(pool, falling(5, minutes(16), 5));
    await insertAgent(pool, { ago: 10 });
    const h = scanHarness(pool, { healthyMs: 15 * 60_000 - 1 });
    await h.scan();
    expect(await incidentsOf(pool)).toEqual([]);
    h.clock.mono += 1;
    await h.scan();
    expect(await incidentsOf(pool)).toHaveLength(1);
  });
});
