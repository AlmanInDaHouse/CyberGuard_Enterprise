import type pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { insertSuppression } from "./helpers/controls.js";
import {
  type AgentFixture,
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

// silent_ac_010 — SPEC-036 Amendment 2026-12-25 §2: each line of the table for an agent alone, a
// minute before its time and at it. Lines 3 and 7 for several agents and for a return are
// silent_ac_011's and 012's.

const SILENT = { rule_id: "cg.agent_silent", title: "Agent stopped reporting", severity_id: 3 };
const STOPPED = {
  rule_id: "cg.agent_stopped",
  title: "Agent stopped while the computer was on",
  severity_id: 4,
};

let db: SilenceDatabase;
let config: Config;
let pool: pg.Pool;

beforeAll(async () => {
  db = await silenceDatabase(inject("ingestConfig"), "010");
  ({ config, pool } = db);
  await pool.query(
    `INSERT INTO detection_rules (rule_id, title, level, category, severity_id, class_uid, cg_mitre, loaded)
     VALUES ('rule.x', 'x', 'medium', 'process_creation', 3, 1007, '{}', true)`,
  );
});
beforeEach(() => emptied(pool));
afterAll(async () => {
  await db?.drop();
});

/** What one scan raises of an agent: its alert, or null. */
async function raisedOf(agent: AgentFixture): Promise<object | null> {
  await emptied(pool);
  await insertAgent(pool, agent);
  await scanHarness(pool).scan();
  const [alert, ...more] = await builtInAlerts(pool);
  expect(more).toEqual([]);
  expect(await incidentsOf(pool)).toHaveLength(alert === undefined ? 0 : 1);
  if (alert === undefined) return null;
  const { rule_id, title, severity_id } = alert;
  return { rule_id, title, severity_id };
}

describe("silent_ac_010 — each line, a minute before its time and at it", () => {
  const LONG = minutes(60 * 24 * 3);
  test.each<[string, AgentFixture, AgentFixture, object | null]>([
    [
      "1: a stop on a server",
      { ago: minutes(4), leaving: "stop" },
      { ago: minutes(5) + 1, leaving: "stop" },
      STOPPED,
    ],
    [
      "1: a stop on a workstation",
      { ago: minutes(4), kind: "workstation", leaving: "stop" },
      { ago: minutes(5) + 1, kind: "workstation", leaving: "stop" },
      STOPPED,
    ],
    [
      "2: a shutdown of a server",
      { ago: minutes(14), leaving: "shutdown" },
      { ago: LONG, leaving: "shutdown" },
      null,
    ],
    [
      "2: a suspend of a server",
      { ago: minutes(14), leaving: "suspend" },
      { ago: LONG, leaving: "suspend" },
      null,
    ],
    [
      "2: a shutdown of a workstation",
      { ago: minutes(14), kind: "workstation", leaving: "shutdown" },
      { ago: LONG, kind: "workstation", leaving: "shutdown" },
      null,
    ],
    [
      "2: a suspend of a workstation",
      { ago: minutes(14), kind: "workstation", leaving: "suspend" },
      { ago: LONG, kind: "workstation", leaving: "suspend" },
      null,
    ],
    ["4: a server", { ago: minutes(14) }, { ago: minutes(15) + 1 }, SILENT],
    [
      "4: a workstation an admin marked",
      { ago: minutes(14), kind: "workstation", alwaysOn: true },
      { ago: minutes(15) + 1, kind: "workstation", alwaysOn: true },
      SILENT,
    ],
    [
      "4: a computer whose kind was never sent, marked",
      { ago: minutes(14), kind: null, alwaysOn: true },
      { ago: minutes(15) + 1, kind: null, alwaysOn: true },
      SILENT,
    ],
    [
      "6: a server an admin marked as not",
      { ago: minutes(14), alwaysOn: false },
      { ago: LONG, alwaysOn: false },
      null,
    ],
    [
      "6: a workstation",
      { ago: minutes(14), kind: "workstation" },
      { ago: LONG, kind: "workstation" },
      null,
    ],
    [
      "6: a computer whose kind was never sent",
      { ago: minutes(14), kind: null },
      { ago: LONG, kind: null },
      null,
    ],
  ])("line %s", async (_name, before, at, raised) => {
    expect(await raisedOf(before)).toBeNull();
    expect(await raisedOf(at)).toEqual(raised);
  });

  test("a stop's alert: its score, its key and its incident's", async () => {
    const agentId = await insertAgent(pool, { ago: minutes(6), leaving: "stop" });
    await scanHarness(pool).scan();
    const r = await pool.query(
      `SELECT a.dedup_key, a.heuristic_score, a.final_score, a.cg_mitre, a.source_events,
              a.cg_detection_source, a.event_time = g.last_seen AS at_last_seen, i.title,
              i.severity_id, i.grouping_key,
              floor(extract(epoch FROM g.last_seen) * 1000)::bigint::text AS ms
         FROM alerts a JOIN agents g USING (agent_id) JOIN incidents i USING (agent_id)`,
    );
    const ms = BigInt(r.rows[0]?.ms as string);
    expect(r.rows).toEqual([
      {
        dedup_key: `${agentId}::cg.agent_stopped::silence/${ms}::${ms / 300_000n}`,
        heuristic_score: "0.800",
        final_score: "0.800",
        cg_mitre: { tactics: ["defense-evasion"], techniques: ["T1562.001"] },
        source_events: [],
        cg_detection_source: "rule",
        at_last_seen: true,
        title: "Agent stopped while the computer was on",
        severity_id: 4,
        grouping_key: `default::${agentId}::silence/${ms}::${ms / 1_800_000n}`,
        ms: String(ms),
      },
    ]);
    expect((await silencesOf(pool))[0]).toMatchObject({ leaving: "stop", open: true });
  });
});

describe("silent_ac_010 — line 5: a recent alert", () => {
  interface RecentAlert {
    ruleId?: string;
    severityId?: number;
    /** Seconds from the silence's start to the alert's event; negative before it. */
    at: number;
    suppressed?: boolean;
    ofAnother?: boolean;
  }

  async function insertRecent(agentId: string, a: RecentAlert): Promise<void> {
    const builtIn = a.ruleId?.startsWith("cg.") ?? false;
    const suppression = a.suppressed
      ? await insertSuppression(config, { orgId: "default", ruleId: "rule.x" })
      : null;
    const other = a.ofAnother ? await insertAgent(pool, { ago: 10 }) : agentId;
    await pool.query(
      `INSERT INTO alerts (alert_id, agent_id, title, severity_id, cg_detection_source, rule_id,
         source_events, heuristic_score, final_score, dedup_key, event_time, suppression_id)
       SELECT gen_random_uuid(), $2, 't', $3, 'rule', $4, $5::uuid[], 0.6, 0.6,
              gen_random_uuid()::text, last_seen + make_interval(secs => $6), $7
         FROM agents WHERE agent_id = $1`,
      [
        agentId,
        other,
        a.severityId ?? 3,
        a.ruleId ?? "rule.x",
        builtIn ? [] : [globalThis.crypto.randomUUID()],
        a.at,
        suppression,
      ],
    );
  }

  /** The alerts of cg.agent_silent of a workstation silent for `ago` after `recent`. */
  async function silencedAfter(recent: RecentAlert, ago = minutes(16)): Promise<number> {
    const agentId = await insertAgent(pool, { ago, kind: "workstation" });
    await insertRecent(agentId, recent);
    await scanHarness(pool).scan();
    const raised = (await silencesOf(pool)).filter((s) => s.alert_id !== null);
    for (const row of raised) expect(row).toMatchObject({ agent_id: agentId, after_alert: true });
    return raised.length;
  }

  test.each<[string, RecentAlert]>([
    ["Medium, a minute before", { at: -60 }],
    ["Critical, 59 minutes before", { at: -minutes(59), severityId: 5 }],
    // The endpoint writes the event's time: its clock may be ahead of the database's.
    ["Medium, by a clock 4 minutes ahead", { at: minutes(4) }],
  ])("%s: the silence raises cg.agent_silent, 15 minutes in", async (_name, recent) => {
    expect(await silencedAfter(recent, minutes(14))).toBe(0);
    await emptied(pool);
    expect(await silencedAfter(recent)).toBe(1);
    expect((await builtInAlerts(pool)).map((a) => a.rule_id)).toEqual(["cg.agent_silent"]);
  });

  test.each<[string, RecentAlert]>([
    ["Low", { at: -60, severityId: 2 }],
    ["suppressed", { at: -60, suppressed: true }],
    ["61 minutes old", { at: -minutes(61) }],
    ["another agent's", { at: -60, ofAnother: true }],
  ])("%s: nothing", async (_name, recent) => {
    expect(await silencedAfter(recent)).toBe(0);
    expect(await silencesOf(pool)).toEqual([
      expect.objectContaining({
        alert_id: null,
        incident_id: null,
        after_alert: false,
        open: true,
      }),
    ]);
  });

  test("of a built-in rule: nothing", async () => {
    expect(await silencedAfter({ at: -60, ruleId: "cg.agent_silent" })).toBe(0);
  });

  test("an announced silence raises nothing for it", async () => {
    const agentId = await insertAgent(pool, {
      ago: minutes(60),
      kind: "workstation",
      leaving: "suspend",
    });
    await insertRecent(agentId, { at: -60, severityId: 5 });
    await scanHarness(pool).scan();
    expect(await incidentsOf(pool)).toEqual([]);
  });

  test("a silence that two lines fit has one alert, and says what came before it", async () => {
    const agentId = await insertAgent(pool, { ago: minutes(16) });
    await insertRecent(agentId, { at: -60 });
    const h = scanHarness(pool);
    await h.scan();
    await h.scan();
    expect(await incidentsOf(pool)).toHaveLength(1);
    expect(await silencesOf(pool)).toEqual([
      expect.objectContaining({ after_alert: true, alert_id: expect.any(String) }),
    ]);
  });

  test("a late alert counts, and so does an admin's mark: the silence is judged again while it lasts", async () => {
    const [late, marked, neither] = await insertAgents(pool, [
      { ago: minutes(20), kind: "workstation" },
      { ago: minutes(40), kind: "workstation" },
      { ago: minutes(60), kind: "workstation" },
    ]);
    const h = scanHarness(pool);
    await h.scan();
    expect(await incidentsOf(pool)).toEqual([]);
    expect(await silencesOf(pool)).toHaveLength(3);
    await insertRecent(late as string, { at: -minutes(30) });
    await h.scan();
    expect((await incidentsOf(pool)).map((i) => i.agent_id)).toEqual([late]);
    await pool.query("UPDATE agents SET always_on = true WHERE agent_id = $1", [marked]);
    await h.scan();
    await h.scan();
    expect((await incidentsOf(pool)).map((i) => i.agent_id)).toEqual([late, marked]);
    expect(
      (await silencesOf(pool)).map((s) => [s.agent_id, s.alert_id !== null, s.after_alert]),
    ).toEqual([
      [neither, false, false],
      [marked, true, false],
      [late, true, true],
    ]);
  });
});
