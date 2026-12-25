import { type ClickHouseClient, createClient } from "@clickhouse/client";
import type pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { upsertIncident } from "../src/detect/incidents.js";
import { detectConfig } from "./helpers/detect.js";
import {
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
import { getExecutions, soarHarness, testPlaybook } from "./helpers/soar.js";

// silent_ac_003 — SPEC-036 §Data contracts §4 and §5: a silence's incident has a key of its own,
// its alert's title and severity (Amendment 2026-12-25 §2), and is notified and run through the
// playbooks as any incident is, once its transaction has committed.

let db: SilenceDatabase;
let config: Config;
let pool: pg.Pool;
let ch: ClickHouseClient;

beforeAll(async () => {
  db = await silenceDatabase(inject("ingestConfig"), "003");
  ({ config, pool } = db);
  ch = createClient({ url: config.INGEST_CH_URL });
});
beforeEach(() => emptied(pool));
afterAll(async () => {
  await ch?.close();
  await db?.drop();
});

/** An agent's `last_seen` as epoch milliseconds, cut, and as a `Date` read. */
async function lastSeen(agentId: string): Promise<{ ms: bigint; date: Date }> {
  const r = await pool.query<{ ms: string; last_seen: Date }>(
    `SELECT floor(extract(epoch FROM last_seen) * 1000)::bigint::text AS ms, last_seen
       FROM agents WHERE agent_id = $1`,
    [agentId],
  );
  const row = r.rows[0] as { ms: string; last_seen: Date };
  return { ms: BigInt(row.ms), date: row.last_seen };
}

describe("silent_ac_003 — the incident", () => {
  test("its key, title, severity, techniques, window and org; no other incident takes its alert", async () => {
    const agentId = await insertAgent(pool, { orgId: "org-003", ago: minutes(16) });
    const { ms, date } = await lastSeen(agentId);
    // An open incident of a rule file, of the same tactic, agent and window.
    const other = await upsertIncident(
      { ...detectConfig(config, "org-003"), stores: { pool, ch } },
      {
        alertId: globalThis.crypto.randomUUID(),
        orgId: "org-003",
        agentId,
        cgMitre: { tactics: ["defense-evasion"], techniques: ["T1070.001"] },
        eventTime: date.toISOString().replace("T", " ").replace("Z", ""),
        severityId: 4,
      },
    );
    await scanHarness(pool).scan();
    const [alert] = await builtInAlerts(pool);
    const r = await pool.query<Record<string, unknown>>(
      `SELECT incident_id, org_id, agent_id, title, status, activity_id, cg_mitre, alert_ids,
              assigned_to, severity_id, grouping_key, window_start
         FROM incidents WHERE incident_id <> $1`,
      [other.incidentId],
    );
    const bucket = ms / 1_800_000n;
    expect(r.rows).toEqual([
      {
        incident_id: expect.stringMatching(/^[0-9a-f-]{14}7/),
        org_id: "org-003",
        agent_id: agentId,
        title: "Agent stopped reporting",
        status: "open",
        activity_id: 1,
        cg_mitre: { tactics: ["defense-evasion"], techniques: ["T1562.001"] },
        alert_ids: [alert?.alert_id],
        assigned_to: null,
        severity_id: 3,
        grouping_key: `org-003::${agentId}::silence/${ms}::${bucket}`,
        window_start: new Date(Number(bucket * 1_800_000n)),
      },
    ]);
    const untouched = await pool.query("SELECT alert_ids FROM incidents WHERE incident_id = $1", [
      other.incidentId,
    ]);
    expect(untouched.rows[0].alert_ids).toHaveLength(1);
    expect(untouched.rows[0].alert_ids).not.toContain(alert?.alert_id);
    expect(await silencesOf(pool)).toEqual([
      {
        agent_id: agentId,
        org_id: "org-003",
        leaving: null,
        after_alert: false,
        alert_id: alert?.alert_id,
        incident_id: r.rows[0]?.incident_id,
        open: true,
        ended: null,
      },
    ]);
  });
});

describe("silent_ac_003 — the notification and the playbooks", () => {
  test("one email and one post, with the alert's rule and the silence's start", async () => {
    const agentId = await insertAgent(pool, { orgId: "org-003", ago: minutes(16) });
    const sent = bothChannels();
    await scanHarness(pool, { notify: sent.notify }).scan();
    const [incident] = await incidentsOf(pool);
    expect(sent.emails).toHaveLength(1);
    expect(sent.emails[0]?.subject).toBe(
      "[CyberGuard] New incident (severity 3): Agent stopped reporting",
    );
    expect(sent.emails[0]?.text).toContain(incident?.incident_id);
    const { date } = await lastSeen(agentId);
    expect(sent.posts).toEqual([
      {
        text: `[CyberGuard] New incident ${incident?.incident_id}, severity Medium (3): Agent stopped reporting`,
        kind: "incident.created",
        incident_id: incident?.incident_id,
        org_id: "org-003",
        title: "Agent stopped reporting",
        severity_id: 3,
        severity: "Medium",
        rule_ids: ["cg.agent_silent"],
        agent_id: agentId,
        first_seen: date.toISOString(),
      },
    ]);
  });

  test("a sender that fails is logged with its code, and the scan goes on", async () => {
    await insertAgents(pool, [{ ago: minutes(16) }, { ago: minutes(20) }]);
    const failing = Object.assign(new Error("to soc@example.test"), { code: "ECONNREFUSED" });
    const sent = bothChannels({ throwOnSend: failing });
    await scanHarness(pool, { notify: sent.notify }).scan();
    const incidents = await incidentsOf(pool);
    expect(incidents).toHaveLength(2);
    expect(sent.failures).toEqual(
      incidents.map((i) => ({
        channel: "email",
        code: "ECONNREFUSED",
        incident_id: i.incident_id,
      })),
    );
    expect(sent.posts.map((p) => p.incident_id)).toEqual(incidents.map((i) => i.incident_id));
  });

  test("the notification finds the three rows committed", async () => {
    await insertAgent(pool, { ago: minutes(16) });
    let rows: number[] = [];
    const sent = bothChannels({
      onSend: async () => {
        rows = [
          (await builtInAlerts(pool)).length,
          (await incidentsOf(pool)).length,
          (await silencesOf(pool)).length,
        ];
      },
    });
    await scanHarness(pool, { notify: sent.notify }).scan();
    expect(rows).toEqual([1, 1, 1]);
  });

  test("a playbook that asks for 4 does not run on a silence, one that asks for 3 does; both run on a stop", async () => {
    const isolate = { id: "isolate", action: "agent.isolate", mode: "dry_run" } as const;
    const { soar, close } = soarHarness(config, [
      testPlaybook({ id: "pb_high", severityIdGte: 4, steps: [isolate] }),
      testPlaybook({ id: "pb_medium", severityIdGte: 3, steps: [isolate] }),
      testPlaybook({ id: "pb_ml", severityIdGte: 0, trustSources: ["ml"], steps: [isolate] }),
    ]);
    try {
      const [silent, stopped] = await insertAgents(pool, [
        { ago: minutes(16) },
        { ago: minutes(6), leaving: "stop" },
      ]);
      await scanHarness(pool, { soar }).scan();
      const incidents = await incidentsOf(pool);
      const ran = async (agentId: string | undefined) => {
        const incident = incidents.find((i) => i.agent_id === agentId);
        const rows = await getExecutions(config, incident?.incident_id as string);
        return rows.map((e) => `${e.playbook_id} ${e.status}`);
      };
      expect(await ran(silent)).toEqual(["pb_medium completed"]);
      expect(await ran(stopped)).toEqual(["pb_high completed", "pb_medium completed"]);
    } finally {
      await close();
    }
  });
});
