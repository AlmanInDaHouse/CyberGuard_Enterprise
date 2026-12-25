import type pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, inject, test } from "vitest";
import type { HostState } from "../src/schemas.js";
import { type RenewHarness, startRenewHarness } from "./helpers/renew.js";
import { enrolled, heartbeat } from "./helpers/response.js";
import { type RuntimePostgres, startRuntimePostgres } from "./helpers/runtime-postgres.js";
import {
  builtInAlerts,
  emptied,
  hostState,
  incidentsOf,
  minutes,
  scanHarness,
  silencesOf,
  silentFor,
} from "./helpers/silence.js";
import type { AgentIdentity } from "./helpers/test-client.js";

// silent_ac_013 — SPEC-036 Amendment 2026-12-25 §3: a network's alert closes itself, through the
// function that ingest's runtime role may call, and nothing else does. The route, the scan and each
// attempt to go further run as that role, against the bundle's Postgres.

let stack: RuntimePostgres;
let harness: RenewHarness;
/** As the runtime role. */
let runtime: pg.Pool;
let owner: pg.Pool;

beforeAll(async () => {
  stack = await startRuntimePostgres(inject("ingestConfig"));
  runtime = stack.runtimePool;
  owner = stack.superPool;
  harness = await startRenewHarness(stack.runtime);
}, 240_000);
beforeEach(() => emptied(owner));
afterAll(async () => {
  await harness?.close();
  await stack?.stop();
});

const SAME = hostState({ kind: "server" });
const REBOOTED: HostState = { ...SAME, windows_seconds: 0, agent_seconds: 0 };
const STARTED: HostState = { ...SAME, agent_seconds: 0 };

async function report(identity: AgentIdentity, state: HostState | null): Promise<void> {
  const answer = await heartbeat(harness, identity, {
    ...(state === null ? {} : { body: { host_state: state } }),
  });
  expect(answer.status).toBe(200);
}

/** `states.length` agents silent at once for 16 minutes, raised by a scan of the runtime role's. */
async function silent(states: HostState[]): Promise<AgentIdentity[]> {
  const agents: AgentIdentity[] = [];
  for (const state of states) {
    const identity = await enrolled(harness, stack.owner);
    await report(identity, state);
    await silentFor(owner, identity.agentId, minutes(16));
    agents.push(identity);
  }
  await scan();
  expect(await statuses()).toEqual({ incidents: ["open"], alerts: ["new"] });
  return agents;
}

const servers = (n: number): HostState[] => Array.from({ length: n }, () => SAME);

async function scan(): Promise<ReturnType<typeof scanHarness>> {
  const h = scanHarness(runtime);
  await h.scan();
  expect(h.lines.filter((l) => l.level !== "info")).toEqual([]);
  return h;
}

async function statuses(): Promise<{ incidents: string[]; alerts: string[] }> {
  return {
    incidents: (await incidentsOf(owner)).map((i) => i.status),
    alerts: (await builtInAlerts(owner)).map((a) => a.status),
  };
}

const OPEN = { incidents: ["open"], alerts: ["new"] };
const CLOSED = { incidents: ["resolved"], alerts: ["resolved"] };

/** An alert of a rule file on the agent, `before` its last request. */
async function alertBefore(agentId: string, before = "10 minutes"): Promise<void> {
  await owner.query(
    `INSERT INTO alerts (alert_id, agent_id, title, severity_id, cg_detection_source, rule_id,
       source_events, heuristic_score, final_score, dedup_key, event_time)
     SELECT gen_random_uuid(), agent_id, 't', 3, 'rule', 'rule.x', ARRAY[gen_random_uuid()], 0.6, 0.6,
            gen_random_uuid()::text, last_seen - $2::interval FROM agents WHERE agent_id = $1`,
    [agentId, before],
  );
}

/** Lets `seconds` go by since the agents came back, as the scan read it. */
async function back(seconds: number): Promise<void> {
  await owner.query(
    `UPDATE agent_silences SET resumed_at = resumed_at - make_interval(secs => $1),
            silent_since = silent_since - make_interval(secs => $1) WHERE resumed_at IS NOT NULL`,
    [seconds],
  );
}

/** The scan that reads the returns, and one 15 minutes later. */
async function settled(): Promise<ReturnType<typeof scanHarness>> {
  await scan();
  await back(minutes(15));
  return scan();
}

/** An alert of a rule file on the agent, at a time told from its one silence. */
async function ruleAlert(agentId: string, at: string, severity = 3): Promise<void> {
  await owner.query(
    `INSERT INTO alerts (alert_id, agent_id, title, severity_id, cg_detection_source, rule_id,
       source_events, heuristic_score, final_score, dedup_key, event_time)
     SELECT gen_random_uuid(), agent_id, 't', $2, 'rule', 'rule.x', ARRAY[gen_random_uuid()], 0.6, 0.6,
            gen_random_uuid()::text, ${at} FROM agent_silences WHERE agent_id = $1`,
    [agentId, severity],
  );
}

describe("silent_ac_013 — closing", () => {
  test("an agent that comes back the same: its incident and its alert are resolved, by ingest's role", async () => {
    const [agent] = await silent(servers(1));
    await report(agent as AgentIdentity, SAME);
    const h = await settled();
    expect(await statuses()).toEqual(CLOSED);
    const [incident] = await incidentsOf(owner);
    expect(h.logged("agent_silence_incident_resolved").map((l) => l.fields)).toEqual([
      { incident_id: incident?.incident_id, org_id: "default" },
    ]);
    const history = await owner.query(
      `SELECT object_kind, field, old_value, new_value, changed_by_role FROM triage_history
        ORDER BY history_id`,
    );
    const change = { field: "status", new_value: "resolved", changed_by_role: "cg_ingest" };
    expect(history.rows).toEqual([
      { object_kind: "incident", old_value: "open", ...change },
      { object_kind: "alert", old_value: "new", ...change },
    ]);
    // Another scan changes nothing.
    await scan();
    expect((await owner.query("SELECT 1 FROM triage_history")).rows).toHaveLength(2);
  });

  test.each<[string, HostState | null]>([
    ["windows_started", REBOOTED],
    ["agent_started", STARTED],
    ["unknown", null],
  ])("not on %s", async (ended, state) => {
    const [agent] = await silent(servers(1));
    await report(agent as AgentIdentity, state);
    await settled();
    expect((await silencesOf(owner)).map((s) => s.ended)).toEqual([ended]);
    expect(await statuses()).toEqual(OPEN);
  });

  test("not with a person assigned, nor with a status a person set", async () => {
    for (const set of ["assigned_to = 'u-1'", "status = 'acknowledged'", "status = 'contained'"]) {
      await emptied(owner);
      const [agent] = await silent(servers(1));
      await owner.query(`UPDATE incidents SET ${set}`);
      const before = await statuses();
      await report(agent as AgentIdentity, SAME);
      await settled();
      expect(await statuses(), set).toEqual(before);
    }
  });

  test("an alert someone triaged keeps its status", async () => {
    const [agent] = await silent(servers(1));
    await owner.query("UPDATE alerts SET status = 'acknowledged'");
    await report(agent as AgentIdentity, SAME);
    await settled();
    expect(await statuses()).toEqual({ incidents: ["resolved"], alerts: ["acknowledged"] });
  });

  test("a group: not while one agent is still away, and once all are back", async () => {
    const agents = await silent(servers(5));
    for (const agent of agents.slice(1)) await report(agent, SAME);
    await settled();
    expect(await statuses()).toEqual(OPEN);
    await report(agents[0] as AgentIdentity, SAME);
    await settled();
    expect(await statuses()).toEqual(CLOSED);
  });

  test("a group: not when one of its agents ended otherwise", async () => {
    const agents = await silent(servers(5));
    for (const [i, agent] of agents.entries()) await report(agent, i === 3 ? REBOOTED : SAME);
    await settled();
    expect(await statuses()).toEqual(OPEN);
  });

  test("not when it had an alert before, a server among a group or alone, a late one included", async () => {
    const seen = async (states: HostState[], late: boolean) => {
      await emptied(owner);
      const agents: AgentIdentity[] = [];
      for (const state of states) {
        const identity = await enrolled(harness, stack.owner);
        await report(identity, state);
        await silentFor(owner, identity.agentId, minutes(16));
        agents.push(identity);
      }
      const first = agents[0] as AgentIdentity;
      if (!late) await alertBefore(first.agentId);
      await scan();
      expect(await incidentsOf(owner)).toHaveLength(1);
      if (late) await alertBefore(first.agentId);
      for (const agent of agents) await report(agent, SAME);
      await settled();
      expect((await incidentsOf(owner)).map((i) => i.status)).toEqual(["open"]);
      expect((await silencesOf(owner)).filter((s) => s.after_alert)).toEqual([
        expect.objectContaining({ agent_id: first.agentId }),
      ]);
    };
    await seen(servers(1), false);
    await seen(servers(1), true);
    await seen([SAME, ...Array.from({ length: 4 }, () => hostState())], false);
    await seen([SAME, ...Array.from({ length: 4 }, () => hostState())], true);
  });

  test("not before 15 minutes after the return, when what the agent kept has been read", async () => {
    const [agent] = await silent(servers(1));
    await report(agent as AgentIdentity, SAME);
    await scan();
    expect((await silencesOf(owner)).map((s) => s.ended)).toEqual(["reached_again"]);
    expect(await statuses()).toEqual(OPEN);
    await back(minutes(15) - 30);
    await scan();
    expect(await statuses()).toEqual(OPEN);
    await back(30);
    await scan();
    expect(await statuses()).toEqual(CLOSED);
  });

  test("not when an alert of before the silence comes with what the agent kept", async () => {
    const [agent] = await silent(servers(1));
    await report(agent as AgentIdentity, SAME);
    await scan();
    await back(minutes(15));
    await ruleAlert(agent?.agentId as string, "silent_since - interval '10 minutes'");
    await scan();
    expect(await statuses()).toEqual(OPEN);
  });

  test("not when something was detected on the computer while its agent could not be heard", async () => {
    const [agent] = await silent(servers(1));
    await report(agent as AgentIdentity, SAME);
    await scan();
    await back(minutes(15));
    await ruleAlert(agent?.agentId as string, "silent_since + interval '10 minutes'");
    await scan();
    expect(await statuses()).toEqual(OPEN);
    // Nor does an alert of after its return keep it open, nor one below Medium.
    await owner.query("DELETE FROM alerts WHERE rule_id = 'rule.x'");
    await ruleAlert(agent?.agentId as string, "resumed_at + interval '1 minute'");
    await ruleAlert(agent?.agentId as string, "silent_since + interval '10 minutes'", 2);
    await scan();
    expect(await statuses()).toEqual(CLOSED);
  });

  test("a cg.agent_stopped never closes", async () => {
    const identity = await enrolled(harness, stack.owner);
    await report(identity, { ...SAME, leaving: "stop" });
    await silentFor(owner, identity.agentId, minutes(6));
    await scan();
    expect((await builtInAlerts(owner)).map((a) => a.rule_id)).toEqual(["cg.agent_stopped"]);
    await report(identity, SAME);
    await settled();
    expect((await silencesOf(owner)).map((s) => s.ended)).toEqual(["reached_again"]);
    expect(await statuses()).toEqual(OPEN);
  });
});

describe("silent_ac_013 — the role goes no further", () => {
  async function refused(text: string, values: unknown[] = []): Promise<void> {
    const err = await runtime.query(text, values).then(
      () => null,
      (e: unknown) => e as { code?: string },
    );
    expect(err?.code, text).toBe("42501");
  }

  test("it changes no status, no assignee and no mark, and deletes no row", async () => {
    await silent(servers(1));
    for (const text of [
      "UPDATE incidents SET status = 'resolved'",
      "UPDATE incidents SET assigned_to = NULL",
      "UPDATE alerts SET status = 'resolved'",
      "UPDATE agents SET always_on = false",
      "DELETE FROM agent_silences",
      "UPDATE agent_silences SET silent_since = now()",
      "UPDATE agent_silences SET detected_at = now()",
      "UPDATE silence_summaries SET claimed_at = now()",
      "DELETE FROM incidents",
      "DELETE FROM alerts",
      "TRUNCATE agent_silences",
      "INSERT INTO triage_history DEFAULT VALUES",
    ]) {
      await refused(text);
    }
    expect(await statuses()).toEqual(OPEN);
  });

  test("without its two functions the scan says so, and its alerts go on", async () => {
    const [agent] = await silent(servers(1));
    await report(agent as AgentIdentity, SAME);
    await scan();
    await back(minutes(15));
    const functions = "agent_silences_resolve(uuid), agent_silences_expire()";
    await owner.query(`REVOKE EXECUTE ON FUNCTION ${functions} FROM cg_ingest`);
    const h = scanHarness(runtime);
    try {
      await h.scan();
      expect(h.lines.filter((l) => l.level === "error")).toEqual(
        ["incidents", "expiry"].map((step) => ({
          level: "error",
          event: "silence_scan_failed",
          fields: { step, code: "42501" },
        })),
      );
      expect(h.health.healthyMs()).toBe(3_600_000);
    } finally {
      await owner.query(`GRANT EXECUTE ON FUNCTION ${functions} TO cg_ingest`);
    }
    expect(await statuses()).toEqual(OPEN);
    // What the failure left undone, the next scan does.
    await h.scan();
    expect(await statuses()).toEqual(CLOSED);
  });

  test("the function closes no incident of a rule file, whatever the role writes where it may", async () => {
    // An agent's silence closed as it should be, and an incident of a rule file on the same agent.
    const [agent] = await silent(servers(1));
    const agentId = agent?.agentId as string;
    const [silence] = await builtInAlerts(owner);
    const incidentId = globalThis.crypto.randomUUID();
    await owner.query(
      `INSERT INTO incidents (incident_id, agent_id, title, alert_ids, severity_id, grouping_key,
         window_start)
       VALUES ($1, $2::uuid, 'High', ARRAY[gen_random_uuid()], 4, 'default::' || $2::uuid || '::execution::1',
               now())`,
      [incidentId, agentId],
    );
    const attempt = async () =>
      (await runtime.query("SELECT agent_silences_resolve($1) AS done", [incidentId])).rows[0].done;
    expect(await attempt()).toBe(false);
    await runtime.query("UPDATE incidents SET alert_ids = ARRAY[$2::uuid] WHERE incident_id = $1", [
      incidentId,
      silence?.alert_id,
    ]);
    await runtime.query(
      `INSERT INTO agent_silences (agent_id, silent_since, org_id, alert_id, incident_id, resumed_at,
         ended)
       SELECT agent_id, silent_since - interval '2 hours', org_id, alert_id, $1,
              silent_since - interval '1 hour', 'reached_again' FROM agent_silences`,
      [incidentId],
    );
    expect(await attempt()).toBe(false);
    const status = await owner.query("SELECT status FROM incidents WHERE incident_id = $1", [
      incidentId,
    ]);
    expect(status.rows).toEqual([{ status: "open" }]);
  });

  test("a silence that raised an alert is not the deletion's, whatever the role writes", async () => {
    await silent(servers(1));
    await owner.query("UPDATE agent_silences SET silent_since = silent_since - interval '40 days'");
    const err = await runtime
      .query("UPDATE agent_silences SET alert_id = NULL, incident_id = NULL")
      .then(
        () => null,
        (e: unknown) => e as { code?: string },
      );
    expect(err?.code).toBe("P0001");
    await runtime.query(
      "UPDATE agent_silences SET ended = 'unknown', resumed_at = silent_since + interval '1 hour'",
    );
    const gone = await runtime.query("SELECT agent_silences_expire() AS rows");
    expect(gone.rows).toEqual([{ rows: "0" }]);
    expect(await silencesOf(owner)).toHaveLength(1);
  });
});
