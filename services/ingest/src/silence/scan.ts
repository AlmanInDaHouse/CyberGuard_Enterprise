import type pg from "pg";
import { v7 as uuidv7 } from "uuid";
import { INCIDENT_CORRELATION_WINDOW_SECONDS } from "../detect/types.js";
import { sendFailureCode } from "../notify/errors.js";
import { NOTIFY_SEND_LIMIT_MS, type NotifyConfig, notifyIncidentCreated } from "../notify/index.js";
import { runPlaybooks } from "../soar/run.js";
import type { SoarConfig } from "../soar/types.js";
import type { HealthGuard } from "./health.js";
import {
  AGENT_SILENT,
  AGENT_STOPPED,
  BUILT_IN_MITRE,
  type BuiltInRule,
  SILENCE_THRESHOLD_MINUTES,
  STOP_THRESHOLD_MINUTES,
} from "./rules.js";
import { ALWAYS_ON, inTransaction, isoOf, lockAgents } from "./sql.js";
import { dueSummaries, sendSummary } from "./summary.js";

// SPEC-036 §Operational §1 and its Amendment 2026-12-25 §2 and §3 — one scan for silent agents.
//
// A silence is an agent and the exact `last_seen` it began at. Every comparison with it is made in
// SQL, by the database's clock, on the agent's row locked; no value of it passes through this
// service, whose `Date` would cut its microseconds. What comes out of the database is a text to tell
// one silence from another, the alert's time for its notice, and the log's.

/** The silences one scan raises one by one; a group, taken whole, is not counted (§2). */
export const MAX_SILENCES_PER_SCAN = 100;
/** The scans in a row in which an agent's transaction may fail before it is skipped. */
const MAX_FAILURES = 3;
/** A gap between scans longer than this is a host that slept (§Operational §2, twice the period). */
const MAX_GAP_MS = 120_000;
/** *Together* (§2): at least this many agents, and one in this many of those heard from in a day. */
const GROUP_MIN = 5;
const GROUP_ONE_IN = 10;

const MINUTE_MS = 60_000;

/** Whether the agent said `stop`; of those a scan judges, the others said nothing. */
const STOPPED = "(a.leaving IS NOT DISTINCT FROM 'stop')";
/** The time of the agent's line: 5 minutes after a stop, 15 when it said nothing. */
const LINE_TIME = `CASE WHEN ${STOPPED} THEN interval '${STOP_THRESHOLD_MINUTES} minutes'
                        ELSE interval '${SILENCE_THRESHOLD_MINUTES} minutes' END`;
const GROUP_SPAN = "interval '2 minutes'";
/** The agents a scan judges: silent unless announced, without an alert for this silence. */
const JUDGED = `a.revoked_at IS NULL AND a.last_seen IS NOT NULL
  AND (a.leaving IS NULL OR a.leaving = 'stop')
  AND NOT EXISTS (SELECT 1 FROM agent_silences s
                   WHERE s.agent_id = a.agent_id AND s.silent_since = a.last_seen
                     AND s.alert_id IS NOT NULL)`;
/** A name for a silence, for this process to tell two of one agent apart. */
const nameOf = (since: string) => `extract(epoch FROM ${since})::text`;

/**
 * Line 5's alert: of a rule file, Medium or higher and not suppressed, in the hour before the
 * silence. Its time is the endpoint's, which may be ahead of the database's by the 5 minutes the
 * heartbeat route allows: an alert just before the silence is not lost to a clock. The function that
 * closes an incident reads the same (migration 0016).
 */
const alertBefore = (agentId: string, since: string) => `EXISTS (
  SELECT 1 FROM alerts r
   WHERE r.agent_id = ${agentId} AND r.rule_id ~ '^rule[.]'
     AND r.severity_id >= 3 AND r.suppression_id IS NULL
     AND r.event_time BETWEEN ${since} - interval '1 hour' AND ${since} + interval '5 minutes')`;

/** Where the scan logs (pino's `Logger` satisfies it): ids, codes and times, never a name. */
export interface SilenceLog {
  info(obj: Record<string, unknown>, msg: string): void;
  error(obj: Record<string, unknown>, msg: string): void;
}

export interface SilenceScanDeps {
  pool: pg.Pool;
  health: HealthGuard;
  log: SilenceLog;
  /** SPEC-014's senders and SPEC-022's playbooks, as the detection cycle takes them. */
  notify?: NotifyConfig;
  soar?: SoarConfig;
  /** Ingest's wall clock, in milliseconds, which times the gap between scans alone. */
  now?: () => number;
  /** A test's seam: runs between the candidates' read and each transaction, with its agents. */
  beforeTransaction?: (agentIds: string[]) => Promise<void>;
}

/** One scan; `stopped`, asked between agents, ends it after the one in flight. */
export type SilenceScan = (stopped?: () => boolean) => Promise<void>;

/** An agent as the candidates' read gives it, in the order of its org, what it said and its start. */
interface Candidate {
  agent_id: string;
  silence: string;
  org_id: string;
  stopped: boolean;
  /** Whether its line's time has come. */
  due: boolean;
  /** Whether lines 1, 4 or 5 raise it alone. */
  raises: boolean;
  /** Whether `agent_silences` holds this silence already. */
  recorded: boolean;
  /** The candidates silent within 2 minutes of this one's start, it included. */
  together: number;
  /** The agents of its org heard from in the last 24 hours. */
  heard: number;
  /** Its place among all, the most recent first. */
  recency: number;
}

/** What a committed transaction raised, for the notice. */
interface Raised {
  incidentId: string;
  orgId: string;
  agentId: string;
  rule: BuiltInRule;
  title: string;
  eventTime: Date;
}

/** The column of `agents` a silence starts at: the current one's, or the one the agent is back from. */
type Since = "last_seen" | "last_silence_since";

/**
 * The alert and the incident of a silence, which `agentId` carries, and a row for the silence of each
 * of `members`: all from the agents' rows as they are, locked by the caller (§Data contracts §2 to
 * §4). Null when the alert is there already: another scan recorded it.
 */
async function insertRaised(
  client: pg.PoolClient,
  rule: BuiltInRule,
  since: Since,
  agentId: string,
  members: string[],
): Promise<Raised | null> {
  const title = members.length === 1 ? rule.title : rule.titleOf(members.length);
  const alertId = uuidv7();
  const start = `floor(extract(epoch FROM a.${since}) * 1000)::bigint`;
  const alert = await client.query<{ org_id: string; event_time: Date }>(
    `INSERT INTO alerts
       (alert_id, org_id, agent_id, title, severity_id, cg_detection_source, rule_id,
        source_events, heuristic_score, final_score, cg_mitre, dedup_key, event_time, match_fields)
     SELECT $2, a.org_id, a.agent_id, $3, $4, 'rule', $5::text, '{}', $6, $7, $8::jsonb,
            a.agent_id || '::' || $5::text || '::silence/' || ${start} || '::' || ${start} / 300000,
            a.${since}, '{}'
       FROM agents a WHERE a.agent_id = $1
     ON CONFLICT (dedup_key) DO NOTHING
     RETURNING org_id, event_time`,
    [
      agentId,
      alertId,
      title,
      rule.severityId,
      rule.id,
      rule.heuristicScore,
      rule.finalScore,
      JSON.stringify(BUILT_IN_MITRE),
    ],
  );
  const row = alert.rows[0];
  if (row === undefined) return null;
  const incidentId = uuidv7();
  const windowMs = INCIDENT_CORRELATION_WINDOW_SECONDS * 1000;
  // No other alert shares a silence's key, so this never joins an incident: it is a plain insert.
  await client.query(
    `INSERT INTO incidents
       (incident_id, org_id, agent_id, title, status, cg_mitre, alert_ids, severity_id, grouping_key,
        window_start)
     SELECT $2, a.org_id, a.agent_id, $3, 'open', $4::jsonb, ARRAY[$5::uuid], $6,
            a.org_id || '::' || a.agent_id || '::silence/' || ${start} || '::' || ${start} / ${windowMs},
            to_timestamp(${start} / ${windowMs} * ${INCIDENT_CORRELATION_WINDOW_SECONDS})
       FROM agents a WHERE a.agent_id = $1`,
    [agentId, incidentId, title, JSON.stringify(BUILT_IN_MITRE), alertId, rule.severityId],
  );
  const silences = await insertSilences(client, since, members, { alertId, incidentId });
  if (silences !== members.length) throw new Error("a silence's row was not written");
  return { incidentId, orgId: row.org_id, agentId, rule, title, eventTime: row.event_time };
}

/**
 * The rows of the silences of `agentIds`, with what the agent had said and whether an alert came
 * before. One that was there, without an alert, gains the ids; a silence the agent is back from is
 * written with its end and its reading.
 */
async function insertSilences(
  client: pg.PoolClient,
  since: Since,
  agentIds: string[],
  raised: { alertId: string; incidentId: string } | null,
): Promise<number> {
  const back = since === "last_silence_since";
  const written = await client.query(
    `INSERT INTO agent_silences AS s
       (agent_id, silent_since, org_id, leaving, after_alert, alert_id, incident_id, resumed_at, ended)
     SELECT a.agent_id, a.${since}, a.org_id, ${back ? "a.last_silence_leaving" : "a.leaving"},
            ${alertBefore("a.agent_id", `a.${since}`)}, $2, $3,
            ${back ? "a.last_silence_until, a.last_silence_ended" : "NULL, NULL"}
       FROM agents a WHERE a.agent_id = ANY($1::uuid[])
     ON CONFLICT (agent_id, silent_since) DO UPDATE
       SET alert_id = COALESCE(s.alert_id, excluded.alert_id),
           incident_id = COALESCE(s.incident_id, excluded.incident_id),
           after_alert = s.after_alert OR excluded.after_alert,
           resumed_at = excluded.resumed_at, ended = excluded.ended`,
    [agentIds, raised?.alertId ?? null, raised?.incidentId ?? null],
  );
  return written.rowCount ?? 0;
}

/** The agents a group is a part of: heard from in the last 24 hours, and not revoked. */
const HEARD = "h.revoked_at IS NULL AND h.last_seen >= now() - interval '24 hours'";

const enoughTogether = (n: number, heard: number): boolean =>
  n >= GROUP_MIN && n * GROUP_ONE_IN >= heard;

/**
 * A scan on `deps`, with what it keeps from one to the next in this process: when the last ended, and
 * the agents whose transaction failed (§Operational §1 and §2).
 *
 * In its order: the readings of the agents that came back, taken before anything is raised; those
 * that read `agent_started` (line 7); then, once the health guard is as old as each line's time, the
 * groups (lines 1 and 3) and the agents one by one (lines 1, 4 and 5), and a row for each silence
 * that raises nothing (line 6); then the incidents a network's return closes and the rows past their
 * time; and last, once a day, the summary of the silences that raise nothing (§4). Each alert, its
 * incident and its silences are one transaction, notified once it commits.
 */
export function createSilenceScan(deps: SilenceScanDeps): SilenceScan {
  const { pool, health, log } = deps;
  const now = deps.now ?? Date.now;
  /** The scans in a row in which the transaction of a silence, or of a group's, has failed. */
  const failures = new Map<string, number>();
  /** The silences of a group given up: judged one by one for as long as they last. */
  const apart = new Set<string>();
  let lastEndedAt: number | null = null;

  /** A silence's key there: another silence of the agent starts its own count. */
  const keyOf = (c: { agent_id: string; silence: string }) => `${c.agent_id} ${c.silence}`;
  const groupKeyOf = (first: Candidate) => `${first.org_id} ${first.stopped} ${first.silence}`;
  const skipped = (key: string): boolean => (failures.get(key) ?? 0) >= MAX_FAILURES;

  /**
   * A transaction over `agentIds`, whose failure is logged and counted, and never a failed scan; then
   * its notice. Says whether it failed.
   */
  async function attempt(
    key: string,
    agentIds: string[],
    work: (client: pg.PoolClient) => Promise<{ raised: Raised | null } | null>,
  ): Promise<"failed" | "done"> {
    let raised: Raised | null;
    // One agent is named; a group by its first, with how many it is.
    const who = {
      agent_id: agentIds[0],
      ...(agentIds.length > 1 ? { agents: agentIds.length } : {}),
    };
    try {
      await deps.beforeTransaction?.(agentIds);
      raised = (await inTransaction(pool, work))?.raised ?? null;
      failures.delete(key);
    } catch (err) {
      const count = (failures.get(key) ?? 0) + 1;
      failures.set(key, count);
      log.error({ ...who, code: sendFailureCode(err) }, "silence_scan_agent_failed");
      if (count === MAX_FAILURES) log.error(who, "silence_scan_agent_skipped");
      return "failed";
    }
    if (raised !== null) await announce(raised);
    return "done";
  }

  /** SPEC-014's notice and SPEC-022's playbooks of an incident, as detection's; neither throws. */
  async function announce(raised: Raised): Promise<void> {
    const fields = {
      incidentId: raised.incidentId,
      orgId: raised.orgId,
      agentId: raised.agentId,
      title: raised.title,
      severityId: raised.rule.severityId,
      ruleId: raised.rule.id,
      eventTime: raised.eventTime,
    };
    if (deps.notify !== undefined) await notifyIncidentCreated(deps.notify, fields);
    if (deps.soar !== undefined) {
      await runPlaybooks(deps.soar, deps.notify, { ...fields, detectionSource: "rule" });
    }
  }

  /**
   * §3: the readings that raise nothing are taken, and the row of each silence that had one gets its
   * end and its reading together. A silence whose reading a later one replaced ends `unknown`, where
   * that later silence began, or at the last request. The readings of `agent_started` are left to
   * `raiseReturns`.
   */
  async function takeReturns(): Promise<void> {
    const ended = `RETURNING s.agent_id, s.org_id, ${isoOf("s.silent_since")} AS silent_since,
                             ${isoOf("s.resumed_at")} AS resumed_at, s.ended`;
    const taken = await pool.query<Record<string, unknown>>(
      `WITH taken AS (
         UPDATE agents SET last_silence_taken = true
          WHERE last_silence_taken = false AND last_silence_ended <> 'agent_started'
         RETURNING agent_id, last_silence_since, last_silence_until, last_silence_ended
       )
       UPDATE agent_silences s
          SET resumed_at = t.last_silence_until, ended = t.last_silence_ended,
              after_alert = s.after_alert OR ${alertBefore("s.agent_id", "s.silent_since")}
         FROM taken t
        WHERE s.agent_id = t.agent_id AND s.silent_since = t.last_silence_since
          AND s.resumed_at IS NULL
       ${ended}`,
    );
    const lost = await pool.query<Record<string, unknown>>(
      `UPDATE agent_silences s
          SET resumed_at = CASE WHEN a.last_silence_since > s.silent_since
                                THEN a.last_silence_since ELSE a.last_seen END,
              ended = 'unknown'
         FROM agents a
        WHERE s.agent_id = a.agent_id AND s.resumed_at IS NULL AND a.last_seen > s.silent_since
          AND (a.last_silence_since = s.silent_since AND NOT a.last_silence_taken) IS NOT TRUE
       ${ended}`,
    );
    for (const row of [...taken.rows, ...lost.rows]) log.info(row, "agent_silence_resumed");
  }

  /** Line 7: `left` agents at most, back with a process that is not the one that went silent. */
  async function raiseReturns(left: number, stopped: () => boolean): Promise<number> {
    const started = await pool.query<{ agent_id: string; silence: string }>(
      `SELECT agent_id, ${nameOf("last_silence_since")} AS silence FROM agents
        WHERE last_silence_taken = false AND last_silence_ended = 'agent_started'
        ORDER BY last_silence_since DESC, agent_id`,
    );
    let tried = 0;
    for (const back of started.rows) {
      const agentId = back.agent_id;
      if (stopped() || tried === left) break;
      if (skipped(keyOf(back))) continue;
      tried += 1;
      let resumed: Record<string, unknown> | undefined;
      const outcome = await attempt(keyOf(back), [agentId], async (client) => {
        await lockAgents(client, [agentId]);
        const reading = await client.query<Record<string, unknown> & { raises: boolean }>(
          `SELECT a.revoked_at IS NULL AND NOT EXISTS (
                    SELECT 1 FROM agent_silences s
                     WHERE s.agent_id = a.agent_id AND s.silent_since = a.last_silence_since
                       AND s.alert_id IS NOT NULL) AS raises,
                  a.agent_id, a.org_id, ${isoOf("a.last_silence_since")} AS silent_since,
                  ${isoOf("a.last_silence_until")} AS resumed_at, a.last_silence_ended AS ended
             FROM agents a
            WHERE a.agent_id = $1 AND a.last_silence_taken = false
              AND a.last_silence_ended = 'agent_started'`,
          [agentId],
        );
        if (reading.rows[0] === undefined) return null;
        const { raises, ...fields } = reading.rows[0];
        let raised: Raised | null = null;
        if (raises) {
          raised = await insertRaised(client, AGENT_STOPPED, "last_silence_since", agentId, [
            agentId,
          ]);
          if (raised === null) return null;
        } else {
          await insertSilences(client, "last_silence_since", [agentId], null);
        }
        await client.query("UPDATE agents SET last_silence_taken = true WHERE agent_id = $1", [
          agentId,
        ]);
        resumed = fields;
        return { raised };
      });
      if (outcome === "done" && resumed !== undefined) log.info(resumed, "agent_silence_resumed");
    }
    return tried;
  }

  /** The agents to judge: those whose line's time has come, or comes within a group's 2 minutes. */
  async function readCandidates(): Promise<Candidate[]> {
    const read = await pool.query<Candidate>(
      `WITH judged AS (
         SELECT a.agent_id, a.org_id, a.last_seen, ${STOPPED} AS stopped,
                a.last_seen < now() - ${LINE_TIME} AS due,
                ${STOPPED} OR ${ALWAYS_ON} OR ${alertBefore("a.agent_id", "a.last_seen")} AS raises,
                EXISTS (SELECT 1 FROM agent_silences s
                         WHERE s.agent_id = a.agent_id AND s.silent_since = a.last_seen) AS recorded
           FROM agents a
          WHERE ${JUDGED} AND a.last_seen < now() - ${LINE_TIME} + ${GROUP_SPAN}
       ), heard AS (
         SELECT h.org_id, count(*)::int AS n FROM agents h WHERE ${HEARD} GROUP BY h.org_id
       )
       SELECT j.agent_id, j.org_id, j.stopped, j.due, j.raises, j.recorded,
              ${nameOf("j.last_seen")} AS silence, COALESCE(heard.n, 0) AS heard,
              (count(*) OVER (PARTITION BY j.org_id, j.stopped ORDER BY j.last_seen
                               RANGE BETWEEN CURRENT ROW AND ${GROUP_SPAN} FOLLOWING))::int AS together,
              (row_number() OVER (ORDER BY j.last_seen DESC, j.agent_id))::int AS recency
         FROM judged j LEFT JOIN heard USING (org_id)
        ORDER BY j.org_id, j.stopped, j.last_seen, j.agent_id`,
    );
    return read.rows;
  }

  /**
   * One alert and one incident for a group, from its agents' rows locked: those that reported or were
   * revoked meanwhile are left out, and `apart` is set when the rest are no longer enough.
   */
  async function raiseGroup(group: Candidate[]): Promise<"failed" | "done" | "apart"> {
    const [first] = group as [Candidate];
    const agentIds = group.map((c) => c.agent_id);
    let apart = false;
    const outcome = await attempt(groupKeyOf(first), agentIds, async (client) => {
      await lockAgents(client, agentIds);
      const members = await client.query<{ agent_id: string; heard: number }>(
        `SELECT m.agent_id,
                (SELECT count(*)::int FROM agents h WHERE h.org_id = $2 AND ${HEARD}) AS heard
           FROM (SELECT a.agent_id, a.last_seen, ${ALWAYS_ON} AS always_on, ${LINE_TIME} AS line_time,
                        min(a.last_seen) OVER () AS first
                   FROM agents a
                  WHERE a.agent_id = ANY($1::uuid[]) AND ${JUDGED} AND ${STOPPED} = $3
                    AND a.last_seen < now() - ${LINE_TIME} + ${GROUP_SPAN}) m
          WHERE m.first < now() - m.line_time AND m.last_seen <= m.first + ${GROUP_SPAN}
          ORDER BY m.always_on DESC, m.last_seen, m.agent_id`,
        [agentIds, first.org_id, first.stopped],
      );
      const ids = members.rows.map((m) => m.agent_id);
      if (!enoughTogether(ids.length, members.rows[0]?.heard ?? 0)) {
        apart = true;
        return null;
      }
      const rule = first.stopped ? AGENT_STOPPED : AGENT_SILENT;
      const raised = await insertRaised(client, rule, "last_seen", ids[0] as string, ids);
      return raised === null ? null : { raised };
    });
    return apart ? "apart" : outcome;
  }

  /** Lines 1, 4 and 5 for one agent, judged again from its row locked. */
  async function raiseOne(candidate: Candidate): Promise<void> {
    const { agent_id: agentId } = candidate;
    await attempt(keyOf(candidate), [agentId], async (client) => {
      await lockAgents(client, [agentId]);
      const judged = await client.query<{ stopped: boolean }>(
        `SELECT ${STOPPED} AS stopped FROM agents a
          WHERE a.agent_id = $1 AND ${JUDGED} AND a.last_seen < now() - ${LINE_TIME}
            AND (${STOPPED} OR ${ALWAYS_ON} OR ${alertBefore("a.agent_id", "a.last_seen")})`,
        [agentId],
      );
      if (judged.rows[0] === undefined) return null;
      const rule = judged.rows[0].stopped ? AGENT_STOPPED : AGENT_SILENT;
      const raised = await insertRaised(client, rule, "last_seen", agentId, [agentId]);
      return raised === null ? null : { raised };
    });
  }

  /** Lines 1 and 3 to 6; `left` agents at most one by one. */
  async function judge(left: number, stopped: () => boolean): Promise<void> {
    if (health.healthyMs() < STOP_THRESHOLD_MINUTES * MINUTE_MS) return;
    const read = await readCandidates();
    // Read after the candidates: a store that failed the route before they were read is seen.
    const healthyMs = health.healthyMs();
    const candidates = read.filter(
      (c) =>
        healthyMs >= (c.stopped ? STOP_THRESHOLD_MINUTES : SILENCE_THRESHOLD_MINUTES) * MINUTE_MS,
    );

    // The groups: each agent whose time has come and that no earlier group took, with those silent
    // within 2 minutes of it, which follow it in the read's order. A silence is judged as part of a
    // group once: one that has its row already raised nothing with the others, and would otherwise
    // be grouped a night later, when fewer agents are left to compare with.
    const groups = (c: Candidate) => !c.recorded && !apart.has(keyOf(c));
    const alone: Candidate[] = [];
    for (let i = 0; i < candidates.length; ) {
      const first = candidates[i] as Candidate;
      const near = candidates.slice(i, i + first.together);
      const group = near.filter(groups);
      if (!first.due || !groups(first) || !enoughTogether(group.length, first.heard)) {
        alone.push(first);
        i += 1;
        continue;
      }
      if (stopped()) return;
      i += near.length;
      alone.push(...near.filter((c) => !groups(c)));
      const outcome = await raiseGroup(group);
      // One that fails is tried again whole in the next scan, and agent by agent once it is given up.
      const givenUp = outcome === "failed" && skipped(groupKeyOf(first));
      if (givenUp) for (const c of group) apart.add(keyOf(c));
      if (outcome === "apart" || givenUp) alone.push(...group);
    }

    const due = alone.filter((c) => c.due).sort((a, b) => a.recency - b.recency);
    let tried = 0;
    for (const candidate of due) {
      if (!candidate.raises || skipped(keyOf(candidate))) continue;
      if (stopped()) return;
      if (tried === left) break;
      tried += 1;
      await raiseOne(candidate);
    }

    const quiet = due.filter((c) => !c.raises && !c.recorded).map((c) => c.agent_id);
    if (quiet.length > 0) await housekeeping("rows", () => recordQuiet(quiet));
  }

  /** Line 6: a row for each silence that raises nothing, from the agents' rows as they are now. */
  async function recordQuiet(agentIds: string[]): Promise<void> {
    await pool.query(
      `INSERT INTO agent_silences (agent_id, silent_since, org_id)
       SELECT a.agent_id, a.last_seen, a.org_id FROM agents a
        WHERE a.agent_id = ANY($1::uuid[]) AND ${JUDGED} AND a.leaving IS NULL
          AND a.last_seen < now() - ${LINE_TIME}
       ON CONFLICT DO NOTHING`,
      [agentIds],
    );
  }

  /**
   * §3: a network's incidents, through the function that checks each one's whole condition; 15 minutes
   * after the last return, when what the agents kept has been delivered and detection has read it.
   */
  async function resolveIncidents(): Promise<void> {
    const back = await pool.query<{ incident_id: string; org_id: string }>(
      `SELECT i.incident_id, i.org_id
         FROM agent_silences s JOIN incidents i USING (incident_id) JOIN alerts a USING (alert_id)
        WHERE i.status = 'open' AND i.assigned_to IS NULL AND a.rule_id = '${AGENT_SILENT.id}'
        GROUP BY i.incident_id
       HAVING bool_and(s.ended IS NOT DISTINCT FROM 'reached_again' AND NOT s.after_alert)
          AND max(s.resumed_at) <= now() - interval '15 minutes'`,
    );
    for (const row of back.rows) {
      const closed = await pool.query<{ done: boolean }>(
        "SELECT agent_silences_resolve($1) AS done",
        [row.incident_id],
      );
      if (closed.rows[0]?.done) log.info(row, "agent_silence_incident_resolved");
    }
  }

  async function expireRows(): Promise<void> {
    const gone = await pool.query<{ rows: string }>("SELECT agent_silences_expire() AS rows");
    const rows = Number(gone.rows[0]?.rows ?? 0);
    if (rows > 0) log.info({ rows }, "agent_silences_expired");
  }

  /**
   * §4: the summaries of the day that are due, when the email is set. They wait for the guard as
   * lines 3 to 5 do: after a store's fault, or ingest's own start, every computer looks silent. A
   * relay that does not answer keeps the next scan's alerts waiting for about one send, not one for
   * each org: the other orgs' summaries are left to the scans that follow.
   */
  async function summarise(stopped: () => boolean): Promise<void> {
    const { notify } = deps;
    if (notify?.email === undefined) return;
    if (health.healthyMs() < SILENCE_THRESHOLD_MINUTES * MINUTE_MS) return;
    const limitMs = notify.sendLimitMs ?? NOTIFY_SEND_LIMIT_MS;
    const startedAt = performance.now();
    for (const due of await dueSummaries(pool)) {
      if (stopped() || performance.now() - startedAt >= limitMs) return;
      await housekeeping("summary", () => sendSummary(pool, notify, due));
    }
  }

  /**
   * A step no silence waits for. Its failure is logged and leaves the health guard as it was: a right
   * or a function missing, which would fail it in every scan, must not keep every alert back.
   */
  async function housekeeping(step: string, work: () => Promise<void>): Promise<void> {
    try {
      await work();
    } catch (err) {
      log.error({ step, code: sendFailureCode(err) }, "silence_scan_failed");
    }
  }

  return async (stopped = () => false) => {
    // The monotonic clock stands still while the host sleeps, and the wall clock does not.
    if (lastEndedAt !== null && now() - lastEndedAt > MAX_GAP_MS) health.reset();
    try {
      await takeReturns();
      const tried = await raiseReturns(MAX_SILENCES_PER_SCAN, stopped);
      if (!stopped()) await judge(MAX_SILENCES_PER_SCAN - tried, stopped);
      if (!stopped()) await housekeeping("incidents", resolveIncidents);
      if (!stopped()) await housekeeping("expiry", expireRows);
      if (!stopped()) await housekeeping("summary", () => summarise(stopped));
    } catch (err) {
      health.reset();
      log.error({ code: sendFailureCode(err) }, "silence_scan_failed");
    } finally {
      lastEndedAt = now();
    }
  };
}
