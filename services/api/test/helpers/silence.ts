import type pg from "pg";
import { at } from "./overview.js";

// SPEC-036 — the silent agents' fixtures for the api's tests, as ingest writes them (its migration
// 0016). They write as the suite's superuser; a time is an SQL expression or an ISO 8601 text.

export type Leaving = "stop" | "shutdown" | "suspend";
export type Ended = "windows_started" | "agent_started" | "reached_again" | "unknown";

export interface SilentAgent {
  orgId: string;
  /** `null` for an agent never heard. */
  lastSeen?: string | null;
  leaving?: Leaving | null;
  hostKind?: "server" | "workstation" | null;
  alwaysOn?: boolean | null;
  revoked?: boolean;
  hostname?: string | null;
}

/** An agent of `orgId`, heard at `lastSeen` for the last time, with what it said then; its id. */
export async function seedAgent(pool: pg.Pool, a: SilentAgent): Promise<string> {
  const id = globalThis.crypto.randomUUID();
  const lastSeen = a.lastSeen === undefined ? "now()" : a.lastSeen;
  await pool.query(
    `INSERT INTO ingest.agents
       (agent_id, org_id, pubkey, cert_pem, expires_at, last_seen, hostname, leaving, host_kind,
        always_on, revoked_at, revocation_reason)
     VALUES ($1, $2, '\\x00', 'c', now() + interval '90 days',
             ${lastSeen === null ? "NULL" : at(lastSeen)}, $3, $4, $5, $6,
             CASE WHEN $7 THEN now() END, CASE WHEN $7 THEN 'a test''s' END)`,
    [
      id,
      a.orgId,
      a.hostname === undefined ? `host-${id.slice(0, 8)}` : a.hostname,
      a.leaving ?? null,
      a.hostKind ?? null,
      a.alwaysOn ?? null,
      a.revoked ?? false,
    ],
  );
  return id;
}

export interface Silence {
  orgId: string;
  agentId: string;
  since: string;
  /** Its end and how it ended, both or neither. */
  until?: string;
  ended?: Ended;
  leaving?: Leaving | null;
  afterAlert?: boolean;
  raised?: Raised;
}

/** A row of `agent_silences`. */
export async function seedSilence(pool: pg.Pool, s: Silence): Promise<void> {
  await pool.query(
    `INSERT INTO ingest.agent_silences
       (agent_id, silent_since, org_id, leaving, after_alert, alert_id, incident_id, resumed_at,
        ended)
     VALUES ($1, ${at(s.since)}, $2, $3, $4, $5, $6, ${s.until === undefined ? "NULL" : at(s.until)},
             $7)`,
    [
      s.agentId,
      s.orgId,
      s.leaving ?? null,
      s.afterAlert ?? false,
      s.raised?.alertId ?? null,
      s.raised?.incidentId ?? null,
      s.ended ?? null,
    ],
  );
}

/** The alert of a built-in rule and its incident. */
export interface Raised {
  alertId: string;
  incidentId: string;
}

/** The alert and the incident ingest raises for a silence, carried by `agentId`. */
export async function seedRaised(
  pool: pg.Pool,
  r: { orgId: string; agentId: string; ruleId?: string; title?: string; eventTime?: string },
): Promise<Raised> {
  const alertId = globalThis.crypto.randomUUID();
  const incidentId = globalThis.crypto.randomUUID();
  const ruleId = r.ruleId ?? "cg.agent_silent";
  const severity = ruleId === "cg.agent_stopped" ? 4 : 3;
  const title = r.title ?? "Agent stopped reporting";
  const time = at(r.eventTime ?? "now() - interval '20 minutes'");
  const mitre = JSON.stringify({ tactics: ["defense-evasion"], techniques: ["T1562.001"] });
  await pool.query(
    `INSERT INTO ingest.alerts
       (alert_id, org_id, agent_id, title, severity_id, cg_detection_source, rule_id,
        source_events, heuristic_score, final_score, cg_mitre, dedup_key, event_time, match_fields)
     VALUES ($1, $2, $3, $4, $5, 'rule', $6, '{}', 0.6, 0.6, $7::jsonb, $8, ${time}, '{}')`,
    [alertId, r.orgId, r.agentId, title, severity, ruleId, mitre, `${r.agentId}::${alertId}`],
  );
  await pool.query(
    `INSERT INTO ingest.incidents
       (incident_id, org_id, agent_id, status, title, severity_id, cg_mitre, alert_ids,
        grouping_key, window_start)
     VALUES ($1, $2, $3, 'open', $4, $5, $6::jsonb, $7::uuid[], $8, ${time})`,
    [
      incidentId,
      r.orgId,
      r.agentId,
      title,
      severity,
      mitre,
      [alertId],
      `${r.orgId}::${r.agentId}::silence/${incidentId}`,
    ],
  );
  return { alertId, incidentId };
}

/** The admin's mark as stored. */
export async function markOf(pool: pg.Pool, agentId: string): Promise<boolean | null | undefined> {
  const r = await pool.query<{ always_on: boolean | null }>(
    "SELECT always_on FROM ingest.agents WHERE agent_id = $1",
    [agentId],
  );
  return r.rows[0]?.always_on;
}
