import type { FastifyInstance } from "fastify";
import pg from "pg";
import type { Config } from "../../src/config.js";
import { seedSession } from "./db.js";

// SPEC-033 — the overview's fixtures for the api's tests: agents, alerts, incidents, their triage
// history and playbook executions, each written as ingest or the api writes it, with the times a
// test names. They write as the suite's superuser; a time is an SQL expression (`now() - interval
// '3 days'`) or an ISO 8601 text, which `at` turns into one.

/** An SQL expression of a time: an ISO 8601 text quoted as a `timestamptz`, else as given. */
export function at(time: string): string {
  return /^[0-9]{4}-/.test(time) ? `'${time}'::timestamptz` : time;
}

/** A pool of the suite's Postgres, for one test file. */
export function suitePool(config: Config): pg.Pool {
  return new pg.Pool({ connectionString: config.API_PG_URL });
}

export interface AgentSeed {
  orgId: string;
  agentId?: string;
  /** `NULL` for an agent never seen. */
  lastSeen?: string | null;
  agentVersion?: string | null;
  revoked?: boolean;
  hostname?: string;
}

/** An agent of `orgId`, as enrollment and the heartbeats leave it; returns its id. */
export async function seedAgent(pool: pg.Pool, a: AgentSeed): Promise<string> {
  const id = a.agentId ?? globalThis.crypto.randomUUID();
  await pool.query(
    `INSERT INTO ingest.agents
       (agent_id, org_id, pubkey, cert_pem, expires_at, last_seen, agent_version, hostname,
        platform, revoked_at, revocation_reason)
     VALUES ($1, $2, '\\x00', 'test-cert', now() + interval '1 day',
             ${a.lastSeen === null || a.lastSeen === undefined ? "NULL" : at(a.lastSeen)},
             $3, $4, 'windows', ${a.revoked ? "now()" : "NULL"}, $5)`,
    [
      id,
      a.orgId,
      a.agentVersion ?? null,
      a.hostname ?? `host-${id.slice(0, 8)}`,
      a.revoked ? "test" : null,
    ],
  );
  return id;
}

export interface AlertSeed {
  orgId: string;
  agentId: string;
  /** `null` for an `ml` alert, which has no rule; a `cg.` one is a built-in rule's, whose alert has
   *  no source event. */
  ruleId?: string | null;
  /** The server's creation time. */
  createdAt: string;
  /** The agent's time of the event; the creation's by default. */
  eventTime?: string;
  severityId?: number;
  suppressionId?: string | null;
  title?: string;
}

/** An alert as ingest's cycle writes one; returns its id. */
export async function seedAlert(pool: pg.Pool, a: AlertSeed): Promise<string> {
  const id = globalThis.crypto.randomUUID();
  const ml = a.ruleId === null;
  const builtIn = a.ruleId?.startsWith("cg.") ?? false;
  await pool.query(
    `INSERT INTO ingest.alerts
       (alert_id, org_id, agent_id, title, severity_id, cg_detection_source, rule_id, model_id,
        source_events, heuristic_score, ml_score, final_score, cg_mitre, dedup_key, event_time,
        suppression_id, created_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::uuid[], $10, $11, 0.9,
             '{"tactics":["execution"],"techniques":["T1059.001"]}', $12,
             ${at(a.eventTime ?? a.createdAt)}, $13, ${at(a.createdAt)})`,
    [
      id,
      a.orgId,
      a.agentId,
      a.title ?? "A detection",
      a.severityId ?? 4,
      ml ? "ml" : "rule",
      ml ? null : (a.ruleId ?? "rule.office_spawns_script_host"),
      ml ? "model.test" : null,
      builtIn ? [] : [globalThis.crypto.randomUUID()],
      ml ? null : 0.9,
      ml ? 0.9 : null,
      `${a.agentId}::${id}`,
      a.suppressionId ?? null,
    ],
  );
  return id;
}

export interface IncidentSeed {
  orgId: string;
  agentId: string;
  createdAt: string;
  status?: string;
  severityId?: number;
  title?: string;
  assignedTo?: string | null;
}

/** An incident as grouping writes one, with one alert of its own; returns its id. */
export async function seedIncident(pool: pg.Pool, i: IncidentSeed): Promise<string> {
  const id = globalThis.crypto.randomUUID();
  const alertId = await seedAlert(pool, {
    orgId: i.orgId,
    agentId: i.agentId,
    // Out of every period the tests read, so that an incident's alert counts in none.
    createdAt: "2001-01-01T00:00:00.000Z",
  });
  await pool.query(
    `INSERT INTO ingest.incidents
       (incident_id, org_id, agent_id, status, title, severity_id, cg_mitre, alert_ids,
        assigned_to, grouping_key, window_start, created_at)
     VALUES ($1, $2, $3, $4, $5, $6, '{"tactics":["execution"],"techniques":["T1059.001"]}',
             $7::uuid[], $8, $9, ${at(i.createdAt)}, ${at(i.createdAt)})`,
    [
      id,
      i.orgId,
      i.agentId,
      i.status ?? "open",
      i.title ?? "Execution activity",
      i.severityId ?? 4,
      [alertId],
      i.assignedTo ?? null,
      `${i.orgId}::${i.agentId}::${id}`,
    ],
  );
  return id;
}

/** A row of an incident's triage history, as the history's trigger writes one, at `changedAt`. */
export async function seedStatusChange(
  pool: pg.Pool,
  orgId: string,
  incidentId: string,
  from: string,
  to: string,
  changedAt: string,
): Promise<void> {
  await pool.query(
    `INSERT INTO ingest.triage_history
       (org_id, object_kind, object_id, field, old_value, new_value, changed_at, changed_by_role)
     VALUES ($1, 'incident', $2, 'status', $3, $4, ${at(changedAt)}, 'cg_api')`,
    [orgId, incidentId, from, to],
  );
}

export interface ExecutionSeed {
  orgId: string;
  incidentId: string;
  agentId: string;
  playbookId: string;
  playbookVersion?: number;
  startedAt: string;
  /** `completed` or `failed` completes the claim; `running` leaves it. */
  status?: "running" | "completed" | "failed";
}

/** A playbook execution, claimed at `startedAt` and completed as ingest's run does; returns its
 *  id. */
export async function seedExecution(pool: pg.Pool, x: ExecutionSeed): Promise<string> {
  const id = globalThis.crypto.randomUUID();
  await pool.query(
    `INSERT INTO ingest.playbook_executions
       (execution_id, org_id, incident_id, agent_id, playbook_id, playbook_version, started_at)
     VALUES ($1, $2, $3, $4, $5, $6, ${at(x.startedAt)})`,
    [id, x.orgId, x.incidentId, x.agentId, x.playbookId, x.playbookVersion ?? 1],
  );
  const status = x.status ?? "completed";
  if (status !== "running") {
    const steps = [
      {
        step_id: "notify",
        action: "notify.webhook",
        mode: "live",
        outcome: status === "completed" ? "done" : "failed",
        detail: status === "completed" ? "" : "the webhook refused",
        started_at: "2026-12-01T00:00:00.000Z",
        finished_at: "2026-12-01T00:00:00.001Z",
        link: "b".repeat(64),
      },
    ];
    await pool.query(
      `UPDATE ingest.playbook_executions
          SET status = $2, finished_at = started_at + interval '1 second', steps = $3::jsonb,
              chain_head = $4
        WHERE execution_id = $1`,
      [id, status, JSON.stringify(steps), "b".repeat(64)],
    );
  }
  return id;
}

/** A catalog rule with its ATT&CK names, as ingest's start writes one. */
export async function seedRule(
  pool: pg.Pool,
  r: {
    ruleId: string;
    tactics: string[];
    techniques: string[];
    loaded?: boolean;
    title?: string;
    level?: string;
    severityId?: number;
  },
): Promise<void> {
  await pool.query(
    `INSERT INTO ingest.detection_rules
       (rule_id, title, level, category, severity_id, class_uid, cg_mitre, loaded)
     VALUES ($1, $2, $3, 'process_creation', $4, 1007, $5::jsonb, $6)`,
    [
      r.ruleId,
      r.title ?? `Title of ${r.ruleId}`,
      r.level ?? "high",
      r.severityId ?? 4,
      JSON.stringify({ tactics: r.tactics, techniques: r.techniques }),
      r.loaded ?? true,
    ],
  );
}

/** Every rule of the catalog no longer loaded, as ingest's start leaves those it did not load:
 *  the catalog is the installation's, and other files of the suite write rules into it. */
export async function unloadCatalog(pool: pg.Pool): Promise<void> {
  await pool.query("UPDATE ingest.detection_rules SET loaded = false");
}

/** A rule's state in an org, as the api writes one; the guard sets its time. */
export async function setRuleState(
  pool: pg.Pool,
  orgId: string,
  ruleId: string,
  enabled: boolean,
): Promise<void> {
  await pool.query(
    `INSERT INTO ingest.rule_states (org_id, rule_id, enabled, reason, changed_by)
     VALUES ($1, $2, $3, 'a seeded state', gen_random_uuid())`,
    [orgId, ruleId, enabled],
  );
}

/** A session of `role` in `orgId`; returns its token. */
export async function sessionOf(
  config: Config,
  orgId: string,
  role: "admin" | "analyst" | "viewer",
  userId: string = globalThis.crypto.randomUUID(),
): Promise<string> {
  const token = `tok-overview-${role}-${globalThis.crypto.randomUUID()}`;
  await seedSession(config, { token, userId, role, orgId });
  return token;
}

/** A GET of the app with the session `token`. */
export function getAs(app: FastifyInstance, token: string | null, url: string) {
  return app.inject({
    method: "GET",
    url,
    ...(token === null ? {} : { cookies: { cgsess: token } }),
    remoteAddress: "198.51.100.33",
  });
}

/** The UTC date `days` days before today, `YYYY-MM-DD`, by this process's clock. */
export function daysAgo(days: number): string {
  return new Date(Date.now() - days * 86_400_000).toISOString().slice(0, 10);
}
