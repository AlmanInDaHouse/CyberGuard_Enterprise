import pg from "pg";
import type { Config } from "../../src/config.js";
import { ensureAgent, insertAlertRow, insertIncidentRow } from "./read-schema.js";

/**
 * SPEC-026 §Operational §6 — the triage tests' shared setup: an incident with one alert of an
 * org, the rows a change writes (its `audit_log` row and its triage history), and a refusal of
 * the audit row for one target or one user, which makes the write's transaction fail as a store
 * that cannot write the row would.
 */

export interface SeededIncident {
  incidentId: string;
  alertId: string;
  agentId: string;
}

/** An incident of `orgId` with one alert, in `status` (the alert in `alertStatus`). */
export async function seedIncident(
  config: Config,
  orgId: string,
  opts: {
    status?: string;
    alertStatus?: string;
    assignedTo?: string | null;
    groupingKey?: string;
    agentId?: string;
  } = {},
): Promise<SeededIncident> {
  const agentId = opts.agentId ?? globalThis.crypto.randomUUID();
  const alertId = globalThis.crypto.randomUUID();
  const incidentId = globalThis.crypto.randomUUID();
  await ensureAgent(config, agentId, orgId);
  await insertAlertRow(config, {
    alertId,
    agentId,
    orgId,
    status: opts.alertStatus ?? "new",
    sourceEvents: [globalThis.crypto.randomUUID()],
  });
  await insertIncidentRow(config, {
    incidentId,
    agentId,
    orgId,
    status: opts.status ?? "open",
    alertIds: [alertId],
    assignedTo: opts.assignedTo ?? null,
  });
  if (opts.groupingKey !== undefined) {
    await setGroupingKey(config, incidentId, opts.groupingKey);
  }
  return { incidentId, alertId, agentId };
}

async function setGroupingKey(config: Config, incidentId: string, key: string): Promise<void> {
  const pool = new pg.Pool({ connectionString: config.API_PG_URL });
  try {
    await pool.query("UPDATE ingest.incidents SET grouping_key = $2 WHERE incident_id = $1", [
      incidentId,
      key,
    ]);
  } finally {
    await pool.end();
  }
}

/** An incident's or an alert's row as a refusal must leave it. */
export async function rowState(
  pool: pg.Pool,
  kind: "incident" | "alert",
  id: string,
): Promise<{ status: string; assigned_to: string | null; updated_at: string }> {
  const r =
    kind === "incident"
      ? await pool.query(
          "SELECT status, assigned_to, updated_at::text FROM ingest.incidents WHERE incident_id = $1",
          [id],
        )
      : await pool.query(
          "SELECT status, NULL::text AS assigned_to, updated_at::text FROM ingest.alerts WHERE alert_id = $1",
          [id],
        );
  return r.rows[0];
}

export interface TargetAuditRow {
  action: string;
  user_id: string | null;
  outcome: string;
  detail: Record<string, string> | null;
  occurred_at: string;
}

/** The `audit_log` rows whose target is `targetId`, in order. */
export async function auditFor(pool: pg.Pool, targetId: string): Promise<TargetAuditRow[]> {
  const r = await pool.query<TargetAuditRow>(
    `SELECT action, user_id::text, outcome, detail, occurred_at::text
       FROM audit_log WHERE target_id = $1 ORDER BY id`,
    [targetId],
  );
  return r.rows;
}

export interface HistoryRow {
  object_kind: string;
  field: string;
  old_value: string | null;
  new_value: string | null;
  changed_at: string;
}

/** The triage history of one incident or alert, in order. */
export async function historyFor(pool: pg.Pool, objectId: string): Promise<HistoryRow[]> {
  const r = await pool.query<HistoryRow>(
    `SELECT object_kind, field, old_value, new_value, changed_at::text
       FROM ingest.triage_history WHERE object_id = $1 ORDER BY history_id`,
    [objectId],
  );
  return r.rows;
}

/**
 * Make every `audit_log` row whose target is `targetId`, or whose acting user is `userId`, fail
 * to be written, until `allowAudit`. The trigger and its table are created once for the whole
 * run; each test names its own targets, so the other tests' rows are written as before.
 */
export async function refuseAudit(
  pool: pg.Pool,
  who: { targetId?: string; userId?: string },
): Promise<void> {
  await pool.query(`
    DO $$
    BEGIN
      PERFORM pg_advisory_xact_lock(26096);
      CREATE TABLE IF NOT EXISTS public.test_refused_audit (target_id text, user_id uuid);
      CREATE OR REPLACE FUNCTION public.test_refuse_audit() RETURNS trigger
        LANGUAGE plpgsql AS $f$
      BEGIN
        IF EXISTS (SELECT 1 FROM public.test_refused_audit r
                    WHERE r.target_id = NEW.target_id OR r.user_id = NEW.user_id) THEN
          RAISE EXCEPTION 'the audit row is refused';
        END IF;
        RETURN NEW;
      END
      $f$;
      BEGIN
        CREATE TRIGGER test_refuse_audit BEFORE INSERT ON audit_log
          FOR EACH ROW EXECUTE FUNCTION public.test_refuse_audit();
      EXCEPTION WHEN duplicate_object THEN NULL;
      END;
    END
    $$`);
  await pool.query("INSERT INTO public.test_refused_audit (target_id, user_id) VALUES ($1, $2)", [
    who.targetId ?? null,
    who.userId ?? null,
  ]);
}

export async function allowAudit(
  pool: pg.Pool,
  who: { targetId?: string; userId?: string },
): Promise<void> {
  await pool.query(
    "DELETE FROM public.test_refused_audit WHERE target_id IS NOT DISTINCT FROM $1 AND user_id IS NOT DISTINCT FROM $2",
    [who.targetId ?? null, who.userId ?? null],
  );
}
