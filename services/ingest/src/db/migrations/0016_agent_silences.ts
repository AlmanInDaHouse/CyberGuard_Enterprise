import { type Kysely, sql } from "kysely";

/**
 * SPEC-036 and its Amendment 2026-12-25 — the silent agents (ADR-0012 Amendment 2026-12-18;
 * ADR-0022's second Amendment 2026-12-25). Run as `cg_ingest_owner`, in the transaction Kysely
 * runs every pending migration in, after 0015_response_channel. Run again, it changes nothing.
 *
 * - `alerts_source_events_nonempty`: a built-in rule's alert, `cg.<name>`, has no source event and
 *   the detection source `rule`; every other keeps at least one event.
 * - `agents` gains what the last request accepted said of the computer (`host_kind`, `leaving`);
 *   how its last silence of 5 minutes or more ended, written by the statement that writes
 *   `last_seen`, and whether the scan took it (`last_silence_*`); the admin's mark (`always_on`,
 *   null where the kind decides); and, for each part of the daily summary, the silence last listed
 *   there, by its start (`summary_*_since`).
 * - `agent_silences`, a row for each silence §3 of that amendment keeps, with its alert and its
 *   incident when it raised one. No other announced absence has a row.
 * - `silence_summaries`, a row for each org and day, written before the summary's send, and its
 *   outcome after it: `nothing` when there was nothing to list.
 * - `agent_silences_resolve` and `agent_silences_expire`, functions this role owns and runs as
 *   itself, so that the runtime role gains no right on a status and no `DELETE`. Each checks the
 *   whole of its condition, whatever its caller says.
 * - The grants, when the roles exist (0009_runtime_grants): `cg_api` marks a computer and reads
 *   that column, the kind, the goodbye and how the last silence ended, and reads the silences
 *   through `cg_incident_reader`; `cg_ingest` writes its own new columns, never the mark, and the
 *   two tables, and executes the two functions, which no other role may.
 */
export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`ALTER TABLE alerts DROP CONSTRAINT IF EXISTS alerts_source_events_nonempty`.execute(db);
  await sql`
    ALTER TABLE alerts ADD CONSTRAINT alerts_source_events_nonempty CHECK (
      CASE WHEN rule_id ~ '^cg[.][a-z0-9_]+$'
           THEN cg_detection_source = 'rule' AND cardinality(source_events) = 0
           ELSE cardinality(source_events) >= 1
      END)
  `.execute(db);
  // An agent's alerts that make its silence count (§2, line 5), read at each scan.
  await sql`
    CREATE INDEX IF NOT EXISTS alerts_agent_event
      ON alerts (agent_id, event_time) WHERE severity_id >= 3 AND suppression_id IS NULL
  `.execute(db);

  await sql`
    ALTER TABLE agents
      ADD COLUMN IF NOT EXISTS host_kind text
        CONSTRAINT agents_host_kind_value CHECK (host_kind IN ('server', 'workstation')),
      ADD COLUMN IF NOT EXISTS leaving text
        CONSTRAINT agents_leaving_value CHECK (leaving IN ('stop', 'shutdown', 'suspend')),
      ADD COLUMN IF NOT EXISTS always_on boolean,
      ADD COLUMN IF NOT EXISTS last_silence_since timestamptz,
      ADD COLUMN IF NOT EXISTS last_silence_until timestamptz,
      ADD COLUMN IF NOT EXISTS last_silence_leaving text
        CONSTRAINT agents_last_silence_leaving_value
          CHECK (last_silence_leaving IN ('stop', 'shutdown', 'suspend')),
      ADD COLUMN IF NOT EXISTS last_silence_ended text
        CONSTRAINT agents_last_silence_ended_value
          CHECK (last_silence_ended IN ('windows_started', 'agent_started', 'reached_again',
                                        'unknown')),
      ADD COLUMN IF NOT EXISTS last_silence_taken boolean,
      ADD COLUMN IF NOT EXISTS summary_silent_since timestamptz,
      ADD COLUMN IF NOT EXISTS summary_announced_since timestamptz,
      ADD COLUMN IF NOT EXISTS summary_unheard_since timestamptz
  `.execute(db);
  await sql`ALTER TABLE agents DROP CONSTRAINT IF EXISTS agents_last_silence_whole`.execute(db);
  await sql`
    ALTER TABLE agents ADD CONSTRAINT agents_last_silence_whole CHECK (
      num_nulls(last_silence_since, last_silence_until, last_silence_ended, last_silence_taken)
        IN (0, 4))
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS agent_silences (
      agent_id     uuid        NOT NULL REFERENCES agents (agent_id),
      silent_since timestamptz NOT NULL,
      org_id       text        NOT NULL,
      detected_at  timestamptz NOT NULL DEFAULT now(),
      leaving      text
                     CONSTRAINT agent_silences_leaving
                     CHECK (leaving IN ('stop', 'shutdown', 'suspend')),
      after_alert  boolean     NOT NULL DEFAULT false,
      alert_id     uuid        REFERENCES alerts (alert_id),
      incident_id  uuid        REFERENCES incidents (incident_id),
      resumed_at   timestamptz,
      ended        text
                     CONSTRAINT agent_silences_ended
                     CHECK (ended IN ('windows_started', 'agent_started', 'reached_again',
                                      'unknown')),
      PRIMARY KEY (agent_id, silent_since),
      CONSTRAINT agent_silences_resumed_after CHECK (resumed_at IS NULL OR resumed_at > silent_since),
      CONSTRAINT agent_silences_resumed_ended CHECK ((resumed_at IS NULL) = (ended IS NULL)),
      CONSTRAINT agent_silences_alert_incident CHECK ((alert_id IS NULL) = (incident_id IS NULL))
    )
  `.execute(db);
  await sql`
    CREATE INDEX IF NOT EXISTS agent_silences_open ON agent_silences (agent_id)
      WHERE resumed_at IS NULL
  `.execute(db);
  // An incident's agents, one or a group.
  await sql`
    CREATE INDEX IF NOT EXISTS agent_silences_incident ON agent_silences (incident_id)
      WHERE incident_id IS NOT NULL
  `.execute(db);

  // A silence's alert, once written, stays: the deletion below spares the rows that have one.
  await sql`
    CREATE OR REPLACE FUNCTION agent_silences_write_once() RETURNS trigger
      LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
    BEGIN
      IF OLD.alert_id IS NOT NULL
         AND (NEW.alert_id, NEW.incident_id) IS DISTINCT FROM (OLD.alert_id, OLD.incident_id) THEN
        RAISE EXCEPTION 'a silence''s alert is write-once' USING ERRCODE = 'P0001';
      END IF;
      RETURN NEW;
    END
    $$
  `.execute(db);
  await sql`
    CREATE OR REPLACE TRIGGER agent_silences_write_once BEFORE UPDATE ON agent_silences
      FOR EACH ROW EXECUTE FUNCTION agent_silences_write_once()
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS silence_summaries (
      org_id     text        NOT NULL,
      day        date        NOT NULL,
      claimed_at timestamptz NOT NULL DEFAULT now(),
      outcome    text
                   CONSTRAINT silence_summaries_outcome
                   CHECK (outcome IN ('sent', 'failed', 'nothing')),
      outcome_at timestamptz,
      PRIMARY KEY (org_id, day),
      CONSTRAINT silence_summaries_outcome_time CHECK ((outcome IS NULL) = (outcome_at IS NULL))
    )
  `.execute(db);

  // §3's closing, and nothing else: an incident of cg.agent_silent that nobody took, whose agents
  // all came back 15 minutes ago or more with the process they had, none after an alert of a rule
  // file nor with one of while it could not be heard. The row is
  // locked before it is judged, so that a person's change of it is seen. The key and the alert's
  // time, which no runtime role can change, tie the incident to its alert: ingest may write
  // alert_ids, and with them alone could close another incident.
  await sql`
    CREATE OR REPLACE FUNCTION agent_silences_resolve(p_incident_id uuid) RETURNS boolean
      LANGUAGE plpgsql SECURITY DEFINER SET search_path = ingest, pg_temp AS $$
    DECLARE
      raised_by uuid;
    BEGIN
      PERFORM 1 FROM incidents WHERE incident_id = p_incident_id FOR UPDATE;
      UPDATE incidents i
         SET status = 'resolved', updated_at = now()
        FROM alerts a
       WHERE i.incident_id = p_incident_id
         AND i.status = 'open'
         AND i.assigned_to IS NULL
         AND i.alert_ids = ARRAY[a.alert_id]
         AND a.rule_id = 'cg.agent_silent'
         AND starts_with(i.grouping_key, i.org_id || '::' || i.agent_id || '::silence/'
               || floor(extract(epoch FROM a.event_time) * 1000)::bigint || '::')
         AND a.agent_id = i.agent_id
         AND NOT EXISTS (SELECT 1 FROM alerts b
                          WHERE b.agent_id = a.agent_id AND b.event_time = a.event_time
                            AND b.rule_id = 'cg.agent_stopped'
                            AND b.severity_id >= 3 AND b.suppression_id IS NULL)
         AND EXISTS (SELECT 1 FROM agent_silences s WHERE s.incident_id = i.incident_id)
         AND NOT EXISTS (
               SELECT 1 FROM agent_silences s
                WHERE s.incident_id = i.incident_id
                  AND (s.ended IS DISTINCT FROM 'reached_again'
                       OR s.resumed_at > now() - interval '15 minutes'
                       OR s.after_alert
                       OR EXISTS (SELECT 1 FROM alerts r
                                   WHERE r.agent_id = s.agent_id
                                     AND r.rule_id ~ '^rule[.]'
                                     AND r.severity_id >= 3 AND r.suppression_id IS NULL
                                     AND r.event_time BETWEEN s.silent_since - interval '1 hour'
                                         AND GREATEST(s.resumed_at,
                                                      s.silent_since + interval '5 minutes'))))
      RETURNING a.alert_id INTO raised_by;
      IF raised_by IS NULL THEN
        RETURN false;
      END IF;
      UPDATE alerts SET status = 'resolved', updated_at = now()
       WHERE alert_id = raised_by AND status = 'new';
      RETURN true;
    END
    $$
  `.execute(db);
  // §3's deletion, and nothing else: how many rows went. Ingest may not write when a silence began,
  // which its end follows, nor take its alert off: no more than those of §3 go whatever it writes.
  await sql`
    CREATE OR REPLACE FUNCTION agent_silences_expire() RETURNS bigint
      LANGUAGE plpgsql SECURITY DEFINER SET search_path = ingest, pg_temp AS $$
    DECLARE
      gone bigint;
    BEGIN
      DELETE FROM agent_silences s USING agents a
       WHERE a.agent_id = s.agent_id
         AND s.alert_id IS NULL
         AND LEAST(s.resumed_at, a.revoked_at) <= now() - interval '30 days';
      GET DIAGNOSTICS gone = ROW_COUNT;
      RETURN gone;
    END
    $$
  `.execute(db);
  await sql`
    REVOKE EXECUTE ON FUNCTION agent_silences_resolve(uuid), agent_silences_expire(),
      agent_silences_write_once() FROM PUBLIC
  `.execute(db);

  // The grants, when the runtime roles exist (SPEC-023 §Operational §4). `cg_ingest` reads every
  // column of `agents` already (0009_runtime_grants).
  await sql`
    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cg_api') THEN
        GRANT UPDATE (always_on) ON agents TO cg_api;
        GRANT SELECT (always_on, host_kind, leaving, last_silence_ended) ON agents TO cg_api;
      END IF;
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cg_incident_reader') THEN
        GRANT SELECT ON agent_silences TO cg_incident_reader;
      END IF;
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cg_ingest') THEN
        GRANT UPDATE (host_kind, leaving, last_silence_since, last_silence_until,
                      last_silence_leaving, last_silence_ended, last_silence_taken,
                      summary_silent_since, summary_announced_since, summary_unheard_since)
          ON agents TO cg_ingest;
        GRANT SELECT, INSERT ON agent_silences, silence_summaries TO cg_ingest;
        GRANT UPDATE (after_alert, alert_id, incident_id, resumed_at, ended)
          ON agent_silences TO cg_ingest;
        GRANT UPDATE (outcome, outcome_at) ON silence_summaries TO cg_ingest;
        GRANT EXECUTE ON FUNCTION agent_silences_resolve(uuid), agent_silences_expire()
          TO cg_ingest;
      END IF;
    END
    $$
  `.execute(db);
}

/**
 * The alerts of the built-in rules hold no source event, which the constraint before this one
 * refuses, and the silences are their record: the migration is not reversed, and a database is
 * taken back before it from a backup.
 */
export async function down(): Promise<void> {
  throw new Error(
    "0016_agent_silences is not reversible: the silences would be lost, and their alerts have no source event",
  );
}
