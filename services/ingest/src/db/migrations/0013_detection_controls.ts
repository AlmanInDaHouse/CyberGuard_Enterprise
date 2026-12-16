import { type Kysely, sql } from "kysely";

/**
 * SPEC-031 §Data contracts §1 — the detection controls (ADR-0022 Amendment 2026-12-15
 * (SPEC-031)). Run as `cg_ingest_owner`, in the transaction Kysely runs every pending migration
 * in, after 0012_sealed_ca_key. Run again, it changes nothing: each table and index is created if
 * absent, each function replaced, each trigger dropped and made again, each grant given again.
 *
 * - `detection_rules`, the rule catalog ingest writes at its start (`detect/catalog.ts`); a row is
 *   never deleted, a rule the bundle no longer carries keeps it with `loaded = false`.
 * - `rule_states`, a rule's state in an org (a rule without a row is enabled), and
 *   `alert_suppressions`, the api's two writes. Their guards, functions this role owns that
 *   resolve nothing through the search path, set the time of each creation, revocation and change
 *   of state, and refuse any other change: a suppression changes its expiry and its revocation
 *   alone, and never once revoked or expired; a rule state's update changes `enabled`. Postgres
 *   checks `NOT NULL` and `CHECK` after the `BEFORE` triggers, so the 90 days a suppression may
 *   live are counted from the creation time its guard set, whatever the writer sent.
 * - `alerts` gains `suppression_id` and `match_fields`, written by ingest at the alert's insert,
 *   and their indexes.
 * - `detection_control_history`, on the model of 0011's `triage_history`: one row for each
 *   change of a rule state's `enabled` and for each creation, change of expiry and revocation of a
 *   suppression, written by `detection_control_history_record`, a `SECURITY DEFINER` function
 *   this role owns, so that no runtime role needs `INSERT` on the history; its actor is the
 *   database role that made the change (`session_user`), its time the transaction's. The history
 *   refuses any update, delete or truncate; that holds against a writer that goes through a
 *   runtime role, not against this role, which can drop the triggers.
 * - The grants, when the roles exist (0009_runtime_grants): `cg_api` inserts and updates the rule
 *   states and the suppressions by column, and reads the four tables through
 *   `cg_incident_reader`; `cg_ingest` writes the catalog and reads the states and the
 *   suppressions. No role gets `DELETE` on a new table.
 */
export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    CREATE TABLE IF NOT EXISTS detection_rules (
      rule_id         text        PRIMARY KEY
                        CONSTRAINT detection_rules_rule_id CHECK (rule_id ~ '^rule[.][a-z0-9_]+$'),
      title           text        NOT NULL,
      level           text        NOT NULL,
      category        text        NOT NULL,
      severity_id     smallint    NOT NULL,
      class_uid       integer     NOT NULL,
      cg_mitre        jsonb       NOT NULL,
      loaded          boolean     NOT NULL,
      first_loaded_at timestamptz NOT NULL DEFAULT now(),
      last_loaded_at  timestamptz NOT NULL DEFAULT now()
    )
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS rule_states (
      org_id     text        NOT NULL,
      rule_id    text        NOT NULL REFERENCES detection_rules (rule_id),
      enabled    boolean     NOT NULL,
      reason     text        NOT NULL
                   CONSTRAINT rule_states_reason CHECK (char_length(reason) BETWEEN 1 AND 500),
      changed_at timestamptz NOT NULL,
      changed_by uuid        NOT NULL,
      PRIMARY KEY (org_id, rule_id)
    )
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS alert_suppressions (
      suppression_id uuid        PRIMARY KEY,
      org_id         text        NOT NULL,
      rule_id        text        NOT NULL REFERENCES detection_rules (rule_id),
      agent_id       uuid,
      image          text
                       CONSTRAINT alert_suppressions_image CHECK (char_length(image) BETWEEN 1 AND 1024),
      parent_image   text
                       CONSTRAINT alert_suppressions_parent_image
                       CHECK (char_length(parent_image) BETWEEN 1 AND 1024),
      src_ip         cidr,
      dst_ip         cidr,
      user_name      text
                       CONSTRAINT alert_suppressions_user_name
                       CHECK (char_length(user_name) BETWEEN 1 AND 256),
      reason         text        NOT NULL
                       CONSTRAINT alert_suppressions_reason CHECK (char_length(reason) BETWEEN 1 AND 500),
      created_at     timestamptz NOT NULL,
      created_by     uuid        NOT NULL,
      expires_at     timestamptz NOT NULL,
      revoked_at     timestamptz,
      revoked_by     uuid,
      CONSTRAINT alert_suppressions_expiry
        CHECK (expires_at > created_at AND expires_at <= created_at + interval '90 days'),
      CONSTRAINT alert_suppressions_revocation CHECK ((revoked_at IS NULL) = (revoked_by IS NULL))
    )
  `.execute(db);
  // The cycle's read of the org's active suppressions, and a rule's list.
  await sql`
    CREATE INDEX IF NOT EXISTS alert_suppressions_active
      ON alert_suppressions (org_id, created_at, suppression_id) WHERE revoked_at IS NULL
  `.execute(db);
  await sql`
    CREATE INDEX IF NOT EXISTS alert_suppressions_rule
      ON alert_suppressions (org_id, rule_id, created_at, suppression_id)
  `.execute(db);

  await sql`
    ALTER TABLE alerts
      ADD COLUMN IF NOT EXISTS suppression_id uuid REFERENCES alert_suppressions (suppression_id),
      ADD COLUMN IF NOT EXISTS match_fields jsonb
  `.execute(db);
  // The Rules page's counts, and a suppression's.
  await sql`
    CREATE INDEX IF NOT EXISTS alerts_org_rule_created ON alerts (org_id, rule_id, created_at)
  `.execute(db);
  await sql`
    CREATE INDEX IF NOT EXISTS alerts_suppression
      ON alerts (suppression_id) WHERE suppression_id IS NOT NULL
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS detection_control_history (
      history_id      bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      org_id          text        NOT NULL,
      object_kind     text        NOT NULL
                        CONSTRAINT detection_control_history_object_kind
                        CHECK (object_kind IN ('rule', 'suppression')),
      object_id       text        NOT NULL,
      field           text        NOT NULL
                        CONSTRAINT detection_control_history_field
                        CHECK (field IN ('enabled', 'created', 'expires_at', 'revoked_at')),
      old_value       text,
      new_value       text,
      reason          text,
      changed_at      timestamptz NOT NULL,
      changed_by_role text        NOT NULL
    )
  `.execute(db);
  await sql`
    CREATE INDEX IF NOT EXISTS detection_control_history_object
      ON detection_control_history (org_id, object_kind, object_id, history_id)
  `.execute(db);

  // A suppression's guard: the database's times, and only its expiry and its revocation change,
  // while it is active.
  await sql`
    CREATE OR REPLACE FUNCTION alert_suppressions_guard() RETURNS trigger
      LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
    BEGIN
      IF TG_OP = 'INSERT' THEN
        NEW.created_at := now();
        NEW.revoked_at := NULL;
        NEW.revoked_by := NULL;
        RETURN NEW;
      END IF;
      IF (to_jsonb(NEW) - 'expires_at' - 'revoked_at' - 'revoked_by')
           IS DISTINCT FROM (to_jsonb(OLD) - 'expires_at' - 'revoked_at' - 'revoked_by') THEN
        RAISE EXCEPTION 'alert_suppressions: only the expiry and the revocation change'
          USING ERRCODE = 'P0001';
      END IF;
      IF OLD.revoked_at IS NOT NULL THEN
        RAISE EXCEPTION 'alert_suppressions: a revoked suppression never changes'
          USING ERRCODE = 'P0001';
      END IF;
      IF OLD.expires_at <= now() THEN
        RAISE EXCEPTION 'alert_suppressions: an expired suppression never changes'
          USING ERRCODE = 'P0001';
      END IF;
      IF NEW.expires_at <= now() THEN
        RAISE EXCEPTION 'alert_suppressions: an expiry that has passed is refused'
          USING ERRCODE = 'P0001';
      END IF;
      IF NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
        NEW.revoked_at := now();
      END IF;
      RETURN NEW;
    END
    $$
  `.execute(db);
  await sql`DROP TRIGGER IF EXISTS alert_suppressions_guard ON alert_suppressions`.execute(db);
  await sql`
    CREATE TRIGGER alert_suppressions_guard BEFORE INSERT OR UPDATE ON alert_suppressions
      FOR EACH ROW EXECUTE FUNCTION alert_suppressions_guard()
  `.execute(db);

  // A rule state's guard: the database's time, its key fixed, and every update a change of
  // `enabled`, so that the history keeps each reason a state has had.
  await sql`
    CREATE OR REPLACE FUNCTION rule_states_guard() RETURNS trigger
      LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
    BEGIN
      IF TG_OP = 'UPDATE' THEN
        IF NEW.org_id IS DISTINCT FROM OLD.org_id OR NEW.rule_id IS DISTINCT FROM OLD.rule_id THEN
          RAISE EXCEPTION 'rule_states: a state''s org and rule never change'
            USING ERRCODE = 'P0001';
        END IF;
        IF NEW.enabled = OLD.enabled THEN
          RAISE EXCEPTION 'rule_states: an update changes enabled' USING ERRCODE = 'P0001';
        END IF;
      END IF;
      NEW.changed_at := now();
      RETURN NEW;
    END
    $$
  `.execute(db);
  await sql`DROP TRIGGER IF EXISTS rule_states_guard ON rule_states`.execute(db);
  await sql`
    CREATE TRIGGER rule_states_guard BEFORE INSERT OR UPDATE ON rule_states
      FOR EACH ROW EXECUTE FUNCTION rule_states_guard()
  `.execute(db);

  // The history's writer. It runs as this role, and resolves names in ingest's schema before any
  // other, so that a runtime role cannot place an object it would resolve first. A time is
  // written in ISO 8601, in UTC, to the microsecond.
  await sql`
    CREATE OR REPLACE FUNCTION detection_control_history_record() RETURNS trigger
      LANGUAGE plpgsql SECURITY DEFINER SET search_path = ingest, pg_temp AS $$
    DECLARE
      iso CONSTANT text := 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"';
    BEGIN
      IF TG_TABLE_NAME = 'rule_states' THEN
        IF TG_OP = 'INSERT' THEN
          INSERT INTO detection_control_history
            (org_id, object_kind, object_id, field, old_value, new_value, reason, changed_at,
             changed_by_role)
          VALUES (NEW.org_id, 'rule', NEW.rule_id, 'enabled', NULL, NEW.enabled::text,
                  NEW.reason, now(), session_user);
        ELSIF NEW.enabled IS DISTINCT FROM OLD.enabled THEN
          INSERT INTO detection_control_history
            (org_id, object_kind, object_id, field, old_value, new_value, reason, changed_at,
             changed_by_role)
          VALUES (NEW.org_id, 'rule', NEW.rule_id, 'enabled', OLD.enabled::text,
                  NEW.enabled::text, NEW.reason, now(), session_user);
        END IF;
      ELSIF TG_OP = 'INSERT' THEN
        INSERT INTO detection_control_history
          (org_id, object_kind, object_id, field, old_value, new_value, changed_at, changed_by_role)
        VALUES (NEW.org_id, 'suppression', NEW.suppression_id::text, 'created', NULL,
                to_char(NEW.expires_at AT TIME ZONE 'UTC', iso), now(), session_user);
      ELSE
        IF NEW.expires_at IS DISTINCT FROM OLD.expires_at THEN
          INSERT INTO detection_control_history
            (org_id, object_kind, object_id, field, old_value, new_value, changed_at,
             changed_by_role)
          VALUES (NEW.org_id, 'suppression', NEW.suppression_id::text, 'expires_at',
                  to_char(OLD.expires_at AT TIME ZONE 'UTC', iso),
                  to_char(NEW.expires_at AT TIME ZONE 'UTC', iso), now(), session_user);
        END IF;
        IF NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
          INSERT INTO detection_control_history
            (org_id, object_kind, object_id, field, old_value, new_value, changed_at,
             changed_by_role)
          VALUES (NEW.org_id, 'suppression', NEW.suppression_id::text, 'revoked_at',
                  to_char(OLD.revoked_at AT TIME ZONE 'UTC', iso),
                  to_char(NEW.revoked_at AT TIME ZONE 'UTC', iso), now(), session_user);
        END IF;
      END IF;
      RETURN NULL;
    END
    $$
  `.execute(db);
  await sql`
    DROP TRIGGER IF EXISTS detection_control_history_record ON rule_states
  `.execute(db);
  await sql`
    CREATE TRIGGER detection_control_history_record AFTER INSERT OR UPDATE ON rule_states
      FOR EACH ROW EXECUTE FUNCTION detection_control_history_record()
  `.execute(db);
  await sql`
    DROP TRIGGER IF EXISTS detection_control_history_record ON alert_suppressions
  `.execute(db);
  await sql`
    CREATE TRIGGER detection_control_history_record AFTER INSERT OR UPDATE ON alert_suppressions
      FOR EACH ROW EXECUTE FUNCTION detection_control_history_record()
  `.execute(db);

  await sql`
    CREATE OR REPLACE FUNCTION detection_control_history_write_once() RETURNS trigger
      LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
    BEGIN
      RAISE EXCEPTION 'detection_control_history: rows are never changed, deleted or truncated'
        USING ERRCODE = 'P0001';
    END
    $$
  `.execute(db);
  await sql`
    DROP TRIGGER IF EXISTS detection_control_history_write_once_row ON detection_control_history
  `.execute(db);
  await sql`
    CREATE TRIGGER detection_control_history_write_once_row
      BEFORE UPDATE OR DELETE ON detection_control_history
      FOR EACH ROW EXECUTE FUNCTION detection_control_history_write_once()
  `.execute(db);
  await sql`
    DROP TRIGGER IF EXISTS detection_control_history_no_truncate ON detection_control_history
  `.execute(db);
  await sql`
    CREATE TRIGGER detection_control_history_no_truncate BEFORE TRUNCATE ON detection_control_history
      FOR EACH STATEMENT EXECUTE FUNCTION detection_control_history_write_once()
  `.execute(db);

  // The grants, when the runtime roles exist (SPEC-023 §Operational §4).
  await sql`
    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cg_api') THEN
        GRANT INSERT (org_id, rule_id, enabled, reason, changed_by) ON rule_states TO cg_api;
        GRANT UPDATE (enabled, reason, changed_by) ON rule_states TO cg_api;
        GRANT INSERT (suppression_id, org_id, rule_id, agent_id, image, parent_image, src_ip,
                      dst_ip, user_name, reason, created_by, expires_at)
          ON alert_suppressions TO cg_api;
        GRANT UPDATE (expires_at, revoked_at, revoked_by) ON alert_suppressions TO cg_api;
      END IF;
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cg_incident_reader') THEN
        GRANT SELECT ON detection_rules, rule_states, alert_suppressions, detection_control_history
          TO cg_incident_reader;
      END IF;
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cg_ingest') THEN
        GRANT SELECT, INSERT, UPDATE ON detection_rules TO cg_ingest;
        GRANT SELECT ON rule_states, alert_suppressions TO cg_ingest;
      END IF;
    END
    $$
  `.execute(db);
}

/**
 * The history is a record a change of a control cannot be taken back from, and alerts reference
 * the suppressions that marked them: the migration is not reversed, and a database is taken back
 * before it from a backup.
 */
export async function down(): Promise<void> {
  throw new Error(
    "0013_detection_controls is not reversible: the controls' history would be lost, and alerts cite their suppressions",
  );
}
