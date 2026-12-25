import { type Kysely, sql } from "kysely";

/**
 * SPEC-037 §Data contracts §4 — the response channel's orders and what each agent says of it
 * (ADR-0022 Amendment 2026-12-25 (SPEC-037)). Run as `cg_ingest_owner`, in the transaction Kysely
 * runs every pending migration in, after 0014_overview_indexes. Run again, it changes nothing:
 * the table, its indexes and the columns are created if absent, each function replaced, each
 * trigger dropped and made again, each grant given again.
 *
 * - `response_orders`, one row for each order a person gives, with the signed command whole. The
 *   api inserts it; ingest sends the `command` and nothing else, and writes the time it was first
 *   sent and the agent's report. It is the owner's history of the orders (ADR-0023 Amendment
 *   2026-12-25, item 8): its guard, a function this role owns that resolves nothing through the
 *   search path, refuses a row that is not what its command says and one that lives more than 15
 *   minutes, sets the time and the role of each insert, and lets the first send and the first
 *   report be written once and nothing else change; two more triggers refuse a deletion and a
 *   truncation. That holds against a writer that goes through a runtime role, not against this
 *   role, which can drop the triggers.
 * - `agents` gains the channel's state as the agent last reported it, and when it last refused a
 *   command for its signature. Empty for an agent that has never had the channel.
 * - The grants, when the roles exist (0009_runtime_grants): `cg_api` inserts an order's columns
 *   and reads the orders through `cg_incident_reader`, and reads the agents' six columns;
 *   `cg_ingest` reads the orders, writes the first send and the report, and writes the six. No
 *   role gets `DELETE`, ingest no `INSERT`, and the api no `UPDATE`.
 */
export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    CREATE TABLE IF NOT EXISTS response_orders (
      command_id      uuid        PRIMARY KEY,
      org_id          text        NOT NULL,
      agent_id        uuid        NOT NULL REFERENCES agents (agent_id),
      sequence        bigint      NOT NULL
                        CONSTRAINT response_orders_sequence
                        CHECK (sequence BETWEEN 1 AND 9007199254740991),
      action          text        NOT NULL
                        CONSTRAINT response_orders_action
                        CHECK (action IN ('isolate', 'release', 'kill')),
      event_id        uuid,
      command         jsonb       NOT NULL,
      reason          text        NOT NULL
                        CONSTRAINT response_orders_reason CHECK (char_length(reason) BETWEEN 1 AND 500),
      ordered_by      uuid        NOT NULL,
      issued_at       timestamptz NOT NULL,
      expires_at      timestamptz NOT NULL,
      created_at      timestamptz NOT NULL,
      created_by_role text        NOT NULL,
      first_sent_at   timestamptz,
      outcome         text
                        CONSTRAINT response_orders_outcome
                        CHECK (outcome IN ('done', 'already', 'not_found', 'protected', 'denied',
                                           'failed', 'interrupted', 'refused')),
      outcome_detail  text
                        CONSTRAINT response_orders_outcome_detail
                        CHECK (outcome_detail IN ('no_address', 'filtering_platform',
                                                  'server_unreachable', 'still_ending',
                                                  'state_not_written', 'not_installed',
                                                  'windows_error')),
      outcome_step    text
                        CONSTRAINT response_orders_outcome_step
                        CHECK (outcome_step IN ('signature', 'agent', 'time', 'replay', 'form')),
      outcome_at      timestamptz,
      recorded_at     timestamptz,
      CONSTRAINT response_orders_agent_sequence UNIQUE (agent_id, sequence),
      CONSTRAINT response_orders_event CHECK ((action = 'kill') = (event_id IS NOT NULL))
    )
  `.execute(db);
  // Ingest's read, at each request of an agent with the channel; and the org's list.
  await sql`
    CREATE INDEX IF NOT EXISTS response_orders_pending
      ON response_orders (agent_id, sequence) WHERE outcome IS NULL
  `.execute(db);
  await sql`
    CREATE INDEX IF NOT EXISTS response_orders_org_created
      ON response_orders (org_id, created_at, command_id)
  `.execute(db);

  await sql`
    ALTER TABLE agents
      ADD COLUMN IF NOT EXISTS command_key_id text,
      ADD COLUMN IF NOT EXISTS command_sequence bigint,
      ADD COLUMN IF NOT EXISTS isolation text
        CONSTRAINT agents_isolation_value
          CHECK (isolation IN ('none', 'isolated', 'partial', 'released_locally', 'undone',
                               'unknown')),
      ADD COLUMN IF NOT EXISTS isolation_since timestamptz,
      ADD COLUMN IF NOT EXISTS command_state_at timestamptz,
      ADD COLUMN IF NOT EXISTS command_signature_refused_at timestamptz
  `.execute(db);

  // The orders' guard. The command's members are compared as JSON values, so that a number is no
  // text; its times as the text §Data contracts §1 gives them, written from the row's in UTC with
  // numeric fields alone, so that neither the session's time zone nor its date style counts.
  await sql`
    CREATE OR REPLACE FUNCTION response_orders_guard() RETURNS trigger
      LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
    DECLARE
      iso CONSTANT text := 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"';
    BEGIN
      IF TG_OP = 'INSERT' THEN
        IF NEW.command -> 'command_id' IS DISTINCT FROM to_jsonb(NEW.command_id)
           OR NEW.command -> 'org_id' IS DISTINCT FROM to_jsonb(NEW.org_id)
           OR NEW.command -> 'agent_id' IS DISTINCT FROM to_jsonb(NEW.agent_id)
           OR NEW.command -> 'sequence' IS DISTINCT FROM to_jsonb(NEW.sequence)
           OR NEW.command -> 'action' IS DISTINCT FROM to_jsonb(NEW.action)
           OR NEW.command -> 'issued_at'
                IS DISTINCT FROM to_jsonb(to_char(NEW.issued_at AT TIME ZONE 'UTC', iso))
           OR NEW.command -> 'expires_at'
                IS DISTINCT FROM to_jsonb(to_char(NEW.expires_at AT TIME ZONE 'UTC', iso))
           OR date_trunc('milliseconds', NEW.issued_at) IS DISTINCT FROM NEW.issued_at
           OR date_trunc('milliseconds', NEW.expires_at) IS DISTINCT FROM NEW.expires_at THEN
          RAISE EXCEPTION 'response_orders: the row is not what its command says'
            USING ERRCODE = 'P0001';
        END IF;
        IF NEW.expires_at > NEW.issued_at + interval '15 minutes' THEN
          RAISE EXCEPTION 'response_orders: an order expires within 15 minutes of its issue'
            USING ERRCODE = 'P0001';
        END IF;
        IF NEW.issued_at NOT BETWEEN now() - interval '1 minute' AND now() + interval '1 minute' THEN
          RAISE EXCEPTION 'response_orders: an order is issued now' USING ERRCODE = 'P0001';
        END IF;
        IF num_nonnulls(NEW.first_sent_at, NEW.outcome, NEW.outcome_detail, NEW.outcome_step,
                        NEW.outcome_at, NEW.recorded_at) > 0 THEN
          RAISE EXCEPTION 'response_orders: a new order is neither sent nor reported'
            USING ERRCODE = 'P0001';
        END IF;
        NEW.created_at := now();
        NEW.created_by_role := session_user;
        RETURN NEW;
      END IF;

      IF (to_jsonb(NEW) - 'first_sent_at' - 'outcome' - 'outcome_detail' - 'outcome_step'
            - 'outcome_at' - 'recorded_at')
           IS DISTINCT FROM
         (to_jsonb(OLD) - 'first_sent_at' - 'outcome' - 'outcome_detail' - 'outcome_step'
            - 'outcome_at' - 'recorded_at') THEN
        RAISE EXCEPTION 'response_orders: what was ordered never changes'
          USING ERRCODE = 'P0001';
      END IF;
      IF NEW.first_sent_at IS DISTINCT FROM OLD.first_sent_at THEN
        IF OLD.first_sent_at IS NOT NULL THEN
          RAISE EXCEPTION 'response_orders: the first send is set once' USING ERRCODE = 'P0001';
        END IF;
        NEW.first_sent_at := now();
      END IF;
      IF (NEW.outcome, NEW.outcome_detail, NEW.outcome_step, NEW.outcome_at, NEW.recorded_at)
           IS DISTINCT FROM
         (OLD.outcome, OLD.outcome_detail, OLD.outcome_step, OLD.outcome_at, OLD.recorded_at) THEN
        IF OLD.outcome IS NOT NULL THEN
          RAISE EXCEPTION 'response_orders: the first report never changes'
            USING ERRCODE = 'P0001';
        END IF;
        IF NEW.outcome IS NULL OR NEW.outcome_at IS NULL THEN
          RAISE EXCEPTION 'response_orders: a report is an outcome with its time'
            USING ERRCODE = 'P0001';
        END IF;
        NEW.recorded_at := now();
      END IF;
      RETURN NEW;
    END
    $$
  `.execute(db);
  await sql`DROP TRIGGER IF EXISTS response_orders_guard ON response_orders`.execute(db);
  await sql`
    CREATE TRIGGER response_orders_guard BEFORE INSERT OR UPDATE ON response_orders
      FOR EACH ROW EXECUTE FUNCTION response_orders_guard()
  `.execute(db);

  await sql`
    CREATE OR REPLACE FUNCTION response_orders_kept() RETURNS trigger
      LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
    BEGIN
      RAISE EXCEPTION 'response_orders: rows are never deleted or truncated'
        USING ERRCODE = 'P0001';
    END
    $$
  `.execute(db);
  await sql`DROP TRIGGER IF EXISTS response_orders_no_delete ON response_orders`.execute(db);
  await sql`
    CREATE TRIGGER response_orders_no_delete BEFORE DELETE ON response_orders
      FOR EACH ROW EXECUTE FUNCTION response_orders_kept()
  `.execute(db);
  await sql`DROP TRIGGER IF EXISTS response_orders_no_truncate ON response_orders`.execute(db);
  await sql`
    CREATE TRIGGER response_orders_no_truncate BEFORE TRUNCATE ON response_orders
      FOR EACH STATEMENT EXECUTE FUNCTION response_orders_kept()
  `.execute(db);

  // The grants, when the runtime roles exist (SPEC-023 §Operational §4). `cg_ingest` reads every
  // column of `agents` already (0009_runtime_grants).
  await sql`
    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cg_api') THEN
        GRANT INSERT (command_id, org_id, agent_id, sequence, action, event_id, command, reason,
                      ordered_by, issued_at, expires_at)
          ON response_orders TO cg_api;
        GRANT SELECT (command_key_id, command_sequence, isolation, isolation_since,
                      command_state_at, command_signature_refused_at)
          ON agents TO cg_api;
      END IF;
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cg_incident_reader') THEN
        GRANT SELECT ON response_orders TO cg_incident_reader;
      END IF;
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cg_ingest') THEN
        GRANT SELECT ON response_orders TO cg_ingest;
        GRANT UPDATE (first_sent_at, outcome, outcome_detail, outcome_step, outcome_at)
          ON response_orders TO cg_ingest;
        GRANT UPDATE (command_key_id, command_sequence, isolation, isolation_since,
                      command_state_at, command_signature_refused_at)
          ON agents TO cg_ingest;
      END IF;
    END
    $$
  `.execute(db);
}

/**
 * The orders are the record of what people ordered the endpoints to do: the migration is not
 * reversed, and a database is taken back before it from a backup.
 */
export async function down(): Promise<void> {
  throw new Error(
    "0015_response_channel is not reversible: the record of the orders would be lost",
  );
}
