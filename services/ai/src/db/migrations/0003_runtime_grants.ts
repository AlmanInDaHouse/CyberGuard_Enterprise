import { type Kysely, sql } from "kysely";

/**
 * SPEC-039 §Data contracts §3 — the runtime roles' rights in the schema `ai`, each when its role
 * exists, as ingest's and the api's migrations grant theirs. Run as `cg_ai_owner`. A right that is
 * not here does not exist:
 *
 * - `cg_ai`, the reader: `SELECT` on every table, `INSERT` and `UPDATE` on those it writes. It
 *   changes no switch, price or request, nor the row of the installation, and deletes nothing.
 * - `cg_api`: what a page shows. Of `texts`, every column but the text and the act's key; nothing
 *   of `maps` or `acts`, and of `cursors` what `0004_ended_switch` gives. `INSERT` alone where a
 *   person's act is a row.
 * - `cg_ingest`: the notices it sends, and `delete_expired()`.
 *
 * None has a right on the migrations' ledger. A later migration that creates a table grants it in
 * the same way.
 */
export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cg_ai') THEN
        GRANT USAGE ON SCHEMA ai TO cg_ai;
        GRANT SELECT ON functions, switches, prices, cursors, texts, maps, event_marks, acts, usage,
          notices, copy_requests, copies, daily_checks, installation TO cg_ai;
        GRANT INSERT, UPDATE ON functions, cursors, texts, maps, event_marks, acts, usage, notices,
          copies, daily_checks TO cg_ai;
      END IF;
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cg_api') THEN
        GRANT USAGE ON SCHEMA ai TO cg_api;
        GRANT SELECT ON functions, switches, prices, event_marks, usage, notices, copy_requests,
          copies, daily_checks, installation TO cg_api;
        GRANT SELECT (text_id, org_id, class_uid, agent_id, event_id, event_time, arrived_at,
                      address, model, data_version, question_set, sent_at, answered_by, answers,
                      rating, probability, leading_question, input_tokens, output_tokens, tokens_estimated,
                      answered_at, state, reason, ended_at, in_use, created_at, kept_until)
          ON texts TO cg_api;
        GRANT INSERT ON switches, prices, copy_requests TO cg_api;
      END IF;
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cg_ingest') THEN
        GRANT USAGE ON SCHEMA ai TO cg_ingest;
        GRANT SELECT ON notices TO cg_ingest;
        GRANT EXECUTE ON FUNCTION delete_expired() TO cg_ingest;
      END IF;
    END
    $$
  `.execute(db);
}

export async function down(db: Kysely<unknown>): Promise<void> {
  await sql`
    DO $$
    DECLARE
      who text;
    BEGIN
      FOREACH who IN ARRAY ARRAY['cg_ai', 'cg_api', 'cg_ingest'] LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = who) THEN
          EXECUTE format('REVOKE ALL ON functions, switches, prices, cursors, texts, maps,
            event_marks, acts, usage, notices, copy_requests, copies, daily_checks, installation
            FROM %I', who);
          EXECUTE format('REVOKE ALL ON FUNCTION delete_expired() FROM %I', who);
          EXECUTE format('REVOKE USAGE ON SCHEMA ai FROM %I', who);
        END IF;
      END LOOP;
    END
    $$
  `.execute(db);
}
