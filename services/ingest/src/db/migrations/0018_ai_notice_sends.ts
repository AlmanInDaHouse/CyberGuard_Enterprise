import { type Kysely, sql } from "kysely";

/**
 * SPEC-039 §Operational §9 — which of the AI's notices ingest has sent (`ai.notices`, which it only
 * reads). A row is written before the first try, and says how the notice ended: `sent_at`, or
 * `given_up_at` when a day of tries has passed or the notice cannot be read; neither for one that
 * failed and was then withdrawn. `last_error` is the code of the last try that failed. No key ties it to `ai.notices`: the schema `ai` is another
 * role's, and may be missing. Run as `cg_ingest_owner`. Run again, it changes nothing.
 *
 * `cg_ingest`, when the role exists (0009_runtime_grants), reads and inserts, and updates what it
 * learns of a try, never when the tries began.
 */
export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    CREATE TABLE IF NOT EXISTS ai_notice_sends (
      notice_id      bigint      PRIMARY KEY,
      first_tried_at timestamptz NOT NULL DEFAULT now(),
      last_tried_at  timestamptz NOT NULL DEFAULT now(),
      last_error     text,
      sent_at        timestamptz,
      given_up_at    timestamptz,
      CONSTRAINT ai_notice_sends_one_end CHECK (num_nonnulls(sent_at, given_up_at) <= 1)
    )
  `.execute(db);
  await sql`
    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cg_ingest') THEN
        GRANT SELECT, INSERT ON ai_notice_sends TO cg_ingest;
        GRANT UPDATE (last_tried_at, last_error, sent_at, given_up_at) ON ai_notice_sends
          TO cg_ingest;
      END IF;
    END
    $$
  `.execute(db);
}

export async function down(db: Kysely<unknown>): Promise<void> {
  await sql`DROP TABLE IF EXISTS ai_notice_sends`.execute(db);
}
