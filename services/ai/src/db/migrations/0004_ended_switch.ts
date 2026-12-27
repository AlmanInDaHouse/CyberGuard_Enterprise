import { type Kysely, sql } from "kysely";

/**
 * ADR-0024 §3 and SPEC-039 F2 — a confirmation that a change has ended. `cursors.ended_switch` is the
 * last of an org's switches whose address, model or data version the sender no longer reported: the
 * function is off for the org until a later switch says on, though the three come back. None as made.
 *
 * `cg_api` reads it, with the org, to say on the page that an admin has to confirm again, and nothing
 * else of the table: what was read, and when, is the reader's. Granted when the role exists, as
 * `0003_runtime_grants` does. Run as `cg_ai_owner`.
 */
export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`ALTER TABLE cursors ADD COLUMN IF NOT EXISTS ended_switch bigint`.execute(db);
  await sql`
    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cg_api') THEN
        GRANT SELECT (org_id, ended_switch) ON cursors TO cg_api;
      END IF;
    END
    $$
  `.execute(db);
}

export async function down(db: Kysely<unknown>): Promise<void> {
  // The column's own right goes with it.
  await sql`ALTER TABLE cursors DROP COLUMN IF EXISTS ended_switch`.execute(db);
  await sql`
    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cg_api') THEN
        REVOKE SELECT (org_id) ON cursors FROM cg_api;
      END IF;
    END
    $$
  `.execute(db);
}
