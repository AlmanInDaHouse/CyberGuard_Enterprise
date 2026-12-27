import { type Kysely, sql } from "kysely";

/**
 * SPEC-039 §Data contracts §3 — the AI's reader names a computer by its host name in a copy, and
 * hides that name in a text: `cg_ai` reads two columns of `agents`, when the role exists, and
 * nothing else of this schema. `org_id` is not one of them: the reader takes an event's org from
 * the event. Run as `cg_ingest_owner`, after 0016_agent_silences. Run again, it changes nothing.
 *
 * On a server installed before the AI, the upgrade's step creates the role first (SPEC-039
 * §Operational §12): without it this migration grants nothing, and it does not run a second time.
 */
export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cg_ai') THEN
        GRANT USAGE ON SCHEMA ingest TO cg_ai;
        GRANT SELECT (agent_id, hostname) ON agents TO cg_ai;
      END IF;
    END
    $$
  `.execute(db);
}

export async function down(db: Kysely<unknown>): Promise<void> {
  await sql`
    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cg_ai') THEN
        REVOKE SELECT (agent_id, hostname) ON agents FROM cg_ai;
        REVOKE USAGE ON SCHEMA ingest FROM cg_ai;
      END IF;
    END
    $$
  `.execute(db);
}
