import { type Kysely, sql } from "kysely";

/**
 * SPEC-042 §Data contracts §1 — `agents.enrolled_platform`, the platform an agent said when it
 * enrolled, beside `platform`, the last text it sent. The agents that exist read `windows`: no agent
 * for another system was ever built for use. Run as `cg_ingest_owner`, after 0018_ai_notice_sends.
 * Run again, it changes nothing.
 *
 * `cg_ingest`, when the role exists (0009_runtime_grants), inserts the column and may not update it:
 * its `UPDATE` on `agents` is column by column since 0010_agent_certificates. It reads every column
 * of the table already, and the api's role none that it was not given.
 */
export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    ALTER TABLE agents ADD COLUMN IF NOT EXISTS enrolled_platform text NOT NULL DEFAULT 'windows'
      CONSTRAINT agents_enrolled_platform_value
        CHECK (enrolled_platform IN ('windows', 'linux', 'other'))
  `.execute(db);
  await sql`
    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cg_ingest') THEN
        GRANT INSERT (enrolled_platform) ON agents TO cg_ingest;
      END IF;
    END
    $$
  `.execute(db);
}

/**
 * Taken away and added again, the column would call every agent one of Windows: the migration is not
 * reversed, and a database is taken back before it from a backup.
 */
export async function down(): Promise<void> {
  throw new Error(
    "0019_agent_platform is not reversible: what each agent enrolled as would be lost",
  );
}
