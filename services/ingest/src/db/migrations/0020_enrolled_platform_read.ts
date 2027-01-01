import { type Kysely, sql } from "kysely";

/**
 * SPEC-042 §Data contracts §7 — the agents' pages show what an agent enrolled as, so `cg_api` reads
 * `agents.enrolled_platform`, when the role exists (0009_runtime_grants), and still writes it never
 * (ADR-0022 Amendment 2026-11-20, item 2). Run as `cg_ingest_owner`, after 0019_agent_platform. Run
 * again, it changes nothing.
 */
export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cg_api') THEN
        GRANT SELECT (enrolled_platform) ON agents TO cg_api;
      END IF;
    END
    $$
  `.execute(db);
}

export async function down(db: Kysely<unknown>): Promise<void> {
  await sql`
    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cg_api') THEN
        REVOKE SELECT (enrolled_platform) ON agents FROM cg_api;
      END IF;
    END
    $$
  `.execute(db);
}
