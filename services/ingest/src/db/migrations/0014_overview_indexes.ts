import { type Kysely, sql } from "kysely";

/**
 * SPEC-033 §Data contracts §2 — the indexes the SOC overview's aggregates read by: the org's
 * alerts and incidents by their creation, and its playbook executions by their start in the
 * order the executions' list pages them. Run as `cg_ingest_owner`, in the transaction Kysely
 * runs every pending migration in, after 0013_detection_controls. Run again, it changes nothing:
 * each index is created if absent. No grant, column or constraint changes; the per-rule counts
 * read by 0013's `alerts_org_rule_created`.
 */
export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    CREATE INDEX IF NOT EXISTS alerts_org_created ON alerts (org_id, created_at)
  `.execute(db);
  await sql`
    CREATE INDEX IF NOT EXISTS incidents_org_created ON incidents (org_id, created_at)
  `.execute(db);
  await sql`
    CREATE INDEX IF NOT EXISTS playbook_executions_org_started
      ON playbook_executions (org_id, started_at, execution_id)
  `.execute(db);
}

export async function down(db: Kysely<unknown>): Promise<void> {
  await sql`DROP INDEX IF EXISTS playbook_executions_org_started`.execute(db);
  await sql`DROP INDEX IF EXISTS incidents_org_created`.execute(db);
  await sql`DROP INDEX IF EXISTS alerts_org_created`.execute(db);
}
