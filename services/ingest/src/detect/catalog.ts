import type pg from "pg";
import type { SigmaRule } from "./types.js";

// SPEC-031 §Operational §3 — the rule catalog ingest writes at its start, after its migrations
// and before its listeners open, from the rules it loaded (`detection_rules`, migration
// 0013_detection_controls). The api reads it for the Rules page and for a suppression's rule
// (Decision record 11: the api has no copy of the rule set and no parser of its own).

/** The CGES class each logsource category evaluates (SPEC-015, SPEC-030). */
export const CATEGORY_CLASS: Readonly<Record<string, number>> = {
  process_creation: 1007,
  network_connection: 4001,
  authentication: 3002,
};

/**
 * The class a rule's category evaluates (§Data contracts §1: 1007, 4001 or 3002). A category no
 * SPEC gives a class is refused rather than catalogued with another: the loader admits only the
 * categories it evaluates, so a refusal here is a category added to the loader and not to
 * CATEGORY_CLASS, which stops the start at the catalog's write.
 */
export function ruleClassUid(rule: Pick<SigmaRule, "id" | "logsourceCategory">): number {
  const classUid = Object.hasOwn(CATEGORY_CLASS, rule.logsourceCategory)
    ? CATEGORY_CLASS[rule.logsourceCategory]
    : undefined;
  if (classUid === undefined) {
    throw new Error(
      `rule ${rule.id}: logsource.category "${rule.logsourceCategory}" has no CGES class (SPEC-031 §Data contracts §1)`,
    );
  }
  return classUid;
}

/**
 * Write the catalog in one transaction: each loaded rule upserted with its fields, `loaded =
 * true` and `last_loaded_at = now()`; every other row set `loaded = false`, its times unchanged.
 * No row is deleted, so that a rule's state and its suppressions keep their rule. With the
 * off-switch no rule is loaded and every row is left unloaded. A failure rolls the write back and
 * rejects: the start stops, as a failure to load the CA stops it.
 */
export async function recordRuleCatalog(pool: pg.Pool, rules: readonly SigmaRule[]): Promise<void> {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    for (const rule of rules) {
      await client.query(
        `INSERT INTO detection_rules
           (rule_id, title, level, category, severity_id, class_uid, cg_mitre, loaded)
         VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, true)
         ON CONFLICT (rule_id) DO UPDATE
           SET title = excluded.title, level = excluded.level, category = excluded.category,
               severity_id = excluded.severity_id, class_uid = excluded.class_uid,
               cg_mitre = excluded.cg_mitre, loaded = true, last_loaded_at = now()`,
        [
          rule.id,
          rule.title,
          rule.level,
          rule.logsourceCategory,
          rule.severityId,
          ruleClassUid(rule),
          JSON.stringify(rule.cgMitre),
        ],
      );
    }
    await client.query(
      "UPDATE detection_rules SET loaded = false WHERE loaded AND NOT (rule_id = ANY($1::text[]))",
      [rules.map((r) => r.id)],
    );
    await client.query("COMMIT");
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}
