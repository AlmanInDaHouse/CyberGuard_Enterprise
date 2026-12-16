import pg from "pg";
import type { Config } from "../../src/config.js";

// SPEC-031 — the detection controls' fixtures: the catalog's rows a rule state or a suppression
// references, a suppression and a rule state written as the api writes them, and the controls'
// columns of an alert. They write the shared Postgres as its superuser, which the guards'
// triggers bind as they bind the api; a fixture that needs a time the database would not take
// (a suppression already expired) writes with the session's triggers off.

/** A catalog row for each rule, left as it is when the catalog already holds it. */
export async function ensureCatalogRules(
  config: Config,
  rules: readonly { ruleId: string; classUid?: number; title?: string }[],
): Promise<void> {
  const pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
  try {
    for (const rule of rules) {
      await pool.query(
        `INSERT INTO detection_rules
           (rule_id, title, level, category, severity_id, class_uid, cg_mitre, loaded)
         VALUES ($1, $2, 'high', $3, 4, $4, '{"tactics":["execution"],"techniques":["T1059"]}', true)
         ON CONFLICT (rule_id) DO NOTHING`,
        [
          rule.ruleId,
          rule.title ?? rule.ruleId,
          rule.classUid === 4001
            ? "network_connection"
            : rule.classUid === 3002
              ? "authentication"
              : "process_creation",
          rule.classUid ?? 1007,
        ],
      );
    }
  } finally {
    await pool.end();
  }
}

export interface SuppressionFixture {
  orgId: string;
  ruleId: string;
  suppressionId?: string;
  agentId?: string;
  image?: string;
  parentImage?: string;
  srcIp?: string;
  dstIp?: string;
  userName?: string;
  /** Days from the database's present; 30 by default. */
  days?: number;
  /**
   * A creation and an expiry the guard would not take, as SQL expressions (`now() - interval
   * '10 days'`): the row is written with the session's triggers off, and no history row.
   */
  backdated?: { createdAt: string; expiresAt: string };
}

/** A suppression of `orgId`'s `ruleId`, as the api inserts one; returns its id. */
export async function insertSuppression(config: Config, s: SuppressionFixture): Promise<string> {
  const id = s.suppressionId ?? globalThis.crypto.randomUUID();
  const client = new pg.Client({ connectionString: config.INGEST_PG_URL });
  await client.connect();
  try {
    const values = [
      id,
      s.orgId,
      s.ruleId,
      s.agentId ?? null,
      s.image ?? null,
      s.parentImage ?? null,
      s.srcIp ?? null,
      s.dstIp ?? null,
      s.userName ?? null,
    ];
    if (s.backdated === undefined) {
      await client.query(
        `INSERT INTO alert_suppressions
           (suppression_id, org_id, rule_id, agent_id, image, parent_image, src_ip, dst_ip,
            user_name, reason, created_by, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7::cidr, $8::cidr, $9, 'a test suppression',
                 gen_random_uuid(), now() + make_interval(days => $10))`,
        [...values, s.days ?? 30],
      );
    } else {
      await client.query("SET session_replication_role = replica");
      await client.query(
        `INSERT INTO alert_suppressions
           (suppression_id, org_id, rule_id, agent_id, image, parent_image, src_ip, dst_ip,
            user_name, reason, created_at, created_by, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7::cidr, $8::cidr, $9, 'a test suppression',
                 ${s.backdated.createdAt}, gen_random_uuid(), ${s.backdated.expiresAt})`,
        values,
      );
    }
  } finally {
    await client.end();
  }
  return id;
}

/** Revoke a suppression as the api does: the database sets its time. */
export async function revokeSuppression(config: Config, suppressionId: string): Promise<void> {
  const pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
  try {
    await pool.query(
      `UPDATE alert_suppressions SET revoked_at = now(), revoked_by = gen_random_uuid()
        WHERE suppression_id = $1`,
      [suppressionId],
    );
  } finally {
    await pool.end();
  }
}

/** Set a rule's state in an org, as the api writes it. */
export async function setRuleState(
  config: Config,
  orgId: string,
  ruleId: string,
  enabled: boolean,
): Promise<void> {
  const pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
  try {
    await pool.query(
      `INSERT INTO rule_states (org_id, rule_id, enabled, reason, changed_by)
       VALUES ($1, $2, $3, 'a test state', gen_random_uuid())
       ON CONFLICT (org_id, rule_id) DO UPDATE SET enabled = excluded.enabled`,
      [orgId, ruleId, enabled],
    );
  } finally {
    await pool.end();
  }
}

export interface AlertControlsRow {
  alert_id: string;
  agent_id: string;
  rule_id: string;
  source_events: string[];
  suppression_id: string | null;
  match_fields: Record<string, string> | null;
}

/** The org's alerts with the controls' columns, oldest first. */
export async function alertControls(config: Config, orgId: string): Promise<AlertControlsRow[]> {
  const pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
  try {
    const r = await pool.query<AlertControlsRow>(
      `SELECT alert_id, agent_id, rule_id, source_events, suppression_id, match_fields
         FROM alerts WHERE org_id = $1 ORDER BY created_at, alert_id`,
      [orgId],
    );
    return r.rows;
  } finally {
    await pool.end();
  }
}
