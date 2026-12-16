import { createClient } from "@clickhouse/client";
import pg from "pg";
import type { Config } from "../../src/config.js";

// SPEC-031 — the detection controls' fixtures for the api's tests: catalog rows, suppressions and
// alerts written as ingest writes them, and a logon event in ClickHouse. They write as the
// suite's superuser; a suppression whose times the guard would not take (created in the past) is
// written with the session's triggers off.

/** A catalog row, as ingest's start writes one; left as it is when the catalog holds it. */
export async function ensureCatalogRule(
  config: Config,
  rule: { ruleId: string; classUid?: number; loaded?: boolean; title?: string },
): Promise<void> {
  const pool = new pg.Pool({ connectionString: config.API_PG_URL });
  try {
    const classUid = rule.classUid ?? 1007;
    await pool.query(
      `INSERT INTO ingest.detection_rules
         (rule_id, title, level, category, severity_id, class_uid, cg_mitre, loaded)
       VALUES ($1, $2, 'high', $3, 4, $4,
               '{"tactics":["execution"],"techniques":["T1059.001"]}', $5)
       ON CONFLICT (rule_id) DO NOTHING`,
      [
        rule.ruleId,
        rule.title ?? `Title of ${rule.ruleId}`,
        classUid === 3002
          ? "authentication"
          : classUid === 4001
            ? "network_connection"
            : "process_creation",
        classUid,
        rule.loaded ?? true,
      ],
    );
  } finally {
    await pool.end();
  }
}

export interface SuppressionSeed {
  orgId: string;
  ruleId: string;
  suppressionId?: string;
  createdBy?: string;
  agentId?: string;
  image?: string;
  userName?: string;
  srcIp?: string;
  reason?: string;
  /** Days after the database's present; 30 by default. */
  days?: number;
  /** A creation and an expiry the guard would not take, as SQL expressions. */
  backdated?: { createdAt: string; expiresAt: string };
  /** Revoked by this user, at the database's time. */
  revokedBy?: string;
}

/** A suppression of `orgId`; returns its id. */
export async function insertSuppressionRow(config: Config, s: SuppressionSeed): Promise<string> {
  const id = s.suppressionId ?? globalThis.crypto.randomUUID();
  const client = new pg.Client({ connectionString: config.API_PG_URL });
  await client.connect();
  try {
    const values = [
      id,
      s.orgId,
      s.ruleId,
      s.agentId ?? null,
      s.image ?? null,
      s.userName ?? null,
      s.srcIp ?? null,
      s.reason ?? "a seeded suppression",
      s.createdBy ?? globalThis.crypto.randomUUID(),
    ];
    if (s.backdated === undefined) {
      await client.query(
        `INSERT INTO ingest.alert_suppressions
           (suppression_id, org_id, rule_id, agent_id, image, user_name, src_ip, reason,
            created_by, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7::cidr, $8, $9, now() + make_interval(days => $10))`,
        [...values, s.days ?? 30],
      );
    } else {
      await client.query("SET session_replication_role = replica");
      await client.query(
        `INSERT INTO ingest.alert_suppressions
           (suppression_id, org_id, rule_id, agent_id, image, user_name, src_ip, reason,
            created_by, created_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7::cidr, $8, $9, ${s.backdated.createdAt},
                 ${s.backdated.expiresAt})`,
        values,
      );
      await client.query("SET session_replication_role = origin");
    }
    if (s.revokedBy !== undefined) {
      await client.query(
        `UPDATE ingest.alert_suppressions SET revoked_at = now(), revoked_by = $2
          WHERE suppression_id = $1`,
        [id, s.revokedBy],
      );
    }
  } finally {
    await client.end();
  }
  return id;
}

export interface DetectionAlertSeed {
  alertId?: string;
  agentId: string;
  orgId: string;
  ruleId: string;
  suppressionId?: string | null;
  matchFields?: Record<string, string> | null;
  sourceEvents?: string[];
  /** The alert's creation, an SQL expression; `now()` by default. */
  createdAt?: string;
}

/** An alert as ingest's cycle writes one, with its suppression and matched attributes. */
export async function insertDetectionAlert(config: Config, a: DetectionAlertSeed): Promise<string> {
  const id = a.alertId ?? globalThis.crypto.randomUUID();
  const pool = new pg.Pool({ connectionString: config.API_PG_URL });
  try {
    await pool.query(
      `INSERT INTO ingest.alerts
         (alert_id, org_id, agent_id, title, severity_id, cg_detection_source, rule_id,
          source_events, heuristic_score, final_score, cg_mitre, dedup_key, event_time,
          suppression_id, match_fields, created_at)
       VALUES ($1, $2, $3, 'A detection', 4, 'rule', $4, $5::uuid[], 0.9, 0.9,
               '{"tactics":["execution"],"techniques":["T1059.001"]}', $6, now(), $7, $8::jsonb,
               ${a.createdAt ?? "now()"})`,
      [
        id,
        a.orgId,
        a.agentId,
        a.ruleId,
        a.sourceEvents ?? [globalThis.crypto.randomUUID()],
        `${a.agentId}::${a.ruleId}::${id}`,
        a.suppressionId ?? null,
        a.matchFields === undefined
          ? "{}"
          : a.matchFields === null
            ? null
            : JSON.stringify(a.matchFields),
      ],
    );
  } finally {
    await pool.end();
  }
  return id;
}

/** A logon event (class 3002) in the api's ClickHouse, as ingest stores one. */
export async function insertLogonEvent(
  config: Config,
  ev: { orgId: string; agentId: string; eventId: string; userUid: string; userName: string },
): Promise<void> {
  const ch = createClient({
    url: config.API_CH_URL,
    username: config.API_CH_USER,
    password: config.API_CH_PASSWORD,
    database: config.API_CH_DB,
  });
  try {
    await ch.insert({
      table: "cges_events",
      values: [
        {
          agent_id: ev.agentId,
          org_id: ev.orgId,
          event_id: ev.eventId,
          class_uid: 3002,
          activity_id: 1,
          process_pid: 0,
          process_uid: "",
          process_name: "",
          user_uid: ev.userUid,
          user_name: ev.userName,
          user_domain: "CORP",
          logon_type_id: 3,
          status_id: 1,
          src_ip: "10.1.2.3",
          time: "2026-12-15 09:00:00.000000000",
        },
      ],
      format: "JSONEachRow",
    });
  } finally {
    await ch.close();
  }
}

/** Delete a ClickHouse event, as its retention would: the event is no longer kept. */
export async function deleteEvent(config: Config, eventId: string): Promise<void> {
  const ch = createClient({
    url: config.API_CH_URL,
    username: config.API_CH_USER,
    password: config.API_CH_PASSWORD,
    database: config.API_CH_DB,
  });
  try {
    await ch.command({
      query: "ALTER TABLE cges_events DELETE WHERE toString(event_id) = {id:String}",
      query_params: { id: eventId },
      clickhouse_settings: { mutations_sync: "2" },
    });
  } finally {
    await ch.close();
  }
}
