import { createHash } from "node:crypto";
import { type ClickHouseClient, createClient } from "@clickhouse/client";
import pg from "pg";
import type { Config } from "../../src/config.js";
import type { DetectCursor } from "../../src/detect/types.js";

/**
 * How far before ClickHouse's present the insert helpers stamp `arrived_at` (debt
 * #41). The detection tests read with a settle margin of 0 (helpers/detect.ts), on
 * ClickHouse's clock (SPEC-018 §Operational §2). On Docker Desktop that clock steps
 * back now and then: on 2026-10-14 its offset to the host fell by at least 2351 ms
 * between two samples 108 ms apart. Rows ClickHouse stamped just before such a step
 * lie in its future, and a margin-0 read misses them. Rows stamped this far back
 * are read through any step shorter than it.
 */
export const TEST_ARRIVAL_LEAD_MS = 30_000;

/** The last `arrived_at` this file's helpers stamped, in epoch milliseconds. */
let lastArrivalMs = 0;

/**
 * The `arrived_at` the helpers stamp, in epoch milliseconds: ClickHouse's present
 * less the lead, and after the last one stamped, so that the rows of successive
 * calls arrive in order even when ClickHouse's clock steps back between them.
 */
export function nextArrivalMs(clickHouseNowMs: number, lastMs: number): number {
  return Math.max(clickHouseNowMs - TEST_ARRIVAL_LEAD_MS, lastMs + 1);
}

/**
 * ClickHouse's present, `now64(3, 'UTC')`, as a DateTime64(3) literal: the arrival
 * of a row a test places "just now", as the route's rows get (SPEC-018 §Data
 * contracts). A test that reads with the production margin uses it to see that
 * margin waited out.
 */
export async function clickHousePresent(config: Config): Promise<string> {
  const ch = createClient({
    url: config.INGEST_CH_URL,
    username: config.INGEST_CH_USER,
    password: config.INGEST_CH_PASSWORD,
    database: config.INGEST_CH_DB,
  });
  try {
    const rs = await ch.query({
      query: "SELECT toString(now64(3, 'UTC')) AS t",
      format: "JSONEachRow",
    });
    const [row] = await rs.json<{ t: string }>();
    if (row === undefined) throw new Error("ClickHouse returned no now64(3)");
    return row.t;
  } finally {
    await ch.close();
  }
}

/** Stamp one `arrived_at` for the rows of one insert, as a DateTime64(3) literal in UTC. */
async function stampArrival(ch: ClickHouseClient): Promise<string> {
  const rs = await ch.query({
    query: "SELECT toUnixTimestamp64Milli(now64(3, 'UTC')) AS now_ms",
    format: "JSONEachRow",
  });
  const [row] = await rs.json<{ now_ms: string | number }>();
  if (row === undefined) throw new Error("ClickHouse returned no now64(3)");
  lastArrivalMs = nextArrivalMs(Number(row.now_ms), lastArrivalMs);
  return new Date(lastArrivalMs).toISOString().replace("T", " ").replace("Z", "");
}

/**
 * Insert an enrollment_tokens row directly (the server's CLI does this in production; tests
 * insert directly to control expiry and uses). Returns the opaque token. The row holds its
 * SHA-256 alone (SPEC-025 §Data contracts §1), and its expiry is computed by the database,
 * `expiresInMs` after its `now()`: negative ⇒ an already-expired token (AC-007).
 */
export async function issueToken(
  config: Config,
  opts: { expiresInMs?: number; maxUses?: number; orgId?: string; scope?: string } = {},
): Promise<string> {
  return (await issueTokenRow(config, opts)).token;
}

/** The SHA-256 of a token's text, its base64url characters as ASCII (SPEC-025). */
export function tokenSha256(token: string): Buffer {
  return createHash("sha256").update(token, "ascii").digest();
}

/** As `issueToken`, also returning the row's `token_id`. */
export async function issueTokenRow(
  config: Config,
  opts: { expiresInMs?: number; maxUses?: number; orgId?: string; scope?: string } = {},
): Promise<{ token: string; tokenId: string }> {
  const token = Buffer.from(globalThis.crypto.getRandomValues(new Uint8Array(32))).toString(
    "base64url",
  );
  const pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
  try {
    const r = await pool.query<{ token_id: string }>(
      `INSERT INTO enrollment_tokens (token_id, token_sha256, org_id, scope, max_uses, expires_at)
       VALUES (gen_random_uuid(), $1, $2, $3, $4, now() + make_interval(secs => $5::float8 / 1000))
       RETURNING token_id`,
      [
        tokenSha256(token),
        opts.orgId ?? "default",
        opts.scope ?? "enroll",
        opts.maxUses ?? 1,
        opts.expiresInMs ?? 15 * 60 * 1000,
      ],
    );
    return { token, tokenId: r.rows[0]?.token_id as string };
  } finally {
    await pool.end();
  }
}

export interface AgentRow {
  agent_id: string;
  pubkey: Buffer;
  enrolled_at: Date;
  last_seen: Date | null;
}

export async function getAgent(config: Config, agentId: string): Promise<AgentRow | null> {
  const pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
  try {
    const r = await pool.query<AgentRow>(
      "SELECT agent_id, pubkey, enrolled_at, last_seen FROM agents WHERE agent_id = $1",
      [agentId],
    );
    return r.rows[0] ?? null;
  } finally {
    await pool.end();
  }
}

export interface HeartbeatRow {
  sequence_number: string;
  status: string;
  arrived_at: string;
}

export async function getHeartbeats(config: Config, agentId: string): Promise<HeartbeatRow[]> {
  const ch = createClient({
    url: config.INGEST_CH_URL,
    username: config.INGEST_CH_USER,
    password: config.INGEST_CH_PASSWORD,
    database: config.INGEST_CH_DB,
  });
  try {
    const rs = await ch.query({
      query:
        "SELECT toString(sequence_number) AS sequence_number, status, toString(arrived_at) AS arrived_at FROM heartbeats WHERE agent_id = toUUID({id:String}) ORDER BY arrived_at",
      query_params: { id: agentId },
      format: "JSONEachRow",
    });
    return (await rs.json()) as HeartbeatRow[];
  } finally {
    await ch.close();
  }
}

// SPEC-005 additions — getCgesEvents helper + CgesEventRow interface.
// Queries the cges_events ClickHouse table for the Process Activity rows
// belonging to a given agent_id, ordered by capture timestamp ascending, with
// FINAL: the agent delivers at least once, and FINAL collapses a resent event
// (SPEC-017 §Data contracts) as the detection read-model does. It selects
// class_uid = 1007: the table also holds Network Activity rows, whose
// activity_id means something else (SPEC-019 §Operational §8, ADR-0018 §9).

export interface CgesEventRow {
  agent_id: string;
  class_uid: number;
  activity_id: number;
  process_pid: number;
  process_uid: string;
  process_name: string;
  process_created_time: string | null;
  process_exit_code: number | null;
  image_file_name: string;
  time: string;
}

export async function getCgesEvents(config: Config, agentId: string): Promise<CgesEventRow[]> {
  const ch = createClient({
    url: config.INGEST_CH_URL,
    username: config.INGEST_CH_USER,
    password: config.INGEST_CH_PASSWORD,
    database: config.INGEST_CH_DB,
  });
  try {
    const result = await ch.query({
      query: `
        SELECT
          agent_id,
          class_uid,
          activity_id,
          process_pid,
          process_uid,
          process_name,
          process_created_time,
          process_exit_code,
          image_file_name,
          time
        FROM cges_events FINAL
        WHERE agent_id = {agent_id:String} AND class_uid = 1007
        ORDER BY time ASC
      `,
      query_params: { agent_id: agentId },
      format: "JSONEachRow",
    });
    return await result.json<CgesEventRow>();
  } finally {
    await ch.close();
  }
}

// SPEC-019 additions — Network Activity (class 4001) rows: read an agent's, and
// insert synthetic ones in the shape the ingest route writes (§Data contracts).

export interface NetworkEventRow {
  event_id: string;
  agent_id: string;
  activity_id: number;
  process_pid: number;
  process_uid: string;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  net_protocol: string;
  net_direction: string;
  time: string;
}

/** An agent's Network Activity rows, with FINAL, by capture time ascending. */
export async function getNetworkEvents(
  config: Config,
  agentId: string,
): Promise<NetworkEventRow[]> {
  const ch = createClient({
    url: config.INGEST_CH_URL,
    username: config.INGEST_CH_USER,
    password: config.INGEST_CH_PASSWORD,
    database: config.INGEST_CH_DB,
  });
  try {
    const rs = await ch.query({
      query: `
        SELECT toString(event_id) AS event_id, toString(agent_id) AS agent_id, activity_id,
               process_pid, process_uid, src_ip, src_port, dst_ip, dst_port, net_protocol,
               net_direction, toString(time) AS time
        FROM cges_events FINAL
        WHERE agent_id = {agent_id:String} AND class_uid = 4001
        ORDER BY time ASC
      `,
      query_params: { agent_id: agentId },
      format: "JSONEachRow",
    });
    return await rs.json<NetworkEventRow>();
  } finally {
    await ch.close();
  }
}

export interface InsertNetworkEventRow {
  agentId: string;
  eventId: string;
  processPid: number;
  processUid?: string;
  srcIp: string;
  srcPort: number;
  dstIp: string;
  dstPort: number;
  direction: "outbound" | "inbound";
  /** ClickHouse DateTime64(9) literal, e.g. "2026-05-31 10:00:00.000000000". */
  time: string;
  orgId?: string;
}

/**
 * Insert Network Activity rows in ONE ClickHouse INSERT, in the shape the route
 * writes them, with the arrival `stampArrival` gives (debt #41).
 */
export async function insertNetworkEvents(
  config: Config,
  rows: InsertNetworkEventRow[],
): Promise<void> {
  await insertCgesRows(config, rows.map(networkRow));
}

/** A Network Activity row in the shape the route writes it (SPEC-019 §Data contracts). */
export function networkRow(ev: InsertNetworkEventRow): Record<string, unknown> {
  return {
    agent_id: ev.agentId,
    org_id: ev.orgId ?? "default",
    event_id: ev.eventId,
    class_uid: 4001,
    activity_id: 1,
    process_pid: ev.processPid,
    process_uid: ev.processUid ?? "",
    process_name: "",
    src_ip: ev.srcIp,
    src_port: ev.srcPort,
    dst_ip: ev.dstIp,
    dst_port: ev.dstPort,
    net_protocol: "tcp",
    net_direction: ev.direction,
    time: ev.time,
  };
}

/**
 * Insert raw `cges_events` rows, column by column, in ONE ClickHouse INSERT: the rows
 * of any class together, as one route INSERT writes them (SPEC-030 §Data contracts
 * §9). A row without `arrived_at` gets the one arrival `stampArrival` gives the call
 * (debt #41); a row with one is the test's to place.
 */
export async function insertCgesRows(
  config: Config,
  rows: Array<Record<string, unknown>>,
): Promise<void> {
  const ch = createClient({
    url: config.INGEST_CH_URL,
    username: config.INGEST_CH_USER,
    password: config.INGEST_CH_PASSWORD,
    database: config.INGEST_CH_DB,
  });
  try {
    const arrivedAt = rows.some((row) => row.arrived_at === undefined)
      ? await stampArrival(ch)
      : undefined;
    await ch.insert({
      table: "cges_events",
      values: rows.map((row) => ({ ...row, arrived_at: row.arrived_at ?? arrivedAt })),
      format: "JSONEachRow",
    });
  } finally {
    await ch.close();
  }
}

/** A stored Authentication (3002) row, as getLogonEvents reads it (SPEC-020). */
export interface LogonEventRow {
  event_id: string;
  agent_id: string;
  user_uid: string;
  user_name: string;
  user_domain: string;
  logon_type_id: number;
  status_id: number;
  status_code: string;
  status_detail: string;
  auth_protocol: string;
  auth_protocol_id: number;
  src_ip: string;
  src_hostname: string;
  elevated_token: boolean | null;
  time: string;
}

/** An agent's Authentication rows, with FINAL, by capture time ascending. */
export async function getLogonEvents(config: Config, agentId: string): Promise<LogonEventRow[]> {
  const ch = createClient({
    url: config.INGEST_CH_URL,
    username: config.INGEST_CH_USER,
    password: config.INGEST_CH_PASSWORD,
    database: config.INGEST_CH_DB,
  });
  try {
    const rs = await ch.query({
      query: `
        SELECT toString(event_id) AS event_id, toString(agent_id) AS agent_id, user_uid,
               user_name, user_domain, logon_type_id, status_id, status_code, status_detail,
               auth_protocol, auth_protocol_id, src_ip, src_hostname, elevated_token,
               toString(time) AS time
        FROM cges_events FINAL
        WHERE agent_id = {agent_id:String} AND class_uid = 3002
        ORDER BY time ASC
      `,
      query_params: { agent_id: agentId },
      format: "JSONEachRow",
    });
    return await rs.json<LogonEventRow>();
  } finally {
    await ch.close();
  }
}

/**
 * A synthetic Authentication row to insert (SPEC-020 auth_ac_004). The optional
 * columns keep the defaults below when left out: no address, no host name, no codes,
 * the domain `-` and the package `Negotiate`.
 */
export interface InsertLogonEventRow {
  agentId: string;
  orgId?: string;
  eventId: string;
  userUid: string;
  userName: string;
  userDomain?: string;
  statusId: 1 | 2;
  logonTypeId: number;
  statusCode?: string;
  statusDetail?: string;
  srcIp?: string;
  srcHostname?: string;
  authProtocol?: string;
  time: string;
}

/** A package's OCSF code as the agent maps it (SPEC-020 §Operational §4). */
function authProtocolId(authProtocol: string): number {
  const name = authProtocol.toLowerCase();
  if (name === "ntlm") return 1;
  if (name === "kerberos") return 2;
  return name === "-" ? 0 : 99;
}

/** Insert Authentication rows directly into cges_events (bypassing the route). */
export async function insertLogonEvents(
  config: Config,
  rows: InsertLogonEventRow[],
): Promise<void> {
  await insertCgesRows(config, rows.map(logonRow));
}

/** An Authentication row in the shape the route writes it (SPEC-020 §Data contracts). */
export function logonRow(ev: InsertLogonEventRow): Record<string, unknown> {
  const authProtocol = ev.authProtocol ?? "Negotiate";
  return {
    agent_id: ev.agentId,
    org_id: ev.orgId ?? "default",
    event_id: ev.eventId,
    class_uid: 3002,
    activity_id: 1,
    process_pid: 0,
    process_uid: "",
    process_name: "",
    src_ip: ev.srcIp ?? "",
    user_uid: ev.userUid,
    user_name: ev.userName,
    user_domain: ev.userDomain ?? "-",
    logon_type_id: ev.logonTypeId,
    status_id: ev.statusId,
    status_code: ev.statusCode ?? "",
    status_detail: ev.statusDetail ?? "",
    auth_protocol: authProtocol,
    auth_protocol_id: authProtocolId(authProtocol),
    src_hostname: ev.srcHostname ?? "",
    time: ev.time,
  };
}

// SPEC-006 additions — synthetic cges_events insert + alerts/watermark helpers
// for the Detection MVP harness. cges_events, alerts and detect_watermark are
// created by the migrations that run in startBackends; getAlerts/setAlertStatus/
// getWatermark (getCursor since SPEC-018) query those real tables.

export interface InsertCgesEventRow {
  agentId: string;
  eventId: string;
  activityId: number;
  processPid: number;
  processName: string;
  imageFileName: string;
  /** ClickHouse DateTime64(9) literal, e.g. "2026-05-31 10:00:00.000000000". */
  time: string;
  classUid?: number;
  processUid?: string;
  processParentPid?: number | null;
  orgId?: string;
  /**
   * ClickHouse DateTime64(3) literal for `arrived_at`. Omitted ⇒ the helper stamps
   * one value for the call's rows, as the ingest route's single INSERT shares one:
   * ClickHouse's present less TEST_ARRIVAL_LEAD_MS, after the last it stamped.
   */
  arrivedAt?: string;
}

export async function insertCgesEvent(config: Config, ev: InsertCgesEventRow): Promise<void> {
  await insertCgesEvents(config, [ev]);
}

/**
 * Insert `rows` in ONE ClickHouse INSERT: rows that leave `arrivedAt` unset share
 * one `arrived_at`, as the rows of one route INSERT do (SPEC-018 §Context 6),
 * stamped by `stampArrival` (debt #41).
 */
export async function insertCgesEvents(config: Config, rows: InsertCgesEventRow[]): Promise<void> {
  const ch = createClient({
    url: config.INGEST_CH_URL,
    username: config.INGEST_CH_USER,
    password: config.INGEST_CH_PASSWORD,
    database: config.INGEST_CH_DB,
  });
  try {
    // A row that brings its own `arrived_at` is the test's to place, even in the future.
    const arrivedAt = rows.some((ev) => ev.arrivedAt === undefined)
      ? await stampArrival(ch)
      : undefined;
    await ch.insert({
      table: "cges_events",
      values: rows.map((ev) => ({
        agent_id: ev.agentId,
        org_id: ev.orgId ?? "default",
        event_id: ev.eventId,
        class_uid: ev.classUid ?? 1007,
        activity_id: ev.activityId,
        process_pid: ev.processPid,
        process_uid: ev.processUid ?? "",
        process_name: ev.processName,
        process_parent_pid: ev.processParentPid ?? null,
        image_file_name: ev.imageFileName,
        time: ev.time,
        arrived_at: ev.arrivedAt ?? arrivedAt,
      })),
      format: "JSONEachRow",
    });
  } finally {
    await ch.close();
  }
}

export interface AlertRow {
  alert_id: string;
  rule_id: string | null;
  cg_detection_source: string;
  final_score: number;
  status: string;
  dedup_key: string;
  source_events: string[];
  cg_mitre: { tactics: string[]; techniques: string[] } | null;
  /** The source event's `time`, at whole seconds (alerts.ts `to_timestamp`). */
  event_time: Date;
}

export async function getAlerts(
  config: Config,
  opts: { agentId?: string; dedupKey?: string } = {},
): Promise<AlertRow[]> {
  const pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
  try {
    const clauses: string[] = [];
    const params: unknown[] = [];
    if (opts.agentId !== undefined) {
      params.push(opts.agentId);
      clauses.push(`agent_id = $${params.length}`);
    }
    if (opts.dedupKey !== undefined) {
      params.push(opts.dedupKey);
      clauses.push(`dedup_key = $${params.length}`);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
    const r = await pool.query<AlertRow>(
      `SELECT alert_id, rule_id, cg_detection_source, final_score::float8 AS final_score,
              status, dedup_key, source_events, cg_mitre, event_time
       FROM alerts ${where}
       ORDER BY created_at`,
      params,
    );
    return r.rows;
  } finally {
    await pool.end();
  }
}

export async function setAlertStatus(
  config: Config,
  alertId: string,
  status: string,
): Promise<void> {
  const pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
  try {
    await pool.query("UPDATE alerts SET status = $2, updated_at = now() WHERE alert_id = $1", [
      alertId,
      status,
    ]);
  } finally {
    await pool.end();
  }
}

/** The org's stored detection cursor (SPEC-018 §Data contracts); null when it has no row yet. */
export async function getCursor(config: Config, orgId: string): Promise<DetectCursor | null> {
  const pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
  try {
    const r = await pool.query<{ last_arrived_at: string; last_event_id: string }>(
      "SELECT last_arrived_at, last_event_id FROM detect_watermark WHERE org_id = $1",
      [orgId],
    );
    const row = r.rows[0];
    return row === undefined
      ? null
      : { arrivedAt: row.last_arrived_at, eventId: row.last_event_id };
  } finally {
    await pool.end();
  }
}

/**
 * The org's last Process Activity row in arrival order, as ClickHouse orders it
 * (SPEC-018 §Operational §1): where a cycle that read everything leaves the cursor.
 */
export async function lastArrivedRow(config: Config, orgId: string): Promise<DetectCursor | null> {
  const ch = createClient({
    url: config.INGEST_CH_URL,
    username: config.INGEST_CH_USER,
    password: config.INGEST_CH_PASSWORD,
    database: config.INGEST_CH_DB,
  });
  try {
    const rs = await ch.query({
      query: `
        SELECT arrived_at, event_id
        FROM cges_events
        WHERE org_id = {org:String} AND class_uid = 1007
        ORDER BY arrived_at DESC, event_id DESC
        LIMIT 1
      `,
      query_params: { org: orgId },
      format: "JSONEachRow",
    });
    const row = (await rs.json<{ arrived_at: string; event_id: string }>())[0];
    return row === undefined ? null : { arrivedAt: row.arrived_at, eventId: row.event_id };
  } finally {
    await ch.close();
  }
}

// Enroll a dummy agent so an alert referencing it satisfies the
// alerts.agent_id -> agents foreign key (ADR-0012 §6 — every alert belongs to an
// enrolled agent). The synthetic detection tests fabricate cges_events directly
// (cges_events has no FK to agents), so they must enroll the agent the events
// belong to BEFORE runDetectionCycle inserts an alert. Idempotent.
export async function enrollTestAgent(
  config: Config,
  agentId: string,
  orgId = "default",
): Promise<void> {
  const pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
  try {
    await pool.query(
      `INSERT INTO agents (agent_id, org_id, pubkey, cert_pem, expires_at)
       VALUES ($1, $2, $3, $4, now() + interval '1 day')
       ON CONFLICT (agent_id) DO NOTHING`,
      [agentId, orgId, Buffer.from([0]), "test-cert"],
    );
  } finally {
    await pool.end();
  }
}

// SPEC-007 additions — incidents read/triage helpers for the incident-grouping
// harness. The incidents table lands in migration 0005 (runs in startBackends), so
// these query a real table.

export interface IncidentRow {
  incident_id: string;
  org_id: string;
  agent_id: string;
  title: string;
  status: string;
  // SPEC-011 — the incident's aggregated OCSF severity (MAX over member alerts).
  severity_id: number;
  assigned_to: string | null;
  cg_mitre: { tactics: string[]; techniques: string[] } | null;
  alert_ids: string[];
  grouping_key: string;
  updated_at: Date;
}

export async function getIncidents(
  config: Config,
  opts: { agentId?: string; orgId?: string } = {},
): Promise<IncidentRow[]> {
  const pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
  try {
    const clauses: string[] = [];
    const params: unknown[] = [];
    if (opts.agentId !== undefined) {
      params.push(opts.agentId);
      clauses.push(`agent_id = $${params.length}`);
    }
    if (opts.orgId !== undefined) {
      params.push(opts.orgId);
      clauses.push(`org_id = $${params.length}`);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
    const r = await pool.query<IncidentRow>(
      `SELECT incident_id, org_id, agent_id, title, status, severity_id, assigned_to, cg_mitre, alert_ids, grouping_key,
              updated_at
       FROM incidents ${where}
       ORDER BY created_at`,
      params,
    );
    return r.rows;
  } finally {
    await pool.end();
  }
}

/** Simulate an analyst moving an incident's triage state (status / assignment). */
export async function setIncidentTriage(
  config: Config,
  incidentId: string,
  triage: { status?: string; assignedTo?: string },
): Promise<void> {
  const pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
  try {
    await pool.query(
      `UPDATE incidents
       SET status = COALESCE($2, status), assigned_to = COALESCE($3, assigned_to), updated_at = now()
       WHERE incident_id = $1`,
      [incidentId, triage.status ?? null, triage.assignedTo ?? null],
    );
  } finally {
    await pool.end();
  }
}
