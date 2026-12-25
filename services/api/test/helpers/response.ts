import type { FastifyInstance } from "fastify";
import pg from "pg";
import type { Config } from "../../src/config.js";
import { runMigrations } from "../../src/db/migrate.js";
import { freshCode, insertUserDirect, seedSession } from "./db.js";
import { insertCgesEvent } from "./events-schema.js";

// SPEC-037 — the response channel's fixtures for the api's tests.

/** A database of a test's own in the suite's Postgres, at the api's latest schema. */
export async function throwawayDatabase(
  config: Config,
  name: string,
): Promise<{ url: string; drop: () => Promise<void> }> {
  const admin = async (statement: string) => {
    const client = new pg.Client({ connectionString: config.API_PG_URL });
    await client.connect();
    try {
      await client.query(statement);
    } finally {
      await client.end();
    }
  };
  const drop = () => admin(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
  await drop();
  await admin(`CREATE DATABASE ${name}`);
  const url = new URL(config.API_PG_URL);
  url.pathname = `/${name}`;
  await runMigrations({ API_PG_URL: url.toString() });
  return { url: url.toString(), drop };
}

export interface ChannelAgent {
  orgId: string;
  hostname?: string;
  /** The pin it reports; `null` for none. Absent, the agent never had the channel. */
  keyId?: string | null;
  /** The last sequence it accepted; 0 by default. */
  sequence?: number;
  isolation?: string;
  isolationSince?: string | null;
  revoked?: boolean;
}

/** An agent of `orgId` whose response columns are as ingest writes them (migration 0015). */
export async function seedAgent(pool: pg.Pool, a: ChannelAgent): Promise<string> {
  const id = globalThis.crypto.randomUUID();
  const channel = a.keyId !== undefined;
  await pool.query(
    `INSERT INTO ingest.agents
            (agent_id, org_id, pubkey, cert_pem, expires_at, hostname, revoked_at,
             revocation_reason, command_key_id, command_sequence, isolation, isolation_since, command_state_at)
     VALUES ($1, $2, '\\x00', 'c', now() + interval '90 days', $3,
             CASE WHEN $4 THEN now() END, CASE WHEN $4 THEN 'a test''s' END, $5, $6, $7, $8,
             CASE WHEN $9 THEN now() END)`,
    [
      id,
      a.orgId,
      a.hostname ?? `host-${id.slice(0, 8)}`,
      a.revoked ?? false,
      a.keyId ?? null,
      channel ? (a.sequence ?? 0) : null,
      channel ? (a.isolation ?? "none") : null,
      a.isolationSince ?? null,
      channel,
    ],
  );
  return id;
}

/** A signed-in user with a confirmed factor. */
export interface Principal {
  userId: string;
  email: string;
  orgId: string;
  token: string;
}

let principals = 0;

export async function signedIn(
  config: Config,
  orgId: string,
  role: "admin" | "analyst" | "viewer" = "analyst",
): Promise<Principal> {
  principals += 1;
  const email = `${role}-${principals}-${globalThis.crypto.randomUUID().slice(0, 8)}@response.test`;
  const userId = await insertUserDirect(config, { email, role, orgId });
  const token = `tok-response-${globalThis.crypto.randomUUID()}`;
  await seedSession(config, { token, userId, role, orgId });
  return { userId, email, orgId, token };
}

/** A request as `who`, with the session's CSRF token on a POST. */
export function request(
  app: FastifyInstance,
  who: Principal,
  method: "GET" | "POST",
  url: string,
  payload?: Record<string, unknown>,
) {
  return app.inject({
    method,
    url,
    cookies: { cgsess: who.token },
    ...(method === "POST"
      ? { headers: { "x-csrf-token": `csrf-${who.token}` }, payload: payload ?? {} }
      : {}),
  });
}

/** An order as `who`, with a code of theirs that no act used. */
export async function submit(
  config: Config,
  app: FastifyInstance,
  who: Principal,
  act: "isolate" | "release" | "kill",
  body: Record<string, unknown>,
) {
  return request(app, who, "POST", `/v1/response/${act}`, {
    reason: "a test's order",
    totp_code: await freshCode(config, who.userId),
    ...body,
  });
}

/** §Data contracts §7's order object. */
export interface OrderObject {
  command_id: string;
  agent_id: string;
  hostname: string | null;
  action: string;
  target: { event_id: string; pid: number; image_path: string } | null;
  reason: string;
  ordered_by_email: string | null;
  issued_at: string;
  expires_at: string;
  first_sent_at: string | null;
  outcome: string | null;
  outcome_detail: string | null;
  outcome_step: string | null;
  outcome_at: string | null;
  recorded_at: string | null;
  state: string;
}

/** The answer of an isolation or a release. */
export interface Submission {
  items: { agent_id: string; order: OrderObject | null; refused: string | null }[];
}

export interface StoredOrder {
  command_id: string;
  org_id: string;
  agent_id: string;
  sequence: string;
  action: string;
  event_id: string | null;
  command: Record<string, unknown>;
  reason: string;
  ordered_by: string;
  issued_at: Date;
  expires_at: Date;
}

/** The orders of `agentId` as stored, by sequence. */
export async function ordersOf(pool: pg.Pool, agentId: string): Promise<StoredOrder[]> {
  const r = await pool.query<StoredOrder>(
    `SELECT command_id, org_id, agent_id, sequence, action, event_id, command, reason, ordered_by,
            issued_at, expires_at
       FROM ingest.response_orders WHERE agent_id = $1 ORDER BY sequence`,
    [agentId],
  );
  return r.rows;
}

/** A row's order columns, an SQL expression each, over an `isolate` ordered now. */
export interface OrderSeed {
  orgId: string;
  agentId: string;
  sequence: number;
  action?: "isolate" | "release" | "kill";
  orderedBy?: string;
  createdAt?: string;
  expiresAt?: string;
  firstSentAt?: string;
  outcome?: string;
  detail?: string;
  step?: string;
}

/**
 * An order's row as ingest's tables would hold it after a time no test waits for, written with the
 * session's triggers off, since the guard takes only an order issued now; its command is no signed
 * one. Its times are SQL expressions; its report's, when it has one, are the present. Its id.
 */
export async function seedOrder(config: Config, o: OrderSeed): Promise<string> {
  const id = globalThis.crypto.randomUUID();
  const kill = o.action === "kill";
  const client = new pg.Client({ connectionString: config.API_PG_URL });
  await client.connect();
  try {
    await client.query("SET session_replication_role = replica");
    await client.query(
      `INSERT INTO ingest.response_orders
              (command_id, org_id, agent_id, sequence, action, event_id, command, reason, ordered_by,
               issued_at, expires_at, created_at, created_by_role, first_sent_at, outcome,
               outcome_detail, outcome_step, outcome_at, recorded_at)
       SELECT $1, $2, $3, $4, $5, $6, $7, 'a seeded order', $8,
              ${o.createdAt ?? "now()"}, ${o.expiresAt ?? "now() + interval '15 minutes'"},
              ${o.createdAt ?? "now()"}, 'cg_api', ${o.firstSentAt ?? "NULL"}, $9, $10, $11,
              CASE WHEN $9::text IS NOT NULL THEN now() END,
              CASE WHEN $9::text IS NOT NULL THEN now() END`,
      [
        id,
        o.orgId,
        o.agentId,
        o.sequence,
        o.action ?? "isolate",
        kill ? globalThis.crypto.randomUUID() : null,
        JSON.stringify({
          params: kill ? { pid: 77, created_time: "1", image_path: "C:\\Probe\\seeded.exe" } : {},
        }),
        o.orderedBy ?? globalThis.crypto.randomUUID(),
        o.outcome ?? null,
        o.detail ?? null,
        o.step ?? null,
      ],
    );
  } finally {
    await client.end();
  }
  return id;
}

/** A process's start whose kernel creation time is not a number JavaScript holds exactly. */
export const KERNEL_TIME = "1798192800123456789";

/** Unix nanoseconds as ClickHouse's DateTime64(9) literal. */
function chNanos(nanos: string): string {
  const at = nanos.length - 9;
  const seconds = new Date(Number(nanos.slice(0, at)) * 1000).toISOString();
  return `${seconds.slice(0, 19).replace("T", " ")}.${nanos.slice(at)}`;
}

export interface LaunchSeed {
  orgId: string;
  agentId: string;
  eventId?: string;
  pid?: number;
  image?: string;
  /** Unix nanoseconds; `null` for an agent that did not send it. */
  kernelTime?: string | null;
  activityId?: number;
  classUid?: number;
  time?: string;
}

/** A process's start in ClickHouse, as ingest stores one; its event's id. */
export async function seedLaunch(config: Config, e: LaunchSeed): Promise<string> {
  const eventId = e.eventId ?? globalThis.crypto.randomUUID();
  const nanos = e.kernelTime === undefined ? KERNEL_TIME : e.kernelTime;
  await insertCgesEvent(config, {
    agentId: e.agentId,
    orgId: e.orgId,
    eventId,
    time: e.time ?? "2026-12-25 10:00:00.200000000",
    classUid: e.classUid ?? 1007,
    activityId: e.activityId ?? 1,
    processPid: e.pid ?? 4312,
    imageFileName: e.image ?? "C:\\Probe\\probe.exe",
    columns: { process_kernel_created_time: nanos === null ? null : chNanos(nanos) },
  });
  return eventId;
}
