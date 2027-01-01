import { type Server, createServer, request as httpRequest } from "node:http";
import type { AddressInfo } from "node:net";
import { type ClickHouseClient, createClient } from "@clickhouse/client";
import type { FastifyInstance } from "fastify";
import pg from "pg";
import { buildApp } from "../../src/app.js";
import type { Config } from "../../src/config.js";
import { type Services, buildServices } from "../../src/services.js";
import { seedSession } from "./db.js";

/**
 * SPEC-032 — the explorer's harness: rows of the three classes in `cges_events`, sessions, the
 * app over the suite's stores or a stand-in, the audit rows the routes write, and ClickHouse's
 * `query_log` for a request's id.
 */

/** One `cges_events` row, every column the explorer reads; the class's columns by class. */
export interface EventRow {
  eventId: string;
  agentId: string;
  orgId: string;
  /** ClickHouse's literal, `YYYY-MM-DD HH:MM:SS.nnnnnnnnn`. */
  time: string;
  classUid: number;
  activityId?: number;
  processPid?: number;
  processUid?: string;
  processName?: string;
  imageFileName?: string;
  processParentPid?: number | null;
  processExitCode?: number | null;
  srcIp?: string;
  srcPort?: number;
  dstIp?: string;
  dstPort?: number;
  netProtocol?: string;
  netDirection?: string;
  userUid?: string;
  userName?: string;
  userDomain?: string;
  logonTypeId?: number;
  statusId?: number;
  statusCode?: string;
  statusDetail?: string;
  authProtocol?: string;
  authProtocolId?: number;
  srcHostname?: string;
  elevatedToken?: boolean | null;
  /** What the event's agent enrolled as, and a Linux logon's three (SPEC-042 §Data contracts §2, §4). */
  platform?: string;
  logonService?: string;
  logonOutcome?: string;
  logonTargetUser?: string;
}

export function chClient(config: Config): ClickHouseClient {
  return createClient({
    url: config.API_CH_URL,
    username: config.API_CH_USER,
    password: config.API_CH_PASSWORD,
    database: config.API_CH_DB,
  });
}

/** Insert `rows` in one insert: one part. */
export async function insertEvents(config: Config, rows: EventRow[]): Promise<void> {
  const ch = chClient(config);
  try {
    await ch.insert({
      table: "cges_events",
      values: rows.map((r) => ({
        agent_id: r.agentId,
        org_id: r.orgId,
        event_id: r.eventId,
        class_uid: r.classUid,
        activity_id: r.activityId ?? 1,
        process_pid: r.processPid ?? 0,
        process_uid: r.processUid ?? "",
        process_name: r.processName ?? "",
        process_parent_pid: r.processParentPid ?? null,
        process_exit_code: r.processExitCode ?? null,
        image_file_name: r.imageFileName ?? "",
        time: r.time,
        src_ip: r.srcIp ?? "",
        src_port: r.srcPort ?? 0,
        dst_ip: r.dstIp ?? "",
        dst_port: r.dstPort ?? 0,
        net_protocol: r.netProtocol ?? "",
        net_direction: r.netDirection ?? "",
        user_uid: r.userUid ?? "",
        user_name: r.userName ?? "",
        user_domain: r.userDomain ?? "",
        logon_type_id: r.logonTypeId ?? 0,
        status_id: r.statusId ?? 0,
        status_code: r.statusCode ?? "",
        status_detail: r.statusDetail ?? "",
        auth_protocol: r.authProtocol ?? "",
        auth_protocol_id: r.authProtocolId ?? 0,
        src_hostname: r.srcHostname ?? "",
        elevated_token: r.elevatedToken ?? null,
        platform: r.platform ?? "windows",
        logon_service: r.logonService ?? "",
        logon_outcome: r.logonOutcome ?? "",
        logon_target_user: r.logonTargetUser ?? "",
      })),
      format: "JSONEachRow",
    });
  } finally {
    await ch.close();
  }
}

/** `iso` plus `ms` milliseconds, as `toISOString()` writes it. */
export function isoAt(iso: string, ms: number): string {
  return new Date(Date.parse(iso) + ms).toISOString();
}

/** ClickHouse's literal of `iso`, its nanoseconds past the millisecond `ns` (six digits). */
export function chTime(iso: string, ns = "000000"): string {
  return `${iso.slice(0, 10)} ${iso.slice(11, 23)}${ns}`;
}

export const MINUTE = 60_000;
export const HOUR = 60 * MINUTE;
export const DAY = 24 * HOUR;

export type Role = "admin" | "analyst" | "viewer";

/** A session of `role` in `orgId`: its token and its user. */
export async function session(
  config: Config,
  role: Role,
  orgId: string,
): Promise<{ token: string; userId: string }> {
  const token = `tok-explore-${role}-${globalThis.crypto.randomUUID()}`;
  const userId = globalThis.crypto.randomUUID();
  await seedSession(config, { token, userId, role, orgId });
  return { token, userId };
}

/** The query string of `params`, each array member a repetition of its name. */
export function queryString(params: Record<string, string | string[]>): string {
  const q = new URLSearchParams();
  for (const [name, value] of Object.entries(params)) {
    for (const v of Array.isArray(value) ? value : [value]) q.append(name, v);
  }
  return q.toString();
}

/** A GET of an explorer route with `params`, as `token`'s session. */
export function get(
  app: FastifyInstance,
  token: string | null,
  path: "/v1/events" | "/v1/events/timeline",
  params: Record<string, string | string[]>,
  remoteAddress = "198.51.100.40",
) {
  const qs = queryString(params);
  return app.inject({
    method: "GET",
    url: qs === "" ? path : `${path}?${qs}`,
    ...(token === null ? {} : { cookies: { cgsess: token } }),
    remoteAddress,
  });
}

export interface AuditRow {
  user_id: string | null;
  org_id: string;
  action: string;
  target_id: string | null;
  outcome: string;
  source_ip: string | null;
  correlation_id: string | null;
  detail: Record<string, string> | null;
}

/** Every audit row of `userId`, in their order. */
export async function auditRowsOf(config: Config, userId: string): Promise<AuditRow[]> {
  const pool = new pg.Pool({ connectionString: config.API_PG_URL });
  try {
    const r = await pool.query<AuditRow>(
      `SELECT user_id::text, org_id, action, target_id, outcome, host(source_ip) AS source_ip,
              correlation_id::text, detail
         FROM audit_log WHERE user_id = $1 ORDER BY id`,
      [userId],
    );
    return r.rows;
  } finally {
    await pool.end();
  }
}

/** The `events.*` rows of `userId`. */
export async function eventRowsOf(config: Config, userId: string): Promise<AuditRow[]> {
  return (await auditRowsOf(config, userId)).filter((r) => r.action.startsWith("events."));
}

export interface QueryLogRow {
  type: string;
  query: string;
  columns: string[];
  settings: Record<string, string>;
  exception_code: number;
}

/** ClickHouse's `query_log` rows of a query by its id, the logs flushed first. */
export async function queryLogOf(config: Config, queryId: string): Promise<QueryLogRow[]> {
  const ch = chClient(config);
  try {
    await ch.command({ query: "SYSTEM FLUSH LOGS" });
    const rs = await ch.query({
      query: `SELECT toString(type) AS type, query, columns, Settings AS settings, exception_code
                FROM system.query_log WHERE query_id = {id:String} ORDER BY event_time_microseconds`,
      query_params: { id: queryId },
      format: "JSONEachRow",
    });
    return await rs.json<QueryLogRow>();
  } finally {
    await ch.close();
  }
}

/** A ClickHouse client whose queries are counted, each otherwise the client's. */
export function counted(ch: ClickHouseClient): { ch: ClickHouseClient; count: () => number } {
  let n = 0;
  const proxy = new Proxy(ch, {
    get(target, prop, receiver) {
      const value = Reflect.get(target, prop, receiver);
      if (prop !== "query" || typeof value !== "function") return value;
      return (...args: unknown[]) => {
        n += 1;
        return (value as (...a: unknown[]) => unknown).apply(target, args);
      };
    },
  });
  return { ch: proxy, count: () => n };
}

/** A pool whose audit rows are refused; every other query is the pool's. */
export function refusingAudit(pool: pg.Pool): pg.Pool {
  return new Proxy(pool, {
    get(target, prop, receiver) {
      if (prop !== "query") return Reflect.get(target, prop, receiver);
      return (text: unknown, ...rest: unknown[]) =>
        typeof text === "string" && text.trimStart().startsWith("INSERT INTO audit_log")
          ? Promise.reject(new Error("the audit row is refused"))
          : (target.query as (...a: unknown[]) => unknown).call(target, text, ...rest);
    },
  });
}

/** A port on 127.0.0.1 that was bound a moment ago and is closed now: it refuses. */
export function closedPort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen({ host: "127.0.0.1", port: 0 }, () => {
      const { port } = server.address() as AddressInfo;
      server.close(() => resolve(port));
    });
  });
}

/** What the stand-in answers a query: a status, a body, and its exception's code header. */
export interface StandInAnswer {
  status: number;
  body: string;
  exceptionCode?: string;
}

/**
 * A ClickHouse stand-in on 127.0.0.1: an HTTP server that answers each query, once its body has
 * arrived, with what `answer` resolves to; an answer that waits holds the query. It counts the
 * queries it received, and those it answered.
 */
export async function startStandIn(
  answer: (body: string) => StandInAnswer | Promise<StandInAnswer>,
): Promise<{
  url: string;
  queries: () => number;
  answered: () => number;
  close: () => Promise<void>;
}> {
  let n = 0;
  let done = 0;
  const server: Server = createServer((req, res) => {
    let body = "";
    req.setEncoding("utf8");
    req.on("data", (d: string) => {
      body += d;
    });
    req.on("end", async () => {
      n += 1;
      const a = await answer(body);
      const headers: Record<string, string> = {
        "content-type": "text/plain; charset=UTF-8",
        "x-clickhouse-format": "JSONEachRow",
      };
      if (a.exceptionCode !== undefined) headers["x-clickhouse-exception-code"] = a.exceptionCode;
      res.writeHead(a.status, headers);
      res.end(a.body, () => {
        done += 1;
      });
    });
  });
  await new Promise<void>((resolve) => server.listen({ host: "127.0.0.1", port: 0 }, resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}`,
    queries: () => n,
    answered: () => done,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

/**
 * A proxy on 127.0.0.1 to the ClickHouse at `target`, which records the URL of each request it
 * passes: the query's id and its settings travel in the URL's parameters.
 */
export async function startRecordingProxy(
  target: string,
): Promise<{ url: string; requests: URL[]; close: () => Promise<void> }> {
  const to = new URL(target);
  const requests: URL[] = [];
  const server: Server = createServer((req, res) => {
    requests.push(new URL(req.url ?? "/", "http://proxy"));
    const up = httpRequest(
      { host: to.hostname, port: to.port, path: req.url, method: req.method, headers: req.headers },
      (answer) => {
        res.writeHead(answer.statusCode ?? 502, answer.headers);
        answer.pipe(res);
      },
    );
    up.on("error", () => res.destroy());
    req.pipe(up);
  });
  await new Promise<void>((resolve) => server.listen({ host: "127.0.0.1", port: 0 }, resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}`,
    requests,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

/** ClickHouse 24.8's text of an exception, as its HTTP interface writes it. */
export function chException(code: number, name: string, text: string): string {
  return `Code: ${code}. DB::Exception: ${text}. (${name}) (version 24.8.14.39 (official build))`;
}

/** The explorer's limits a test may lower (SPEC-032 §Data contracts §6). */
export interface Limits {
  maxRowsToRead?: number;
  searchesPerMinute?: number;
  inFlightPerUser?: number;
  inFlightPerProcess?: number;
}

export interface ExplorerApp {
  app: FastifyInstance;
  services: Services;
  close(): Promise<void>;
}

/**
 * The api over the suite's stores, with `over` in place of a service (a stand-in's ClickHouse, a
 * refusing pool), or a function of the services that gives them, the explorer's limits `limits`, its log lines in `lines` when given.
 */
export async function explorerApp(
  config: Config,
  opts: {
    over?: Partial<Services> | ((s: Services) => Partial<Services>);
    limits?: Limits;
    lines?: string[];
    level?: string;
  } = {},
): Promise<ExplorerApp> {
  const services = await buildServices(config);
  const lines = opts.lines;
  const logger =
    lines === undefined
      ? false
      : { level: opts.level ?? "info", stream: { write: (l: string) => lines.push(l) } };
  const over = typeof opts.over === "function" ? opts.over(services) : opts.over;
  const app = buildApp({ ...services, ...over }, logger, { exploreLimits: opts.limits });
  await app.ready();
  return {
    app,
    services,
    async close() {
      await app.close();
      await services.close();
    },
  };
}

/** The ids of a page's items, in their order. */
export function idsOf(body: unknown): string[] {
  return ((body as { items: { event_id: string }[] }).items ?? []).map((e) => e.event_id);
}
