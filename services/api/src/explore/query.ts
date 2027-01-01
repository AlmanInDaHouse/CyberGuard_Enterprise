import { type ClickHouseClient, ClickHouseError } from "@clickhouse/client";
import { ClickHouseResultError, EXCEPTION_AS_ROW, clickHouseRows } from "../clickhouse-rows.js";
import { QueryLimitError, StoreUnavailableError } from "../errors.js";
import { type ExplorerParams, encodeCursor } from "./params.js";

/**
 * SPEC-032 §Operational §3 — the explorer's one fixed query on `cges_events`. Its text depends
 * only on which parameters are present and on the role (a viewer's reads neither a logon's user
 * name, nor its domain, nor the account that sudo turned into), never on their values: each value is a typed query parameter, the org the
 * session's (ADR-0015 Amendment 2026-12-15, item 3).
 *
 * Two reads of the table in one statement. The inner one picks the page: the keys `(time,
 * event_id)` of the rows that match every filter, after the cursor in the route's order, at most
 * `limit` plus one, a resend's copies grouped into one key (ADR-0012 §2's `GROUP BY` form, the
 * filter applied before the grouping; the copies share their time, so a key is an event). The
 * outer one reads those rows' columns, each event once by `GROUP BY event_id` with `argMax(_,
 * arrived_at)`, a class's members for its rows alone, the others `NULL` (ADR-0018 §9, ADR-0019
 * §7). `event_id` is compared and ordered as a UUID, as ClickHouse orders it, so that no row is
 * repeated or skipped between two pages.
 *
 * Each alias names no column: an alias named like a column would stand for it in a filter.
 */

/** §Data contracts §3: a row of the answer, its members the columns' names. */
export interface ExplorerEvent {
  event_id: string;
  agent_id: string;
  class_uid: number;
  activity_id: number;
  event_time: string;
  process_pid: number | null;
  process_uid: string | null;
  process_name: string | null;
  image_file_name: string | null;
  process_parent_pid: number | null;
  process_exit_code: number | null;
  src_ip: string | null;
  dst_ip: string | null;
  net_protocol: string | null;
  net_direction: string | null;
  src_port: number | null;
  dst_port: number | null;
  user_uid: string | null;
  user_name: string | null;
  user_domain: string | null;
  status_code: string | null;
  status_detail: string | null;
  auth_protocol: string | null;
  src_hostname: string | null;
  logon_type_id: number | null;
  status_id: number | null;
  auth_protocol_id: number | null;
  elevated_token: boolean | null;
  /** A Linux logon's three, `null` when they do not apply (SPEC-042 §Data contracts §7). */
  logon_service: string | null;
  logon_outcome: string | null;
  logon_target_user: string | null;
}

export interface ExplorerPage {
  items: ExplorerEvent[];
  next_cursor: string | null;
}

/** §Data contracts §6's settings, sent with each query. */
export interface QuerySettings {
  /** Seconds. */
  maxExecutionTime: number;
  maxRowsToRead: number;
}

/** The two as ClickHouse takes them: a query that passes one fails. */
export function limitSettings(settings: QuerySettings) {
  return {
    max_execution_time: settings.maxExecutionTime,
    max_rows_to_read: String(settings.maxRowsToRead),
    read_overflow_mode: "throw",
    timeout_overflow_mode: "throw",
  } as const;
}

/** §6: the parent's look-back, as detection's (`services/ingest/src/detect/types.ts`). */
const PARENT_LOOKBACK_SECONDS = 86_400;

/** An answer ClickHouse gave that the api cannot read: a 500 (§Data contracts §4). Its cause, a
 *  parser's error, can quote the answer; it is logged without its message. */
export class UnreadableAnswerError extends Error {
  readonly code = "unreadable_answer";

  constructor(cause?: unknown) {
    super("ClickHouse's answer could not be read", { cause });
    this.name = "UnreadableAnswerError";
  }
}

const FROM = "{from:DateTime64(9, 'UTC')}";
const TO = "{to:DateTime64(9, 'UTC')}";
const AFTER_T = "{after_t:DateTime64(9, 'UTC')}";
const AFTER_ID = "{after_id:UUID}";

/** An address column in the request's range, compared as 16 bytes; empty or not an address, it
 *  reads NULL, which no range holds, and fails no query. */
const inRange = (column: string) =>
  `IPv6StringToNumOrNull(${column}) BETWEEN unhex({ip_lo:String}) AND unhex({ip_hi:String})`;

/**
 * §3's parent: the child's latest Launch of the same agent whose pid is its parent pid, at most a
 * day before the child and not after it, and none when that Launch's own Terminate is earlier
 * than the child (SPEC-016 §Operational §1, as its Amendment 2026-12-06 states it). The children
 * whose parent's image holds `parent_image`, without regard to case. An empty `process_uid` matches
 * no Terminate.
 */
function parentFilter(byAgent: string): string {
  const lookback = `subtractSeconds(${FROM}, ${PARENT_LOOKBACK_SECONDS})`;
  return `class_uid = 1007 AND event_id IN (
      SELECT pm.pc_event
      FROM (
        SELECT pc.pc_event AS pc_event, pc.pc_time AS pc_time, pl.pl_agent AS pl_agent,
               pl.pl_time AS pl_time, pl.pl_uid AS pl_uid, pl.pl_image AS pl_image
        FROM (
          SELECT event_id AS pc_event, agent_id AS pc_agent,
                 assumeNotNull(process_parent_pid) AS pc_ppid, time AS pc_time
          FROM cges_events
          WHERE org_id = {org:String} AND class_uid = 1007
            AND process_parent_pid IS NOT NULL
            AND time >= ${FROM} AND time < ${TO}${byAgent}
        ) AS pc
        ASOF JOIN (
          SELECT agent_id AS pl_agent, process_pid AS pl_pid, time AS pl_time,
                 process_uid AS pl_uid, image_file_name AS pl_image
          FROM cges_events
          WHERE org_id = {org:String} AND class_uid = 1007 AND activity_id = 1
            AND time >= ${lookback} AND time < ${TO}${byAgent}
        ) AS pl
        ON pc.pc_agent = pl.pl_agent AND pc.pc_ppid = pl.pl_pid AND pc.pc_time >= pl.pl_time
      ) AS pm
      LEFT JOIN (
        SELECT agent_id AS pt_agent, process_uid AS pt_uid, min(time) AS pt_first
        FROM cges_events
        WHERE org_id = {org:String} AND class_uid = 1007 AND activity_id = 2
          AND process_uid != ''
          AND time >= ${lookback} AND time < ${TO}${byAgent}
        GROUP BY agent_id, process_uid
      ) AS pt ON pm.pl_agent = pt.pt_agent AND pm.pl_uid = pt.pt_uid
      WHERE pm.pl_time >= subtractSeconds(pm.pc_time, ${PARENT_LOOKBACK_SECONDS})
        AND positionCaseInsensitiveUTF8(pm.pl_image, {parent_image:String}) > 0
        AND (ifNull(pt.pt_uid, '') = '' OR pt.pt_first >= pm.pc_time)
    )`;
}

/** The inner read's filters and their parameters. */
function filters(p: ExplorerParams, order: "asc" | "desc") {
  const params: Record<string, unknown> = {};
  const byAgent = p.agentId === undefined ? "" : " AND agent_id = {agent:UUID}";
  const where = [
    "org_id = {org:String}",
    `time >= ${FROM}`,
    `time < ${TO}`,
    "has({classes:Array(UInt32)}, class_uid)",
  ];
  if (p.agentId !== undefined) {
    params.agent = p.agentId;
    where.push("agent_id = {agent:UUID}");
  }
  if (p.image !== undefined) {
    params.image = p.image;
    where.push(
      "class_uid = 1007 AND positionCaseInsensitiveUTF8(image_file_name, {image:String}) > 0",
    );
  }
  if (p.parentImage !== undefined) {
    params.parent_image = p.parentImage;
    where.push(parentFilter(byAgent));
  }
  if (p.ip !== undefined) {
    params.ip_lo = p.ip.lo;
    params.ip_hi = p.ip.hi;
    where.push(
      `((class_uid = 4001 AND (${inRange("src_ip")} OR ${inRange("dst_ip")}))
        OR (class_uid = 3002 AND ${inRange("src_ip")}))`,
    );
  }
  if (p.port !== undefined) {
    params.port = p.port;
    where.push("class_uid = 4001 AND (src_port = {port:UInt16} OR dst_port = {port:UInt16})");
  }
  if (p.processUid !== undefined) {
    params.process_uid = p.processUid;
    where.push("class_uid IN (1007, 4001) AND process_uid = {process_uid:String}");
  }
  if (p.logonTypeId !== undefined) {
    params.logon_type_id = p.logonTypeId;
    where.push("class_uid = 3002 AND logon_type_id = {logon_type_id:UInt8}");
  }
  const whole: [name: string, column: string, value: string | undefined][] = [
    ["user_uid", "user_uid", p.userUid],
    ["user_name", "user_name", p.userName],
    ["user_domain", "user_domain", p.userDomain],
  ];
  for (const [name, column, value] of whole) {
    if (value === undefined) continue;
    params[name] = value;
    where.push(`class_uid = 3002 AND lowerUTF8(${column}) = lowerUTF8({${name}:String})`);
  }
  if (p.after !== undefined) {
    params.after_t = p.after.t;
    params.after_id = p.after.id;
    const [past, beyond] = order === "desc" ? ["<=", "<"] : [">=", ">"];
    where.push(
      `time ${past} ${AFTER_T} AND (time ${beyond} ${AFTER_T} OR event_id ${beyond} ${AFTER_ID})`,
    );
  }
  return { where, params };
}

/** A member of its classes' rows alone; `NULL` in another class's. */
const member = (classes: string, column: string) =>
  `if(r_class_uid IN (${classes}), argMax(${column}, arrived_at), NULL) AS r_${column}`;

/** One of a Linux logon's columns, which holds `''` where it does not apply (SPEC-042 §Data
 *  contracts §4): `NULL` then, as in another class's row. */
const linuxMember = (column: string) =>
  `if(r_class_uid = 3002, nullIf(argMax(${column}, arrived_at), ''), NULL) AS r_${column}`;

/** The outer read's columns: a viewer's read neither a logon's user name, nor its domain, nor the
 *  account that sudo turned into. */
function projection(withUserName: boolean): string {
  return [
    "event_id",
    "argMax(agent_id, arrived_at) AS r_agent_id",
    "argMax(class_uid, arrived_at) AS r_class_uid",
    "argMax(activity_id, arrived_at) AS r_activity_id",
    "argMax(time, arrived_at) AS r_time",
    "toString(r_time) AS r_event_time",
    member("1007, 4001", "process_pid"),
    member("1007, 4001", "process_uid"),
    member("1007", "process_name"),
    member("1007", "image_file_name"),
    member("1007", "process_parent_pid"),
    member("1007", "process_exit_code"),
    member("4001, 3002", "src_ip"),
    member("4001", "dst_ip"),
    member("4001", "net_protocol"),
    member("4001", "net_direction"),
    member("4001", "src_port"),
    member("4001", "dst_port"),
    member("3002", "user_uid"),
    ...(withUserName ? [member("3002", "user_name"), member("3002", "user_domain")] : []),
    member("3002", "status_code"),
    member("3002", "status_detail"),
    member("3002", "auth_protocol"),
    member("3002", "src_hostname"),
    member("3002", "logon_type_id"),
    member("3002", "status_id"),
    member("3002", "auth_protocol_id"),
    member("3002", "elevated_token"),
    linuxMember("logon_service"),
    linuxMember("logon_outcome"),
    ...(withUserName ? [linuxMember("logon_target_user")] : []),
  ].join(",\n           ");
}

/** The statement and its parameters, for a page of `p` in `order`. */
export function explorerStatement(
  orgId: string,
  p: ExplorerParams,
  order: "asc" | "desc",
  withUserName: boolean,
): { query: string; params: Record<string, unknown> } {
  const { where, params } = filters(p, order);
  const dir = order === "desc" ? "DESC" : "ASC";
  const query = `
    SELECT ${projection(withUserName)}
    FROM cges_events
    WHERE org_id = {org:String}
      AND time >= ${FROM} AND time < ${TO}
      AND (time, event_id) IN (
        SELECT time, event_id
        FROM cges_events
        WHERE ${where.join("\n          AND ")}
        GROUP BY time, event_id
        ORDER BY time ${dir}, event_id ${dir}
        LIMIT {rows:UInt32}
      )
    GROUP BY event_id
    ORDER BY r_time ${dir}, event_id ${dir}
  `;
  return {
    query,
    params: {
      ...params,
      org: orgId,
      from: p.fromCh,
      to: p.toCh,
      classes: p.classes,
      rows: p.limit + 1,
    },
  };
}

/** ClickHouse's codes for §6's limits: the rows read, and the time (its estimate included). */
const TOO_MANY_ROWS = new Set(["158"]);
const TIMEOUT = new Set(["159", "160"]);

/** A failure of the read, as the route answers it: 422 at a limit, 503 for any other failure of
 *  ClickHouse, 500 for an answer the api cannot read. */
function asReadFailure(err: unknown): Error {
  if (err instanceof ClickHouseError || err instanceof ClickHouseResultError) {
    const code = err.code ?? "";
    if (TOO_MANY_ROWS.has(code)) return new QueryLimitError("too_many_rows", err);
    if (TIMEOUT.has(code)) return new QueryLimitError("timeout", err);
  }
  if (err instanceof SyntaxError) return new UnreadableAnswerError(err);
  return new StoreUnavailableError(err);
}

interface Row {
  event_id: string;
  r_agent_id: string;
  r_class_uid: number;
  r_activity_id: number;
  r_event_time: string;
  [member: string]: unknown;
}

const MEMBERS = [
  "process_pid",
  "process_uid",
  "process_name",
  "image_file_name",
  "process_parent_pid",
  "process_exit_code",
  "src_ip",
  "dst_ip",
  "net_protocol",
  "net_direction",
  "src_port",
  "dst_port",
  "user_uid",
  "user_name",
  "user_domain",
  "status_code",
  "status_detail",
  "auth_protocol",
  "src_hostname",
  "logon_type_id",
  "status_id",
  "auth_protocol_id",
  "elevated_token",
  "logon_service",
  "logon_outcome",
  "logon_target_user",
] as const;

function readable(row: unknown): row is Row {
  if (typeof row !== "object" || row === null) return false;
  const r = row as Record<string, unknown>;
  return (
    typeof r.event_id === "string" &&
    typeof r.r_agent_id === "string" &&
    typeof r.r_class_uid === "number" &&
    typeof r.r_activity_id === "number" &&
    typeof r.r_event_time === "string"
  );
}

function eventOf(row: Row, withUserName: boolean): ExplorerEvent {
  const members = Object.fromEntries(MEMBERS.map((m) => [m, row[`r_${m}`] ?? null]));
  if (!withUserName) {
    members.user_name = null;
    members.user_domain = null;
    members.logon_target_user = null;
  }
  return {
    event_id: row.event_id,
    agent_id: row.r_agent_id,
    class_uid: row.r_class_uid,
    activity_id: row.r_activity_id,
    event_time: row.r_event_time,
    ...members,
  } as ExplorerEvent;
}

/**
 * Read a page of `p` (§Operational §3): the query's id the request's, §6's settings sent with it,
 * the answer read whole. A limit ClickHouse stops the query at, in its response's error or after
 * the first rows, answers no row (`QueryLimitError`, 422); any other failure of ClickHouse is the
 * store's (503); an answer the api cannot read is a 500.
 */
export async function readExplorerPage(
  ch: ClickHouseClient,
  orgId: string,
  p: ExplorerParams,
  opts: { order: "asc" | "desc"; withUserName: boolean; queryId: string; settings: QuerySettings },
): Promise<ExplorerPage> {
  const { query, params } = explorerStatement(orgId, p, opts.order, opts.withUserName);
  let rows: unknown[];
  try {
    const rs = await ch.query({
      query,
      query_params: params,
      query_id: opts.queryId,
      format: "JSONEachRow",
      clickhouse_settings: { ...EXCEPTION_AS_ROW, ...limitSettings(opts.settings) },
    });
    rows = await clickHouseRows<unknown>(rs);
  } catch (err) {
    throw asReadFailure(err);
  }
  if (!rows.every(readable)) throw new UnreadableAnswerError();
  const page = rows.slice(0, p.limit).map((r) => eventOf(r, opts.withUserName));
  const last = page.at(-1);
  const next_cursor =
    rows.length > p.limit && last ? encodeCursor(last.event_time, last.event_id) : null;
  return { items: page, next_cursor };
}
