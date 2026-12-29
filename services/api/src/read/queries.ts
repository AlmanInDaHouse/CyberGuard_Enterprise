import type { ClickHouseClient } from "@clickhouse/client";
import type { Pool, PoolClient } from "pg";
import { FINAL_EXCEPTION_AS_ROW, clickHouseRows } from "../clickhouse-rows.js";
import { BadRequestError } from "../errors.js";
import { fromStore } from "../stores.js";
import type {
  AlertListItem,
  EventTimeline,
  IncidentDetail,
  IncidentListItem,
  Page,
  PlaybookExecution,
  PlaybookExecutionStep,
  PlaybookExecutions,
  ResolvedAlert,
  TimelineEvent,
} from "./types.js";

/**
 * SPEC-009 §Data contracts / §Operational §1-§2 — the read queries. Every query
 * is scoped to the session's `org_id` (the object-level enforcement point, MVP
 * single-org; SPEC-009 §Security considerations). Lists are keyset-paginated with
 * a hard cap (NFR-009-001). Timestamps are returned as ISO strings; numeric scores
 * as numbers.
 *
 * SPEC-009 Amendment 2026-10-14: a parameter is checked before any store is read
 * (a malformed list parameter is a BadRequestError), and every store call goes
 * through `fromStore`, so a store that cannot answer is a StoreUnavailableError.
 */

const MAX_LIMIT = 200;
const DEFAULT_LIMIT = 50;

/** What a read runs on: the pool, or a triage write's client inside its transaction. */
type Db = Pool | PoolClient;

/** SPEC-026 §Data contracts §3: a row's `revision`, the decimal count of microseconds since
 *  1970 of its `updated_at`, which a triage write sends back. */
export const REVISION_SQL = "(extract(epoch FROM updated_at) * 1000000)::bigint::text";

/** A UUID in canonical text form, either case (SPEC-009 Amendment 2026-10-14 §1). */
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function isUuid(s: string): boolean {
  return UUID.test(s);
}

function clampLimit(raw: string | undefined): number {
  const n = Number(raw);
  return Number.isFinite(n) && n > 0 ? Math.min(Math.floor(n), MAX_LIMIT) : DEFAULT_LIMIT;
}

interface Cursor {
  t: string;
  id: string;
}
function encodeCursor(c: Cursor): string {
  return Buffer.from(JSON.stringify(c)).toString("base64url");
}

/** A timestamp as `toISOString()` writes it for a year from 1 to 9999. Wider years
 *  round-trip in JavaScript and are refused by Postgres. */
const CURSOR_TIME = /^(?!0000)\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

/** The cursor a list issued: a timestamp (`CURSOR_TIME`) and a UUID. Anything else is
 *  a BadRequestError, never a value handed to Postgres. */
function decodeCursor(raw: string): Cursor {
  let c: unknown;
  try {
    c = JSON.parse(Buffer.from(raw, "base64url").toString());
  } catch {
    throw new BadRequestError("cursor does not decode");
  }
  const { t, id } = (c ?? {}) as Partial<Cursor>;
  if (typeof t !== "string" || typeof id !== "string" || !isUuid(id)) {
    throw new BadRequestError("malformed cursor");
  }
  const time = new Date(t);
  if (!CURSOR_TIME.test(t) || Number.isNaN(time.getTime()) || time.toISOString() !== t) {
    throw new BadRequestError("malformed cursor time");
  }
  return { t, id: id.toLowerCase() };
}

/** The list filters, checked before any store is read (Amendment 2026-10-14 §2): the
 *  values Postgres would refuse. An empty parameter is absent, as the filters below
 *  read it; `severity_id` is read as a number, as before. */
function checkListParams(p: ListParams): void {
  if (p.agentId && !isUuid(p.agentId)) {
    throw new BadRequestError("malformed agent_id");
  }
  if (p.severityId) {
    const n = Number(p.severityId);
    if (!Number.isInteger(n) || n < 0 || n > 6) {
      throw new BadRequestError("malformed severity_id");
    }
  }
  // A repeated `status` arrives as an array, which Postgres reads as one text value.
  const statuses: unknown[] = Array.isArray(p.status) ? p.status : [p.status];
  if (statuses.some((s) => typeof s === "string" && s.includes("\u0000"))) {
    throw new BadRequestError("malformed status");
  }
  // SPEC-031: another value, or one given twice, is a 400; an empty one is absent, the default.
  const suppressed: unknown = p.suppressed;
  if (
    suppressed !== undefined &&
    suppressed !== "" &&
    !(SUPPRESSED_FILTERS as readonly unknown[]).includes(suppressed)
  ) {
    throw new BadRequestError("malformed suppressed");
  }
}

export interface ListParams {
  status?: string;
  agentId?: string;
  severityId?: string;
  limit?: string;
  cursor?: string;
  /** The alerts list's suppression filter (SPEC-031 §Data contracts §4). */
  suppressed?: string;
}

/** The alerts list's suppression filter: the suppressed alerts left out (the default), included
 *  or alone. */
export const SUPPRESSED_FILTERS = ["exclude", "include", "only"] as const;

interface IncidentRow {
  incident_id: string;
  agent_id: string;
  status: string;
  title: string;
  severity_id: number;
  cg_mitre: { tactics: string[]; techniques: string[] } | null;
  alert_count: number;
  window_start: Date;
  updated_at: Date;
  revision: string;
}

export async function listIncidents(
  pool: Pool,
  orgId: string,
  p: ListParams,
): Promise<Page<IncidentListItem>> {
  checkListParams(p);
  const limit = clampLimit(p.limit);
  const where: string[] = ["org_id = $1"];
  const args: unknown[] = [orgId];
  if (p.status) {
    args.push(p.status);
    where.push(`status = $${args.length}`);
  }
  if (p.agentId) {
    args.push(p.agentId);
    where.push(`agent_id = $${args.length}`);
  }
  const cur = p.cursor ? decodeCursor(p.cursor) : null;
  if (cur) {
    args.push(cur.t, cur.id);
    where.push(
      `(updated_at, incident_id) < ($${args.length - 1}::timestamptz, $${args.length}::uuid)`,
    );
  }
  args.push(limit + 1);
  const r = await fromStore(() =>
    pool.query<IncidentRow>(
      `SELECT incident_id, agent_id, status, title, severity_id, cg_mitre,
            cardinality(alert_ids) AS alert_count, window_start, updated_at,
            ${REVISION_SQL} AS revision
     FROM ingest.incidents WHERE ${where.join(" AND ")}
     ORDER BY updated_at DESC, incident_id DESC LIMIT $${args.length}`,
      args,
    ),
  );
  const hasMore = r.rows.length > limit;
  const page = r.rows.slice(0, limit);
  const items: IncidentListItem[] = page.map((row) => ({
    incident_id: row.incident_id,
    agent_id: row.agent_id,
    status: row.status,
    title: row.title,
    severity_id: row.severity_id,
    cg_mitre: row.cg_mitre,
    alert_count: Number(row.alert_count),
    window_start: row.window_start.toISOString(),
    updated_at: row.updated_at.toISOString(),
    revision: row.revision,
  }));
  const last = page[page.length - 1];
  const next_cursor =
    hasMore && last
      ? encodeCursor({ t: last.updated_at.toISOString(), id: last.incident_id })
      : null;
  return { items, next_cursor };
}

interface IncidentDetailRow {
  incident_id: string;
  agent_id: string;
  status: string;
  title: string;
  severity_id: number;
  cg_mitre: { tactics: string[]; techniques: string[] } | null;
  window_start: Date;
  assigned_to: string | null;
  created_at: Date;
  updated_at: Date;
  alert_ids: string[];
  revision: string;
  assignee_email: string | null;
}
export interface AlertRow {
  alert_id: string;
  title: string;
  severity_id: number;
  status: string;
  rule_id: string | null;
  cg_mitre: { tactics: string[]; techniques: string[] } | null;
  event_time: Date;
  final_score: number;
  // SPEC-010 — the alert's raw cges_events.event_id list (uuid[] → string[], the
  // node-postgres convention, like IncidentDetailRow.alert_ids). The forensic drill
  // consumes it; mapAlert does NOT expose it (ResolvedAlert/IncidentDetail unchanged), and
  // the alerts' list adds it beside (SPEC-009 Amendment 2026-12-27).
  source_events: string[];
  revision: string;
  // SPEC-031 §Data contracts §4: the suppression that marked the alert, or null.
  suppression_id: string | null;
}

export function mapAlert(a: AlertRow): ResolvedAlert {
  return {
    alert_id: a.alert_id,
    title: a.title,
    severity_id: a.severity_id,
    status: a.status,
    rule_id: a.rule_id,
    cg_mitre: a.cg_mitre,
    event_time: a.event_time.toISOString(),
    final_score: a.final_score,
    revision: a.revision,
    suppression_id: a.suppression_id,
  };
}

export const ALERT_COLS = `alert_id, title, severity_id, status, rule_id, cg_mitre, event_time, final_score::float8 AS final_score, source_events, ${REVISION_SQL} AS revision, suppression_id`;

/**
 * The incident's row and its alert rows, org-scoped: the one resolution the detail, the
 * drill, the report and the command lines (SPEC-041) share (SPEC-013 Amendment 2026-10-16). Null
 * when the incident does not exist or is another org's.
 */
export async function readIncidentRows(
  pool: Db,
  orgId: string,
  id: string,
): Promise<{ inc: IncidentDetailRow; alerts: AlertRow[] } | null> {
  const ir = await fromStore(() =>
    pool.query<IncidentDetailRow>(
      `SELECT incident_id, agent_id, status, title, severity_id, cg_mitre, window_start,
            assigned_to, created_at, updated_at, alert_ids, ${REVISION_SQL} AS revision,
            (SELECT u.email FROM users u
              WHERE u.user_id::text = incidents.assigned_to
                AND u.org_id = incidents.org_id) AS assignee_email
     FROM ingest.incidents WHERE incident_id = $1 AND org_id = $2`,
      [id, orgId],
    ),
  );
  const inc = ir.rows[0];
  if (!inc) return null;
  const ar = await fromStore(() =>
    pool.query<AlertRow>(
      `SELECT ${ALERT_COLS} FROM ingest.alerts
     WHERE alert_id = ANY($1::uuid[]) AND org_id = $2
     ORDER BY event_time DESC, alert_id DESC`,
      [inc.alert_ids, orgId],
    ),
  );
  return { inc, alerts: ar.rows };
}

function detailOf(inc: IncidentDetailRow, alerts: AlertRow[]): IncidentDetail {
  return {
    incident_id: inc.incident_id,
    agent_id: inc.agent_id,
    status: inc.status,
    title: inc.title,
    severity_id: inc.severity_id,
    cg_mitre: inc.cg_mitre,
    window_start: inc.window_start.toISOString(),
    assigned_to: inc.assigned_to,
    assignee_email: inc.assignee_email,
    created_at: inc.created_at.toISOString(),
    updated_at: inc.updated_at.toISOString(),
    revision: inc.revision,
    alerts: alerts.map(mapAlert),
  };
}

/** The event ids the alerts name, flattened and deduplicated in TS (SPEC-010). */
export function sourceEventIds(alerts: Pick<AlertRow, "source_events">[]): string[] {
  return [...new Set(alerts.flatMap((a) => a.source_events))];
}

export async function getIncidentDetail(
  pool: Db,
  orgId: string,
  id: string,
): Promise<IncidentDetail | null> {
  const read = await readIncidentRows(pool, orgId, id);
  return read && detailOf(read.inc, read.alerts);
}

/** One alert of the org, as an incident's detail answers it, or null (SPEC-026 §Data contracts
 *  §3: an alert's status change answers the alert). */
export async function readAlert(db: Db, orgId: string, id: string): Promise<ResolvedAlert | null> {
  const r = await fromStore(() =>
    db.query<AlertRow>(
      `SELECT ${ALERT_COLS} FROM ingest.alerts WHERE alert_id = $1 AND org_id = $2`,
      [id, orgId],
    ),
  );
  const row = r.rows[0];
  return row ? mapAlert(row) : null;
}

/**
 * The report's read (SPEC-013 Amendment 2026-10-16): the incident's detail and the event ids
 * its alerts name, both from one read, so that the PDF's alert table and the timeline it
 * seals cannot disagree.
 */
export async function readIncidentForReport(
  pool: Pool,
  orgId: string,
  id: string,
): Promise<{ detail: IncidentDetail; eventIds: string[] } | null> {
  const read = await readIncidentRows(pool, orgId, id);
  return read && { detail: detailOf(read.inc, read.alerts), eventIds: sourceEventIds(read.alerts) };
}

/** The classes whose events alerts cite (ADR-0016 Amendment 2026-12-15, item 1). */
const PROCESS = 1007;
const NETWORK = 4001;
const LOGON = 3002;

/** A `cges_events` row as the drill's query reads it: every class's columns, as stored. The
 *  logon's `user_name` and `user_domain` are absent from a read that does not select them. */
interface TimelineRow {
  class_uid: number;
  event_id: string;
  agent_id: string;
  activity_id: number;
  event_time: string;
  process_pid: number;
  process_uid: string;
  process_name: string;
  image_file_name: string;
  process_parent_pid: number | null;
  src_ip: string;
  dst_ip: string;
  net_protocol: string;
  net_direction: string;
  src_port: number;
  dst_port: number;
  user_uid: string;
  user_name?: string;
  user_domain?: string;
  status_code: string;
  status_detail: string;
  auth_protocol: string;
  src_hostname: string;
  logon_type_id: number;
  status_id: number;
  auth_protocol_id: number;
  elevated_token: boolean | null;
}

/**
 * SPEC-010 Amendment 2026-12-15, item 1: a row mapped by its `class_uid`. A member of the
 * row's class carries its column as stored, "", 0 and a stored NULL included; a member of
 * another class is `null`, never the column's default and never absent, so that the row's
 * canonical form depends on its stored columns alone. A row of a class outside the three has
 * its common members alone.
 */
function mapTimelineEvent(r: TimelineRow): TimelineEvent {
  const cls = r.class_uid;
  const of = <T>(value: T, ...classes: number[]): T | null =>
    classes.includes(cls) ? value : null;
  return {
    class_uid: cls,
    event_id: r.event_id,
    agent_id: r.agent_id,
    activity_id: r.activity_id,
    event_time: r.event_time,
    process_pid: of(r.process_pid, PROCESS, NETWORK),
    process_uid: of(r.process_uid, PROCESS, NETWORK),
    process_name: of(r.process_name, PROCESS),
    image_file_name: of(r.image_file_name, PROCESS),
    process_parent_pid: of(r.process_parent_pid, PROCESS),
    src_ip: of(r.src_ip, NETWORK, LOGON),
    dst_ip: of(r.dst_ip, NETWORK),
    net_protocol: of(r.net_protocol, NETWORK),
    net_direction: of(r.net_direction, NETWORK),
    src_port: of(r.src_port, NETWORK),
    dst_port: of(r.dst_port, NETWORK),
    user_uid: of(r.user_uid, LOGON),
    // Not read for a viewer (item 4): `null` then, whatever the store holds.
    user_name: of(r.user_name ?? null, LOGON),
    user_domain: of(r.user_domain ?? null, LOGON),
    status_code: of(r.status_code, LOGON),
    status_detail: of(r.status_detail, LOGON),
    auth_protocol: of(r.auth_protocol, LOGON),
    src_hostname: of(r.src_hostname, LOGON),
    logon_type_id: of(r.logon_type_id, LOGON),
    status_id: of(r.status_id, LOGON),
    auth_protocol_id: of(r.auth_protocol_id, LOGON),
    elevated_token: of(r.elevated_token, LOGON),
  };
}

/** The drill's columns: §Operational §2 step 4's, with `class_uid` and the columns of classes
 *  4001 and 3002 (SPEC-010 Amendment 2026-12-15, item 2), but a logon's user name and domain. */
const TIMELINE_COLUMNS = `toString(event_id) AS event_id, toString(agent_id) AS agent_id,
             class_uid, activity_id, toString(time) AS event_time,
             process_pid, process_uid, process_name, image_file_name, process_parent_pid,
             src_ip, dst_ip, net_protocol, net_direction, src_port, dst_port,
             user_uid, status_code, status_detail, auth_protocol, src_hostname,
             logon_type_id, status_id, auth_protocol_id, elevated_token`;

/** A logon's user name and domain, which only a role that sees them reads (item 4). */
const USER_NAME_COLUMNS = "user_name, user_domain";

/**
 * SPEC-010 — the forensic event drill (step 1). Resolves an incident's grouped
 * alerts in Postgres (reusing the getIncidentDetail set-membership resolution),
 * gathers their `source_events`, flattens + dedups the event ids in TS (the repo's
 * canonical array handling — there is no array_agg/unnest precedent), and reads the
 * raw events from ClickHouse by event_id: the cross-store join `cges_events.event_id
 * = ANY(alerts.source_events)` (ADR-0015). Org-scoped on BOTH stores. Returns null
 * when the incident does not exist or is cross-org (the route → 404, no existence
 * oracle); an existing incident that resolves to no source_events returns
 * `{ events: [] }` (200), never 404. The route answers a malformed `:id` with 404
 * before calling this (SPEC-009 Amendment 2026-10-14 §1).
 *
 * `userNames` reads a logon's `user_name` and `user_domain`: an admin's and an analyst's
 * drill, and the export and the report, which only they request. By default, as a viewer's
 * drill, neither is read (SPEC-010 Amendment 2026-12-15, item 4).
 */
export async function getIncidentEventTimeline(
  pool: Pool,
  ch: ClickHouseClient,
  orgId: string,
  id: string,
  userNames = false,
): Promise<EventTimeline | null> {
  const read = await readIncidentRows(pool, orgId, id);
  if (!read) return null;
  return eventTimelineOf(ch, orgId, id, sourceEventIds(read.alerts), userNames);
}

/**
 * SPEC-010's read of an incident's events from ClickHouse, by the event ids its alerts
 * name: org-scoped, `FINAL`, in total order (time ASC, event_id ASC), with no class filter,
 * each row mapped by its class (SPEC-010 Amendment 2026-12-15, items 1 and 2). No ids, no
 * events and no ClickHouse read. `missing_cited_events` is the number of distinct ids no
 * returned row carries (item 3): a set difference, never the ids' count less the rows'.
 * `userNames` as `getIncidentEventTimeline`'s: without it the query names neither column, so
 * the api withholds them before ClickHouse is asked.
 */
export async function eventTimelineOf(
  ch: ClickHouseClient,
  orgId: string,
  id: string,
  eventIds: string[],
  userNames = false,
): Promise<EventTimeline> {
  if (eventIds.length === 0) return { incident_id: id, events: [], missing_cited_events: 0 };

  const columns = userNames ? `${TIMELINE_COLUMNS}, ${USER_NAME_COLUMNS}` : TIMELINE_COLUMNS;
  const rs = await fromStore(() =>
    ch.query({
      query: `
      SELECT ${columns}
      FROM cges_events FINAL
      WHERE org_id = {org:String}
        AND toString(event_id) IN ({ids:Array(String)})
      ORDER BY time ASC, event_id ASC
    `,
      query_params: { org: orgId, ids: eventIds },
      format: "JSONEachRow",
      clickhouse_settings: FINAL_EXCEPTION_AS_ROW,
    }),
  );
  // An exception ClickHouse raised after the first rows fails the read: a timeline cut short
  // is never answered, nor sealed by the export and the report (debt #193).
  const rows = await fromStore(() => clickHouseRows<TimelineRow>(rs));
  const events = rows.map(mapTimelineEvent);
  const returned = new Set(events.map((e) => e.event_id));
  const missing = new Set(eventIds.filter((e) => !returned.has(e))).size;
  return { incident_id: id, events, missing_cited_events: missing };
}

export async function listAlerts(
  pool: Pool,
  orgId: string,
  p: ListParams,
): Promise<Page<AlertListItem>> {
  checkListParams(p);
  const limit = clampLimit(p.limit);
  const where: string[] = ["org_id = $1"];
  const args: unknown[] = [orgId];
  if (p.status) {
    args.push(p.status);
    where.push(`status = $${args.length}`);
  }
  if (p.agentId) {
    args.push(p.agentId);
    where.push(`agent_id = $${args.length}`);
  }
  if (p.severityId) {
    args.push(Number(p.severityId));
    where.push(`severity_id = $${args.length}`);
  }
  // SPEC-031 §Data contracts §4: the suppressed alerts are left out unless asked for.
  if (p.suppressed === "only") where.push("suppression_id IS NOT NULL");
  else if (p.suppressed !== "include") where.push("suppression_id IS NULL");
  const cur = p.cursor ? decodeCursor(p.cursor) : null;
  if (cur) {
    args.push(cur.t, cur.id);
    where.push(
      `(event_time, alert_id) < ($${args.length - 1}::timestamptz, $${args.length}::uuid)`,
    );
  }
  args.push(limit + 1);
  const r = await fromStore(() =>
    pool.query<AlertRow & { agent_id: string }>(
      `SELECT ${ALERT_COLS}, agent_id FROM ingest.alerts WHERE ${where.join(" AND ")}
     ORDER BY event_time DESC, alert_id DESC LIMIT $${args.length}`,
      args,
    ),
  );
  const hasMore = r.rows.length > limit;
  const page = r.rows.slice(0, limit);
  const items: AlertListItem[] = page.map((row) => ({
    ...mapAlert(row),
    agent_id: row.agent_id,
    source_events: row.source_events,
  }));
  const last = page[page.length - 1];
  const next_cursor =
    hasMore && last ? encodeCursor({ t: last.event_time.toISOString(), id: last.alert_id }) : null;
  return { items, next_cursor };
}

interface PlaybookExecutionRow {
  execution_id: string;
  playbook_id: string;
  playbook_version: number;
  status: string;
  started_at: Date;
  finished_at: Date | null;
  chain_head: string | null;
  steps: PlaybookExecutionStep[];
}

/**
 * SPEC-022 §Data contracts §4 — the execution records of an incident, oldest first.
 * The org-scoped lookup of the incident comes first, as SPEC-010's step 1 does: an
 * absent or cross-org incident is `null`, which the route answers with 404. Every
 * store call goes through `fromStore` (SPEC-009 Amendment 2026-10-14 §3).
 */
export async function getIncidentPlaybookExecutions(
  pool: Pool,
  orgId: string,
  id: string,
): Promise<PlaybookExecutions | null> {
  const ir = await fromStore(() =>
    pool.query("SELECT 1 FROM ingest.incidents WHERE incident_id = $1 AND org_id = $2", [
      id,
      orgId,
    ]),
  );
  if (ir.rows.length === 0) return null;
  const er = await fromStore(() =>
    pool.query<PlaybookExecutionRow>(
      `SELECT execution_id, playbook_id, playbook_version, status, started_at, finished_at,
              chain_head, steps
         FROM ingest.playbook_executions
        WHERE incident_id = $1 AND org_id = $2
        ORDER BY started_at, execution_id`,
      [id, orgId],
    ),
  );
  const executions: PlaybookExecution[] = er.rows.map((row) => ({
    execution_id: row.execution_id,
    playbook_id: row.playbook_id,
    playbook_version: row.playbook_version,
    status: row.status,
    started_at: row.started_at.toISOString(),
    finished_at: row.finished_at ? row.finished_at.toISOString() : null,
    chain_head: row.chain_head,
    steps: row.steps,
  }));
  return { incident_id: id, executions };
}
