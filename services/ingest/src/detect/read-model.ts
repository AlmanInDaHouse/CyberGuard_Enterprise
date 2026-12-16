import { type ClickHouseClient, TupleParam } from "@clickhouse/client";
import { EXCEPTION_AS_ROW, clickHouseRows } from "../clickhouse-rows.js";
import { parseAddress } from "./address.js";
import { withClickHouse, withPool } from "./stores.js";
import {
  type DetectConfig,
  type DetectCursor,
  type NormalizedEvent,
  PARENT_LOOKBACK_SECONDS,
  SETTLE_MARGIN_MS,
} from "./types.js";

// SPEC-006 5b — the read-model. Reads CGES Process Activity (class_uid 1007),
// Network Activity (4001) and Authentication (3002) from ClickHouse cges_events
// forward by one per-org arrival cursor (SPEC-030 §Data contracts §1, amending
// SPEC-018 §Operational §1 by scope; ADR-0012 Amendment 2026-10-09), normalizes
// each row into an event of its class (SPEC-030 §2), resolves each process child's
// parent image per child (SPEC-016 §Operational §1, amending SPEC-006 §Operational
// §2 by scope), and manages the Postgres detect_watermark cursor. It does NOT
// evaluate rules (engine.ts), score (scorer.ts), or persist alerts (alerts.ts);
// runDetectionCycle (index.ts) wires those steps together.
//
// NOTE on aliasing: the projected timestamp is aliased `event_time`, NOT `time`.
// Aliasing `toString(time) AS time` would shadow the DateTime64 `time` column in
// the WHERE clause (ClickHouse resolves the String alias there), producing
// "No operation greater between String and DateTime64". For the same reason the
// forward read projects `event_id` and `arrived_at` unaliased: its WHERE and
// ORDER BY must compare and order the UUID and DateTime64 columns themselves.

/** The cursor before any read; mirrors the detect_watermark column defaults (0007). */
const CURSOR_START: DetectCursor = {
  arrivedAt: "1970-01-01 00:00:00.000",
  eventId: "00000000-0000-0000-0000-000000000000",
};

/**
 * A row of the forward read: the columns of SPEC-030 §Data contracts §1, which every
 * class carries, at their defaults where the class does not set them (SPEC-019,
 * SPEC-020 §Data contracts).
 */
interface ReadRow {
  event_id: string;
  agent_id: string;
  class_uid: number;
  activity_id: number;
  process_pid: number;
  process_uid: string;
  process_name: string;
  image_file_name: string;
  process_parent_pid: number | null;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  net_protocol: string;
  net_direction: string;
  logon_type_id: number;
  status_id: number;
  status_code: string;
  status_detail: string;
  auth_protocol: string;
  src_hostname: string;
  user_uid: string;
  user_name: string;
  event_time: string;
  arrived_at: string;
}

/** A row of class 1007 that carries a parent pid: a child whose parent the read resolves. */
type ChildRow = ReadRow & { process_parent_pid: number };

/** One forward read: its events, and the cursor of its last row. */
export interface ReadBatch {
  events: NormalizedEvent[];
  /** The `(arrived_at, event_id)` of the last row returned; null when the read was empty. */
  cursor: DetectCursor | null;
}

/** A candidate parent: a Launch of one of the batch's (agent, parent pid) pairs inside the look-back. */
interface LaunchRow {
  agent_id: string;
  process_pid: number;
  process_uid: string;
  image_file_name: string;
  event_time: string;
}

/** A candidate's row as the Launches query names it (resolveParents' note on the names). */
interface LaunchQueryRow {
  launch_agent: string;
  launch_pid: number;
  launch_uid: string;
  launch_image: string;
  event_time: string;
}

/** A Terminate of one of the batch's pairs, matched to a candidate by process_uid (ADR-0011 §6). */
interface TerminateRow {
  terminate_agent: string;
  terminate_uid: string;
  event_time: string;
}

function processKey(agentId: string, pid: number): string {
  return `${agentId}:${pid}`;
}

function uidKey(agentId: string, uid: string): string {
  return `${agentId}/${uid}`;
}

/**
 * `time` ("YYYY-MM-DD HH:MM:SS.fffffffff", as ClickHouse prints a DateTime64(9))
 * minus whole `seconds`, in the same form, so the two compare lexicographically.
 */
function minusSeconds(time: string, seconds: number): string {
  const ms = Date.parse(`${time.slice(0, 10)}T${time.slice(11, 19)}Z`) - seconds * 1000;
  const iso = new Date(ms).toISOString();
  return `${iso.slice(0, 10)} ${iso.slice(11, 19)}${time.slice(19)}`;
}

/**
 * Read the next batch of events of classes 1007, 4001 and 3002 after `cursor`, in
 * arrival order (SPEC-030 §Data contracts §1, amending SPEC-018 §Operational §1 by
 * scope): the rows whose `(arrived_at, event_id)` is after the cursor and whose
 * `arrived_at` is at least the settle margin older than ClickHouse's `now64(3)`
 * (§2), ordered by `(arrived_at, event_id)`, at most `limit` of the three classes
 * together. No other class is read: a class that flows later is read only when a
 * SPEC adds it. No FINAL: a resent event is a later row and is read again; the
 * dedup_key makes a repeated match a no-op (§3). The lower bound on `arrived_at`
 * is a predicate of its own beside the tuple comparison, which is what lets the
 * ix_arrived_at index prune (§7). The margin is measured on ClickHouse's clock,
 * the one that assigned `arrived_at`, never on this host's.
 *
 * The returned cursor is the `(arrived_at, event_id)` of the last row, whatever its
 * class, as ClickHouse returned it: ClickHouse orders and compares the pair, and
 * this service never orders `event_id` values itself. Each row becomes an event of
 * its class (normalize); a process event carries its resolved `parentImage` (null
 * when no parent resolves — see resolveParents).
 *
 * Column names are read VERBATIM from cges_events (process_pid, image_file_name,
 * src_ip, logon_type_id, …), NEVER the OCSF names (cmd_line / file / user /
 * parent_process), which are not columns. Not projected: process_command_line and
 * subject_user_sid, structurally empty in v0.1 (roadmap §B2 adds the command line),
 * and a logon's user_domain, elevated_token and auth_protocol_id, which no rule field
 * reads (SPEC-030 §Data contracts §1). A logon's user_uid and user_name are projected
 * for SPEC-031's suppressions and matched attributes alone (its §Operational §2 step
 * 2); no rule field reads them either.
 */
export async function readNewEvents(
  config: DetectConfig,
  cursor: DetectCursor,
  limit: number,
): Promise<ReadBatch> {
  return withClickHouse(config, async (ch) => {
    const readRs = await ch.query({
      query: `
        SELECT event_id, toString(agent_id) AS agent_id, class_uid, activity_id,
               process_pid, process_uid, process_name, image_file_name, process_parent_pid,
               src_ip, src_port, dst_ip, dst_port, net_protocol, net_direction,
               logon_type_id, status_id, status_code, status_detail, auth_protocol,
               src_hostname, user_uid, user_name, toString(time) AS event_time, arrived_at
        FROM cges_events
        WHERE org_id = {org:String}
          AND class_uid IN (1007, 4001, 3002)
          AND arrived_at >= {cursorAt:DateTime64(3, 'UTC')}
          AND (arrived_at, event_id) > ({cursorAt:DateTime64(3, 'UTC')}, {cursorId:UUID})
          AND arrived_at <= subtractMilliseconds(now64(3), {settle:UInt32})
        ORDER BY arrived_at ASC, event_id ASC
        LIMIT {batch:UInt32}
      `,
      query_params: {
        org: config.orgId,
        cursorAt: cursor.arrivedAt,
        cursorId: cursor.eventId,
        settle: config.settleMarginMs ?? SETTLE_MARGIN_MS,
        batch: limit,
      },
      format: "JSONEachRow",
      clickhouse_settings: EXCEPTION_AS_ROW,
    });
    // An exception ClickHouse raised after the first rows fails the read, and the cycle with
    // it: neither the cursor nor a parent is taken from a result cut short (debt #193).
    const rows = await clickHouseRows<ReadRow>(readRs);
    const last = rows.at(-1);
    if (last === undefined) return { events: [], cursor: null };

    // Parent resolution's children are the batch's rows of class 1007 that carry a
    // parent pid; a row of class 4001 or 3002 is neither a child nor a parent.
    const children = rows.filter(
      (r): r is ChildRow => r.class_uid === 1007 && r.process_parent_pid !== null,
    );
    const parentImages = await resolveParents(ch, config, children);

    const events = rows.map((row) => normalize(row, parentImages));
    return { events, cursor: { arrivedAt: last.arrived_at, eventId: last.event_id } };
  });
}

/** A string column's value, or null when it is '' (SPEC-030 §Data contracts §2). */
const orNull = (value: string): string | null => (value === "" ? null : value);

/** An address column's value, or null when it is '' or does not parse as an address. */
const addressOrNull = (value: string): string | null =>
  parseAddress(value) === null ? null : value;

/**
 * One row as the normalized event of its class (SPEC-030 §Data contracts §2), told
 * apart by `class_uid`. `parentImages` holds each process child's resolved parent
 * image by its row.
 */
function normalize(
  row: ReadRow,
  parentImages: ReadonlyMap<ReadRow, string | null>,
): NormalizedEvent {
  const base = {
    eventId: row.event_id,
    agentId: row.agent_id,
    activityId: row.activity_id,
    time: row.event_time,
  };
  if (row.class_uid === 4001) {
    return {
      ...base,
      classUid: 4001,
      pid: row.process_pid,
      uid: orNull(row.process_uid),
      direction: row.net_direction,
      srcIp: addressOrNull(row.src_ip),
      srcPort: row.src_port,
      dstIp: addressOrNull(row.dst_ip),
      dstPort: row.dst_port,
      protocol: orNull(row.net_protocol),
    };
  }
  if (row.class_uid === 3002) {
    return {
      ...base,
      classUid: 3002,
      statusId: row.status_id,
      logonTypeId: row.logon_type_id,
      statusCode: orNull(row.status_code),
      statusDetail: orNull(row.status_detail),
      srcIp: addressOrNull(row.src_ip),
      srcHostname: orNull(row.src_hostname),
      authProtocol: orNull(row.auth_protocol),
      // SPEC-031's, outside the rule vocabulary (§Operational §2 step 2).
      userUid: orNull(row.user_uid),
      userName: orNull(row.user_name),
    };
  }
  return {
    ...base,
    classUid: 1007,
    pid: row.process_pid,
    uid: row.process_uid,
    processName: row.process_name,
    imageFileName: row.image_file_name,
    parentPid: row.process_parent_pid,
    parentImage: parentImages.get(row) ?? null,
  };
}

/**
 * Parent resolution, per child (SPEC-016 §Operational §1). For each child R is
 * the most recent Launch with the child's agent_id, process_pid = the child's
 * process_parent_pid, and child.time - PARENT_LOOKBACK_SECONDS <= R.time <=
 * child.time; the child's parent image is R.image_file_name, or null when there
 * is no such R or R's own Terminate (same agent_id and process_uid) is earlier
 * than the child. An empty process_uid matches no Terminate. Independent of the
 * watermark: the parent may have launched in an earlier batch.
 *
 * Two queries serve the whole batch, both selecting by its (agent_id, parent pid)
 * pairs across [oldest child - look-back, newest child]: the candidate Launches,
 * and the Terminates, each matched here to a candidate by process_uid (SPEC-016
 * Amendment 2026-12-06). What they send is bounded by the batch, at most one pair
 * per child, never by the rows another query returned. Each collapses a resend's
 * copies by event with GROUP BY event_id, not FINAL (SPEC-018 Amendment
 * 2026-12-06, which records what each form read). Each child then picks its
 * own R, so a later reuse of the parent's pid in the same batch never replaces it.
 * A parent that started before the agent's ETW session was never captured and
 * resolves to null (SPEC-006 §Operational §2, unchanged). The children are the
 * batch's rows of class 1007 that carry a parent pid, and both queries select
 * `class_uid = 1007`: a row of class 4001, whose `activity_id` 1 means Open, is
 * never a candidate (SPEC-030 §Data contracts §1). A batch with no child runs
 * neither query. Returns each child's parent image by its row, never by its event
 * id: a row that reuses another's event id, an enrolled agent's forgery among them,
 * resolves from its own agent and parent pid and never lends the other row its parent.
 */
async function resolveParents(
  ch: ClickHouseClient,
  config: DetectConfig,
  children: ChildRow[],
): Promise<Map<ChildRow, string | null>> {
  if (children.length === 0) return new Map();

  // The batch's pairs, each once: the only list either query sends.
  const pairs = new Map<string, TupleParam>();
  for (const c of children) {
    const key = processKey(c.agent_id, c.process_parent_pid);
    if (!pairs.has(key)) pairs.set(key, new TupleParam([c.agent_id, c.process_parent_pid]));
  }
  const times = children.map((c) => c.event_time);
  const oldestChild = times.reduce((a, b) => (a < b ? a : b));
  const newestChild = times.reduce((a, b) => (a > b ? a : b));
  const span = {
    org: config.orgId,
    pairs: [...pairs.values()],
    lo: oldestChild,
    hi: newestChild,
    lookback: PARENT_LOOKBACK_SECONDS,
  };
  const inSpan = `
        AND (agent_id, process_pid) IN ({pairs:Array(Tuple(UUID, UInt32))})
        AND time >= subtractSeconds(parseDateTime64BestEffort({lo:String}, 9, 'UTC'), {lookback:UInt32})
        AND time <= parseDateTime64BestEffort({hi:String}, 9, 'UTC')`;

  // Neither query needs the other's rows, so they run together. Each collapses a resend's
  // copies by event, GROUP BY event_id with each column it selects taken by
  // argMax(_, arrived_at), not FINAL (ADR-0012 §2 and its Amendment 2026-12-06, SPEC-018
  // Amendment 2026-12-06): under FINAL each read every column it selects over the org's
  // look-back day before its filter, whose columns no part of the table's order holds. The
  // filter reads the event's own columns, the same in every copy, so it keeps every copy of
  // an event or none. Each aggregate takes a name of its own (launch_*, terminate_*): an
  // alias that named a column (agent_id, process_pid, time, process_uid) would stand for that
  // column in the filter (the NOTE on aliasing, above). JSONEachRow writes a UUID as text.
  const [launchRs, terminateRs] = await Promise.all([
    ch.query({
      query: `
        SELECT argMax(agent_id, arrived_at) AS launch_agent,
               argMax(process_pid, arrived_at) AS launch_pid,
               argMax(process_uid, arrived_at) AS launch_uid,
               argMax(image_file_name, arrived_at) AS launch_image,
               argMax(time, arrived_at) AS launch_time,
               toString(launch_time) AS event_time
        FROM cges_events
        WHERE org_id = {org:String}
          AND class_uid = 1007
          AND activity_id = 1${inSpan}
        GROUP BY event_id
        ORDER BY launch_time ASC
      `,
      query_params: span,
      format: "JSONEachRow",
      clickhouse_settings: EXCEPTION_AS_ROW,
    }),
    ch.query({
      query: `
        SELECT argMax(agent_id, arrived_at) AS terminate_agent,
               argMax(process_uid, arrived_at) AS terminate_uid,
               toString(argMax(time, arrived_at)) AS event_time
        FROM cges_events
        WHERE org_id = {org:String}
          AND class_uid = 1007
          AND activity_id = 2
          AND process_uid != ''${inSpan}
        GROUP BY event_id
      `,
      query_params: span,
      format: "JSONEachRow",
      clickhouse_settings: EXCEPTION_AS_ROW,
    }),
  ]);
  // Both results are read whole, together: a candidate list cut short by an exception
  // ClickHouse raised after its first rows fails the read rather than resolving a child to
  // another parent (debt #193), and the other result is still consumed.
  const [launchRows, terminateRows] = await Promise.all([
    clickHouseRows<LaunchQueryRow>(launchRs),
    clickHouseRows<TerminateRow>(terminateRs),
  ]);
  const launches: LaunchRow[] = launchRows.map((r) => ({
    agent_id: r.launch_agent,
    process_pid: r.launch_pid,
    process_uid: r.launch_uid,
    image_file_name: r.launch_image,
    event_time: r.event_time,
  }));

  // Candidate Launches per (agent, pid), ascending by time.
  const launchesByProcess = new Map<string, LaunchRow[]>();
  for (const l of launches) {
    const key = processKey(l.agent_id, l.process_pid);
    const list = launchesByProcess.get(key);
    if (list === undefined) launchesByProcess.set(key, [l]);
    else list.push(l);
  }

  // Earliest Terminate per (agent, process_uid). Terminates of the pairs' other
  // processes come back too; no candidate's process_uid matches them.
  const firstTerminate = new Map<string, string>();
  for (const t of terminateRows) {
    const key = uidKey(t.terminate_agent, t.terminate_uid);
    const seen = firstTerminate.get(key);
    if (seen === undefined || t.event_time < seen) firstTerminate.set(key, t.event_time);
  }

  const parentOf = (c: ChildRow): string | null => {
    const candidates = launchesByProcess.get(processKey(c.agent_id, c.process_parent_pid)) ?? [];
    // The most recent Launch at or before the child, inside the look-back.
    const parent = candidates.findLast((l) => l.event_time <= c.event_time);
    if (parent === undefined) return null;
    if (parent.event_time < minusSeconds(c.event_time, PARENT_LOOKBACK_SECONDS)) return null;
    // A candidate that terminated before the child cannot be its parent.
    if (parent.process_uid !== "") {
      const terminated = firstTerminate.get(uidKey(parent.agent_id, parent.process_uid));
      if (terminated !== undefined && terminated < c.event_time) return null;
    }
    return parent.image_file_name;
  };
  // Each row resolves on its own; a resent child's copies, whose columns are the same,
  // resolve alike.
  return new Map(children.map((c) => [c, parentOf(c)]));
}

/** Read the per-org cursor (SPEC-018 §Data contracts); the start when no row exists yet. */
export async function getCursor(config: DetectConfig): Promise<DetectCursor> {
  return withPool(config, async (pool) => {
    const r = await pool.query<{ last_arrived_at: string; last_event_id: string }>(
      "SELECT last_arrived_at, last_event_id FROM detect_watermark WHERE org_id = $1",
      [config.orgId],
    );
    const row = r.rows[0];
    if (row === undefined) return CURSOR_START;
    return { arrivedAt: row.last_arrived_at, eventId: row.last_event_id };
  });
}

/** Advance the per-org cursor to `cursor`, the last row of a processed batch. */
export async function advanceCursor(config: DetectConfig, cursor: DetectCursor): Promise<void> {
  return withPool(config, async (pool) => {
    await pool.query(
      `INSERT INTO detect_watermark (org_id, last_arrived_at, last_event_id, updated_at)
       VALUES ($1, $2, $3, now())
       ON CONFLICT (org_id) DO UPDATE
         SET last_arrived_at = excluded.last_arrived_at,
             last_event_id = excluded.last_event_id,
             updated_at = now()`,
      [config.orgId, cursor.arrivedAt, cursor.eventId],
    );
  });
}
