import { type ClickHouseClient, TupleParam } from "@clickhouse/client";
import type { AiEvent } from "../filter/index.js";
import { EXCEPTION_AS_ROW, clickHouseRows } from "./clickhouse.js";
import type { Cursor } from "./switches.js";

/**
 * SPEC-039 §Operational §1.1: the forward read of the view `cges_events`, with the parent's image of
 * a process and the process of a connection. The service's own copy of detection's read-model
 * (`services/ingest/src/detect/read-model.ts`; SPEC-016, SPEC-018, SPEC-030 and SPEC-034), over the
 * view's columns (§Data contracts §3).
 *
 * On aliases: the time as text is `event_time` and not `time`. `toString(time) AS time` would stand
 * for the column in the WHERE, and ClickHouse has no order between a String and a DateTime64. For
 * the same reason the forward read selects `event_id` and `arrived_at` with no alias: its WHERE and
 * ORDER BY compare the UUID and the DateTime64 themselves.
 */

/** At most this many rows a read, of the three classes together. */
export const BATCH_ROWS = 1000;

/**
 * The read stays this far behind ClickHouse's clock, the one that wrote `arrived_at`, so that the
 * cursor does not pass an insert still in flight.
 */
export const SETTLE_MARGIN_MS = 5000;

/** A parent, or a connection's process, started at most this long before (SPEC-016 §Operational §1). */
const LOOKBACK_SECONDS = 86_400;

/** An event of the read, with what the filter does not take. */
export interface StoredEvent {
  eventId: string;
  agentId: string;
  /** When it happened: `YYYY-MM-DD HH:MM:SS.nnnnnnnnn`, UTC, as ClickHouse prints it. */
  time: string;
  /** When it arrived: the same, to the millisecond. */
  arrivedAt: string;
  /** What its agent enrolled as (SPEC-042 §Data contracts §2). Beside the event and never in it, which
   *  is the filter's own declaration: one member more there ends what the triage's exam is of. */
  platform: string;
  event: AiEvent;
}

export interface EventBatch {
  /** In the order they arrived. An end of a process is among them. */
  events: StoredEvent[];
  /** The last row's place, or `null` when nothing was read. */
  cursor: Cursor | null;
  /** Whether as many came as were asked for, so that there may be more. */
  full: boolean;
}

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
  process_command_line: string;
  process_user_uid: string;
  process_cmd_line_redacted: boolean;
  process_cmd_line_possibly_truncated: boolean;
  process_kernel_record_unavailable: boolean;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  net_protocol: string;
  net_direction: string;
  user_uid: string;
  user_name: string;
  user_domain: string;
  logon_type_id: number;
  status_id: number;
  status_code: string;
  status_detail: string;
  auth_protocol: string;
  src_hostname: string;
  platform: string;
  event_time: string;
  arrived_at: string;
}

/** A process whose parent the read resolves. */
type ChildRow = ReadRow & { process_parent_pid: number };

/** A start of one of the batch's processes, as the query names it (`launch_*`, below). */
interface LaunchRow {
  launch_agent: string;
  launch_pid: number;
  launch_uid: string;
  launch_image: string;
  launch_name: string;
  event_time: string;
}

interface TerminateRow {
  terminate_agent: string;
  terminate_uid: string;
  event_time: string;
}

/** A connection's process: the image and the name of its start. */
interface Actor {
  image: string;
  name: string;
}

const PROCESS = 1007;
const NETWORK = 4001;
/** A process's start, and a connection's opening. */
const LAUNCH = 1;

const processKey = (agentId: string, pid: number): string => `${agentId}:${pid}`;
const uidKey = (agentId: string, uid: string): string => `${agentId}/${uid}`;

/** `time` less whole seconds, in the same form, so that the two compare as text. */
function minusSeconds(time: string, seconds: number): string {
  const ms = Date.parse(`${time.slice(0, 10)}T${time.slice(11, 19)}Z`) - seconds * 1000;
  const iso = new Date(ms).toISOString();
  return `${iso.slice(0, 10)} ${iso.slice(11, 19)}${time.slice(19)}`;
}

/**
 * The next events of an org after `cursor`, in the order they arrived. The bound on `arrived_at`
 * stands beside the tuple's comparison because it alone lets the index `ix_arrived_at` leave parts
 * out (SPEC-018 §Operational §7). A resent event is a later row and is read again. No `FINAL`: a
 * view ignores the word, and the read wants every arrival.
 *
 * Any result that ClickHouse cut short fails the read, so that no cursor comes of it and no process
 * gets another parent than its own.
 */
export async function readNewEvents(
  ch: ClickHouseClient,
  orgId: string,
  cursor: Cursor,
  options: { limit?: number; settleMs?: number } = {},
): Promise<EventBatch> {
  const limit = options.limit ?? BATCH_ROWS;
  const rows = await clickHouseRows<ReadRow>(
    await ch.query({
      query: `
        SELECT event_id, toString(agent_id) AS agent_id, class_uid, activity_id,
               process_pid, process_uid, process_name, image_file_name, process_parent_pid,
               process_command_line, process_user_uid, process_cmd_line_redacted,
               process_cmd_line_possibly_truncated, process_kernel_record_unavailable,
               src_ip, src_port, dst_ip, dst_port, net_protocol, net_direction,
               user_uid, user_name, user_domain, logon_type_id, status_id, status_code,
               status_detail, auth_protocol, src_hostname, platform,
               toString(time) AS event_time, arrived_at
        FROM cges_events
        WHERE org_id = {org:String}
          AND class_uid IN (1007, 4001, 3002)
          AND arrived_at >= {cursorAt:DateTime64(3, 'UTC')}
          AND (arrived_at, event_id) > ({cursorAt:DateTime64(3, 'UTC')}, {cursorId:UUID})
          AND arrived_at <= subtractMilliseconds(now64(3), {settle:UInt32})
        ORDER BY arrived_at ASC, event_id ASC
        LIMIT {batch:UInt32}`,
      query_params: {
        org: orgId,
        cursorAt: cursor.arrivedAt,
        cursorId: cursor.eventId,
        settle: options.settleMs ?? SETTLE_MARGIN_MS,
        batch: limit,
      },
      format: "JSONEachRow",
      clickhouse_settings: EXCEPTION_AS_ROW,
    }),
  );
  const last = rows.at(-1);
  if (last === undefined) return { events: [], cursor: null, full: false };

  // An end of a process is passed over with no mark, so nobody needs its parent. A connection with
  // no uid was seen before its process's start was, and a start stored for its pid is another's.
  const children = rows.filter(
    (r): r is ChildRow =>
      r.class_uid === PROCESS && r.activity_id === LAUNCH && r.process_parent_pid !== null,
  );
  const connections = rows.filter((r) => r.class_uid === NETWORK && r.process_uid !== "");
  const { parents, actors } = await resolveProcesses(ch, orgId, children, connections);
  return {
    events: rows.map((row) => stored(row, parents.get(row) ?? null, actors.get(row) ?? null)),
    cursor: { arrivedAt: last.arrived_at, eventId: last.event_id },
    full: rows.length >= limit,
  };
}

/** A row as the filter takes it. The columns of another class are left out, not sent empty. */
function stored(row: ReadRow, parent: string | null, actor: Actor | null): StoredEvent {
  const base = {
    eventId: row.event_id,
    agentId: row.agent_id,
    time: row.event_time,
    arrivedAt: row.arrived_at,
    platform: row.platform,
  };
  const kind = { class_uid: row.class_uid, activity_id: row.activity_id };
  if (row.class_uid === PROCESS) {
    return {
      ...base,
      event: {
        ...kind,
        process_name: row.process_name,
        image_file_name: row.image_file_name,
        parent_image: parent,
        process_command_line: row.process_command_line,
        process_user_uid: row.process_user_uid,
        process_cmd_line_redacted: row.process_cmd_line_redacted,
        process_cmd_line_possibly_truncated: row.process_cmd_line_possibly_truncated,
        process_kernel_record_unavailable: row.process_kernel_record_unavailable,
      },
    };
  }
  if (row.class_uid === NETWORK) {
    return {
      ...base,
      event: {
        ...kind,
        process_name: actor?.name ?? null,
        image_file_name: actor?.image ?? null,
        src_ip: row.src_ip,
        src_port: row.src_port,
        dst_ip: row.dst_ip,
        dst_port: row.dst_port,
        net_protocol: row.net_protocol,
        net_direction: row.net_direction,
      },
    };
  }
  return {
    ...base,
    event: {
      ...kind,
      user_uid: row.user_uid,
      user_name: row.user_name,
      user_domain: row.user_domain,
      logon_type_id: row.logon_type_id,
      status_id: row.status_id,
      status_code: row.status_code,
      status_detail: row.status_detail,
      auth_protocol: row.auth_protocol,
      src_ip: row.src_ip,
      src_hostname: row.src_hostname,
    },
  };
}

/**
 * The parent of each process and the process of each connection, by the row and never by the event's
 * id: an agent that sends another's id gets its own process and lends the other row nothing.
 *
 * A process's parent is the last start of its parent's pid on its agent, at or before it and at most
 * a day old, unless that one ended before the child started. A connection's process is the last start
 * with its agent, pid and uid in the same bounds; the uid names the process itself, so no end is
 * looked up. None that fits reads `null`: a parent that started before the agent did, among others.
 *
 * Two queries serve the batch, and both take its (agent, pid) pairs, so what they ask is bounded by
 * the batch. Each brings a resent event's copies together with GROUP BY event_id and argMax over the
 * arrival. Each value has a name of its own (`launch_*`, `terminate_*`): one named as a column would
 * stand for the column in the filter.
 */
async function resolveProcesses(
  ch: ClickHouseClient,
  orgId: string,
  children: ChildRow[],
  connections: ReadRow[],
): Promise<{ parents: Map<ReadRow, string | null>; actors: Map<ReadRow, Actor | null> }> {
  if (children.length === 0 && connections.length === 0) {
    return { parents: new Map(), actors: new Map() };
  }
  const childPairs = new Map<string, TupleParam>();
  for (const c of children) {
    childPairs.set(
      processKey(c.agent_id, c.process_parent_pid),
      new TupleParam([c.agent_id, c.process_parent_pid]),
    );
  }
  const launchPairs = new Map(childPairs);
  for (const c of connections) {
    launchPairs.set(
      processKey(c.agent_id, c.process_pid),
      new TupleParam([c.agent_id, c.process_pid]),
    );
  }
  const span = (rows: readonly ReadRow[], pairs: Map<string, TupleParam>) => {
    const times = rows.map((r) => r.event_time);
    return {
      org: orgId,
      pairs: [...pairs.values()],
      lo: times.reduce((a, b) => (a < b ? a : b)),
      hi: times.reduce((a, b) => (a > b ? a : b)),
      lookback: LOOKBACK_SECONDS,
    };
  };
  const inSpan = `
          AND (agent_id, process_pid) IN ({pairs:Array(Tuple(UUID, UInt32))})
          AND time >= subtractSeconds(parseDateTime64BestEffort({lo:String}, 9, 'UTC'), {lookback:UInt32})
          AND time <= parseDateTime64BestEffort({hi:String}, 9, 'UTC')`;

  const launchQuery = ch.query({
    query: `
        SELECT argMax(agent_id, arrived_at) AS launch_agent,
               argMax(process_pid, arrived_at) AS launch_pid,
               argMax(process_uid, arrived_at) AS launch_uid,
               argMax(image_file_name, arrived_at) AS launch_image,
               argMax(process_name, arrived_at) AS launch_name,
               argMax(time, arrived_at) AS launch_time,
               toString(launch_time) AS event_time
        FROM cges_events
        WHERE org_id = {org:String}
          AND class_uid = 1007
          AND activity_id = 1${inSpan}
        GROUP BY event_id
        ORDER BY launch_time ASC`,
    query_params: span([...children, ...connections], launchPairs),
    format: "JSONEachRow",
    clickhouse_settings: EXCEPTION_AS_ROW,
  });
  const terminateQuery =
    children.length === 0
      ? null
      : ch.query({
          query: `
        SELECT argMax(agent_id, arrived_at) AS terminate_agent,
               argMax(process_uid, arrived_at) AS terminate_uid,
               toString(argMax(time, arrived_at)) AS event_time
        FROM cges_events
        WHERE org_id = {org:String}
          AND class_uid = 1007
          AND activity_id = 2
          AND process_uid != ''${inSpan}
        GROUP BY event_id`,
          query_params: span(children, childPairs),
          format: "JSONEachRow",
          clickhouse_settings: EXCEPTION_AS_ROW,
        });
  const [launchRs, terminateRs] = await Promise.all([launchQuery, terminateQuery]);
  // Both are read whole, together: when one was cut short the other is consumed all the same.
  const [launches, terminates] = await Promise.all([
    clickHouseRows<LaunchRow>(launchRs),
    terminateRs === null ? [] : clickHouseRows<TerminateRow>(terminateRs),
  ]);

  const byProcess = new Map<string, LaunchRow[]>();
  for (const l of launches) {
    const key = processKey(l.launch_agent, l.launch_pid);
    const list = byProcess.get(key);
    if (list === undefined) byProcess.set(key, [l]);
    else list.push(l);
  }
  const ended = new Map<string, string>();
  for (const t of terminates) {
    const key = uidKey(t.terminate_agent, t.terminate_uid);
    const seen = ended.get(key);
    if (seen === undefined || t.event_time < seen) ended.set(key, t.event_time);
  }

  const parentOf = (c: ChildRow): string | null => {
    const parent = byProcess
      .get(processKey(c.agent_id, c.process_parent_pid))
      ?.findLast((l) => l.event_time <= c.event_time);
    if (parent === undefined) return null;
    if (parent.event_time < minusSeconds(c.event_time, LOOKBACK_SECONDS)) return null;
    if (parent.launch_uid !== "") {
      const end = ended.get(uidKey(parent.launch_agent, parent.launch_uid));
      if (end !== undefined && end < c.event_time) return null;
    }
    return parent.launch_image;
  };
  const actorOf = (c: ReadRow): Actor | null => {
    const start = byProcess
      .get(processKey(c.agent_id, c.process_pid))
      ?.findLast(
        (l) =>
          l.launch_uid === c.process_uid &&
          l.event_time <= c.event_time &&
          l.event_time >= minusSeconds(c.event_time, LOOKBACK_SECONDS),
      );
    return start === undefined ? null : { image: start.launch_image, name: start.launch_name };
  };
  return {
    parents: new Map(children.map((c) => [c, parentOf(c)])),
    actors: new Map(connections.map((c) => [c, actorOf(c)])),
  };
}
