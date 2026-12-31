import { type ClickHouseClient, TupleParam } from "@clickhouse/client";
import { EXCEPTION_AS_ROW, clickHouseRows } from "../clickhouse-rows.js";
import { type IpAddress, parseAddress } from "./address.js";
import { ruleClassUid } from "./catalog.js";
import { timeNanos } from "./correlate.js";
import { correlationValue } from "./engine.js";
import { withClickHouse, withPool } from "./stores.js";
import {
  type DetectConfig,
  type DetectCursor,
  type NormalizedEvent,
  PARENT_LOOKBACK_SECONDS,
  SETTLE_MARGIN_MS,
  type SigmaRule,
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
  logon_type_id: number;
  status_id: number;
  status_code: string;
  status_detail: string;
  auth_protocol: string;
  src_hostname: string;
  user_uid: string;
  user_name: string;
  /** SPEC-042 §Data contracts §2. */
  platform: string;
  event_time: string;
  arrived_at: string;
}

/** A row of class 1007 that carries a parent pid: a child whose parent the read resolves. */
type ChildRow = ReadRow & { process_parent_pid: number };

/** A connection's actor, from the Launch of its pid and uid (SPEC-034 §Data contracts §1). */
interface Actor {
  image: string;
  name: string;
}

/** One forward read: its events, and the cursor of its last row. */
export interface ReadBatch {
  events: NormalizedEvent[];
  /** The `(arrived_at, event_id)` of the last row returned; null when the read was empty. */
  cursor: DetectCursor | null;
}

/**
 * A candidate Launch: one of the batch's (agent, parent pid) pairs, or of its connections'
 * (agent, pid) pairs, inside the look-back.
 */
interface LaunchRow {
  agent_id: string;
  process_pid: number;
  process_uid: string;
  image_file_name: string;
  process_name: string;
  event_time: string;
}

/** A candidate's row as the Launches query names it (resolveProcesses' note on the names). */
interface LaunchQueryRow {
  launch_agent: string;
  launch_pid: number;
  launch_uid: string;
  launch_image: string;
  launch_name: string;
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
 * when no parent resolves — see resolveProcesses), and a connection the image and
 * process name of its actor (SPEC-034 §Data contracts §1; null when none resolves).
 *
 * Column names are read VERBATIM from cges_events (process_pid, image_file_name,
 * src_ip, logon_type_id, …), NEVER the OCSF names (cmd_line / file / user /
 * parent_process), which are not columns. A process's command line, its user's SID and
 * their three markers are projected for class 1007 (SPEC-021 §Data contracts §6): they live
 * in the cycle's memory alone, a rule reads the line and no other of them (SPEC-040 §Data
 * contracts §1), and no alert, incident, notification, playbook record or log line takes them. Not projected: subject_user_sid,
 * which holds nothing (ADR-0020 §3), and a logon's user_domain, elevated_token and
 * auth_protocol_id, which no rule field reads (SPEC-030 §Data contracts §1). A logon's
 * user_uid and user_name are projected for SPEC-031's suppressions and matched attributes
 * alone (its §Operational §2 step 2); no rule field reads them either. The platform the row's agent
 * enrolled as is projected for every class: a rule reads its own's alone (SPEC-042 §Data contracts §5).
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
               process_command_line, process_user_uid, process_cmd_line_redacted,
               process_cmd_line_possibly_truncated, process_kernel_record_unavailable,
               src_ip, src_port, dst_ip, dst_port, net_protocol, net_direction,
               logon_type_id, status_id, status_code, status_detail, auth_protocol,
               src_hostname, user_uid, user_name, platform, toString(time) AS event_time,
               arrived_at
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
    // parent pid; a row of class 4001 or 3002 is neither a child nor a parent. A row of class
    // 4001 with a uid is a connection whose actor the Launches query resolves too (SPEC-034
    // §Data contracts §1).
    const children = rows.filter(
      (r): r is ChildRow => r.class_uid === 1007 && r.process_parent_pid !== null,
    );
    const connections = rows.filter((r) => r.class_uid === 4001 && r.process_uid !== "");
    const { parentImages, actors } = await resolveProcesses(ch, config, children, connections);

    const events = rows.map((row) => normalize(row, parentImages, actors));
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
 * image by its row, `actors` each connection's resolved process (SPEC-034 §Data contracts
 * §1) by its row; a row that holds none has none.
 */
function normalize(
  row: ReadRow,
  parentImages: ReadonlyMap<ReadRow, string | null>,
  actors: ReadonlyMap<ReadRow, Actor | null>,
): NormalizedEvent {
  const base = {
    eventId: row.event_id,
    agentId: row.agent_id,
    activityId: row.activity_id,
    time: row.event_time,
    platform: row.platform,
  };
  if (row.class_uid === 4001) {
    const actor = actors.get(row) ?? null;
    return {
      ...base,
      classUid: 4001,
      pid: row.process_pid,
      uid: orNull(row.process_uid),
      image: actor === null ? null : orNull(actor.image),
      processName: actor === null ? null : orNull(actor.name),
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
    // SPEC-021's (§Data contracts §6): a rule reads the line alone (SPEC-040 §Data contracts §1).
    commandLine: orNull(row.process_command_line),
    processUserUid: orNull(row.process_user_uid),
    cmdLineRedacted: row.process_cmd_line_redacted,
    cmdLinePossiblyTruncated: row.process_cmd_line_possibly_truncated,
    kernelRecordUnavailable: row.process_kernel_record_unavailable,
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
 *
 * SPEC-034 §Data contracts §1 adds the process of a connection, with no read of its own: the
 * Launches query also takes the (agent_id, process_pid) of each batch connection with a uid,
 * and spans from the oldest of those children and connections, less the look-back, to the
 * newest; the Terminates query keeps the children's pairs and span. A connection's actor is
 * the latest Launch R with its agent_id, process_pid and process_uid, and connection.time -
 * PARENT_LOOKBACK_SECONDS <= R.time <= connection.time: its image and process name, or none.
 * Without a uid the agent did not dispatch the Launch first (SPEC-019 §Operational §3), so a
 * Launch stored for the pid is another run's, and no row is sent for it. A batch with such
 * connections and no child runs the Launches query alone.
 */
async function resolveProcesses(
  ch: ClickHouseClient,
  config: DetectConfig,
  children: ChildRow[],
  connections: ReadRow[],
): Promise<{
  parentImages: Map<ChildRow, string | null>;
  actors: Map<ReadRow, Actor | null>;
}> {
  if (children.length === 0 && connections.length === 0) {
    return { parentImages: new Map(), actors: new Map() };
  }

  // The batch's pairs, each once: the children's parents', for both queries, and the
  // connections' own, for the Launches query alone.
  const childPairs = new Map<string, TupleParam>();
  for (const c of children) {
    const key = processKey(c.agent_id, c.process_parent_pid);
    if (!childPairs.has(key)) {
      childPairs.set(key, new TupleParam([c.agent_id, c.process_parent_pid]));
    }
  }
  const launchPairs = new Map(childPairs);
  for (const c of connections) {
    const key = processKey(c.agent_id, c.process_pid);
    if (!launchPairs.has(key)) launchPairs.set(key, new TupleParam([c.agent_id, c.process_pid]));
  }
  const spanOf = (rows: readonly ReadRow[], pairs: Map<string, TupleParam>) => {
    const times = rows.map((r) => r.event_time);
    return {
      org: config.orgId,
      pairs: [...pairs.values()],
      lo: times.reduce((a, b) => (a < b ? a : b)),
      hi: times.reduce((a, b) => (a > b ? a : b)),
      lookback: PARENT_LOOKBACK_SECONDS,
    };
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
        ORDER BY launch_time ASC
      `,
    query_params: spanOf([...children, ...connections], launchPairs),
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
        GROUP BY event_id
      `,
          query_params: spanOf(children, childPairs),
          format: "JSONEachRow",
          clickhouse_settings: EXCEPTION_AS_ROW,
        });
  const [launchRs, terminateRs] = await Promise.all([launchQuery, terminateQuery]);
  // Both results are read whole, together: a candidate list cut short by an exception
  // ClickHouse raised after its first rows fails the read rather than resolving a child to
  // another parent (debt #193), and the other result is still consumed.
  const [launchRows, terminateRows] = await Promise.all([
    clickHouseRows<LaunchQueryRow>(launchRs),
    terminateRs === null ? [] : clickHouseRows<TerminateRow>(terminateRs),
  ]);
  const launches: LaunchRow[] = launchRows.map((r) => ({
    agent_id: r.launch_agent,
    process_pid: r.launch_pid,
    process_uid: r.launch_uid,
    image_file_name: r.launch_image,
    process_name: r.launch_name,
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

  // A connection's actor: the latest Launch of its agent, pid and uid, at or before it and
  // inside the look-back. No Terminate is checked: the uid names the process itself.
  const actorOf = (c: ReadRow): Actor | null => {
    const candidates = launchesByProcess.get(processKey(c.agent_id, c.process_pid)) ?? [];
    const launch = candidates.findLast(
      (l) =>
        l.process_uid === c.process_uid &&
        l.event_time <= c.event_time &&
        l.event_time >= minusSeconds(c.event_time, PARENT_LOOKBACK_SECONDS),
    );
    return launch === undefined
      ? null
      : { image: launch.image_file_name, name: launch.process_name };
  };
  // Each row resolves on its own; a resent child's copies, whose columns are the same,
  // resolve alike.
  return {
    parentImages: new Map(children.map((c) => [c, parentOf(c)])),
    actors: new Map(connections.map((c) => [c, actorOf(c)])),
  };
}

/**
 * The window read's caps (SPEC-034 §Data contracts §4): rows per agent and group keys, per query.
 * A string group-by column is no group key, so L3's accounts of one source share its cap.
 */
export const WINDOW_ROWS_PER_GROUP = 10_000;
export const WINDOW_ROWS_PER_QUERY = 100_000;

/**
 * A correlation field's column as the window read filters on it (SPEC-034 §Data contracts §4):
 * an integer column as stored, an address column through `toIPv6OrNull`; a field absent from
 * this table, a string's or a value the event derives, is not filtered, and correlate groups it
 * exactly. Each integer column with its ClickHouse type.
 */
const WINDOW_KEY_COLUMNS: Readonly<
  Record<
    string,
    { kind: "int"; column: string; type: string } | { kind: "address"; column: string }
  >
> = {
  ProcessId: { kind: "int", column: "process_pid", type: "UInt32" },
  SourcePort: { kind: "int", column: "src_port", type: "UInt16" },
  DestinationPort: { kind: "int", column: "dst_port", type: "UInt16" },
  LogonType: { kind: "int", column: "logon_type_id", type: "UInt8" },
  SourceIp: { kind: "address", column: "src_ip" },
  DestinationIp: { kind: "address", column: "dst_ip" },
  IpAddress: { kind: "address", column: "src_ip" },
};

/** The forward read's columns the window read takes by argMax, named `w_<column>` (§4). */
const WINDOW_COLUMNS = [
  "class_uid",
  "activity_id",
  "process_pid",
  "process_uid",
  "process_name",
  "image_file_name",
  "process_parent_pid",
  "src_ip",
  "src_port",
  "dst_ip",
  "dst_port",
  "net_protocol",
  "net_direction",
  "logon_type_id",
  "status_id",
  "status_code",
  "status_detail",
  "auth_protocol",
  "src_hostname",
  "user_uid",
  "user_name",
  "platform",
] as const;

/**
 * The process columns the window read leaves out, at their defaults: no correlation rule is over
 * class 1007 (SPEC-034 §Data contracts §2), the one class that has them.
 */
const UNREAD_PROCESS_COLUMNS = {
  process_command_line: "",
  process_user_uid: "",
  process_cmd_line_redacted: false,
  process_cmd_line_possibly_truncated: false,
  process_kernel_record_unavailable: true,
} as const;

/** A window read's row: the w_ columns, the time and arrival as text, and the LIMIT BY keys. */
type WindowRow = { [K in (typeof WINDOW_COLUMNS)[number] as `w_${K}`]: ReadRow[K] } & {
  w_agent_id: string;
  w_event_id: string;
  w_event_time: string;
  w_arrived_at: string;
} & Record<`w_key_${number}`, string | null>;

/** An address as ClickHouse's IPv6 type reads it: an IPv4 address in its mapped form. */
function ipv6Text(address: IpAddress): string {
  const b = address.bytes;
  if (address.family === 4) return `::ffff:${b[0]}.${b[1]}.${b[2]}.${b[3]}`;
  const groups: string[] = [];
  for (let i = 0; i < 16; i += 2) groups.push((((b[i] ?? 0) << 8) | (b[i + 1] ?? 0)).toString(16));
  return groups.join(":");
}

/** Nanoseconds since the epoch as a DateTime64(9) literal, "YYYY-MM-DD HH:MM:SS.fffffffff". */
function nanosToTime(nanos: bigint): string {
  const seconds = nanos / 1_000_000_000n;
  const fraction = nanos % 1_000_000_000n;
  const iso = new Date(Number(seconds) * 1000).toISOString();
  return `${iso.slice(0, 10)} ${iso.slice(11, 19)}.${fraction.toString().padStart(9, "0")}`;
}

/** The ends' windows `[E.time − timespan, E.time]`, merged where they meet, ascending. */
function windowRanges(ends: readonly NormalizedEvent[], timespanSeconds: number) {
  const span = BigInt(timespanSeconds) * 1_000_000_000n;
  const ranges = ends
    .map((e) => {
      const hi = timeNanos(e.time);
      return { lo: hi - span, hi };
    })
    .sort((a, b) => (a.lo < b.lo ? -1 : a.lo > b.lo ? 1 : 0));
  const merged: { lo: bigint; hi: bigint }[] = [];
  for (const r of ranges) {
    const top = merged.at(-1);
    if (top !== undefined && r.lo <= top.hi) {
      if (r.hi > top.hi) top.hi = r.hi;
    } else {
      merged.push({ ...r });
    }
  }
  return merged;
}

/** One correlation rule's window read: its rows, normalized, and whether a cap was reached. */
export interface WindowRead {
  rows: NormalizedEvent[];
  capped: boolean;
}

/**
 * The window read of one correlation rule (SPEC-034 §Data contracts §4): the rows of the rule's
 * class (`activity_id` 1) in its org whose time lies in one of its ends' windows, merged where
 * they meet, whose agent and group keys are an end's, at or before `last`, the batch's last row
 * in `(arrived_at, event_id)`. No FINAL: a resend's copies collapse by `(agent_id, event_id)`,
 * filter first, each column taken by argMax(_, arrived_at) and named `w_<column>`, which no
 * column is (the NOTE on aliasing, above); an event id another agent reuses stays apart. Group
 * keys: an integer column as stored, an address through `toIPv6OrNull` and the ends' values
 * alike (`2001:DB8::5` meets `2001:db8::5`), a string none, so the filter merges no less than
 * correlate, which groups exactly. The newest rows are kept, WINDOW_ROWS_PER_GROUP per agent and
 * group keys and WINDOW_ROWS_PER_QUERY in all; reaching one logs `detect_correlation_capped` and
 * the windows use what was read. An exception ClickHouse raised after the first rows fails the
 * read (debt #193). Each row is normalized as the forward read's, with no parent or actor: a
 * correlation rule reads neither.
 */
export async function readCorrelationWindow(
  config: DetectConfig,
  rule: SigmaRule,
  ends: readonly NormalizedEvent[],
  last: DetectCursor,
): Promise<WindowRead> {
  const correlation = rule.correlation;
  if (correlation === undefined) throw new Error(`rule ${rule.id} carries no correlation`);
  if (ends.length === 0) return { rows: [], capped: false };

  // The group keys the filter takes, in group-by order, and the ends' tuples, each once.
  const keys = correlation.groupBy.flatMap((field) => {
    const column = WINDOW_KEY_COLUMNS[field];
    return column === undefined ? [] : [{ field, ...column }];
  });
  const groups = new Map<string, TupleParam>();
  for (const end of ends) {
    const values: (string | number)[] = [end.agentId];
    for (const key of keys) {
      const value = correlationValue(rule.logsourceCategory, key.field, end);
      if (value === null) break;
      values.push(typeof value === "object" ? ipv6Text(value) : value);
    }
    // An end lacks no group-by value (correlate.ts); one that did would match no group.
    if (values.length !== keys.length + 1) continue;
    const id = JSON.stringify(values);
    if (!groups.has(id)) groups.set(id, new TupleParam(values));
  }
  const keyExpr = (k: (typeof keys)[number]) =>
    k.kind === "int" ? k.column : `toIPv6OrNull(${k.column})`;
  const keyType = (k: (typeof keys)[number]) => (k.kind === "int" ? k.type : "IPv6");
  const groupFilter =
    keys.length === 0
      ? "agent_id IN ({groups:Array(UUID)})"
      : `(agent_id, ${keys.map(keyExpr).join(", ")}) IN ({groups:Array(Tuple(UUID, ${keys.map(keyType).join(", ")}))})`;
  const groupParam =
    keys.length === 0 ? [...new Set(ends.map((e) => e.agentId))] : [...groups.values()];

  const ranges = windowRanges(ends, correlation.timespanSeconds);
  const rangeParams: Record<string, string> = {};
  const rangeFilter = ranges
    .map((r, i) => {
      rangeParams[`lo_${i}`] = nanosToTime(r.lo);
      rangeParams[`hi_${i}`] = nanosToTime(r.hi);
      return `time BETWEEN {lo_${i}:DateTime64(9, 'UTC')} AND {hi_${i}:DateTime64(9, 'UTC')}`;
    })
    .join(" OR ");
  // The LIMIT BY keys, selected as text so that the cap's groups can be counted here.
  const limitKeys = keys.map((k, i) =>
    k.kind === "int"
      ? `toString(w_${k.column}) AS w_key_${i}`
      : `toString(toIPv6OrNull(w_${k.column})) AS w_key_${i}`,
  );
  const limitBy = ["w_agent_id", ...keys.map((_, i) => `w_key_${i}`)].join(", ");

  return withClickHouse(config, async (ch) => {
    const rs = await ch.query({
      query: `
        SELECT toString(agent_id) AS w_agent_id, event_id AS w_event_id,
               ${WINDOW_COLUMNS.map((c) => `argMax(${c}, arrived_at) AS w_${c}`).join(",\n               ")},
               argMax(time, arrived_at) AS w_time, toString(w_time) AS w_event_time,
               toString(max(arrived_at)) AS w_arrived_at${limitKeys.map((k) => `,\n               ${k}`).join("")}
        FROM cges_events
        WHERE org_id = {org:String}
          AND class_uid = {class:UInt32}
          AND activity_id = 1
          AND (${rangeFilter})
          AND ${groupFilter}
          AND arrived_at <= {lastAt:DateTime64(3, 'UTC')}
          AND (arrived_at, event_id) <= ({lastAt:DateTime64(3, 'UTC')}, {lastId:UUID})
        GROUP BY agent_id, event_id
        ORDER BY w_time DESC, w_event_id
        LIMIT ${WINDOW_ROWS_PER_GROUP} BY ${limitBy}
        LIMIT ${WINDOW_ROWS_PER_QUERY}
      `,
      // The rule's id names its reads in system.query_log, where its cost is measured
      // (SPEC-034 §Operational §3); the query's own text is the same for rules of one shape.
      query_id: `${rule.id}/${globalThis.crypto.randomUUID()}`,
      query_params: {
        org: config.orgId,
        class: ruleClassUid(rule),
        groups: groupParam,
        lastAt: last.arrivedAt,
        lastId: last.eventId,
        ...rangeParams,
      },
      format: "JSONEachRow",
      clickhouse_settings: EXCEPTION_AS_ROW,
    });
    const read = await clickHouseRows<WindowRow>(rs);

    const perGroup = new Map<string, number>();
    for (const r of read) {
      const id = JSON.stringify([r.w_agent_id, ...keys.map((_, i) => r[`w_key_${i}`] ?? null)]);
      perGroup.set(id, (perGroup.get(id) ?? 0) + 1);
    }
    const capped =
      read.length >= WINDOW_ROWS_PER_QUERY ||
      [...perGroup.values()].some((n) => n >= WINDOW_ROWS_PER_GROUP);
    if (capped) {
      config.log?.("detect_correlation_capped", { orgId: config.orgId, ruleId: rule.id });
    }
    const none = new Map();
    const rows = read.map((r) =>
      normalize(
        {
          event_id: r.w_event_id,
          agent_id: r.w_agent_id,
          class_uid: r.w_class_uid,
          activity_id: r.w_activity_id,
          process_pid: r.w_process_pid,
          process_uid: r.w_process_uid,
          process_name: r.w_process_name,
          image_file_name: r.w_image_file_name,
          process_parent_pid: r.w_process_parent_pid,
          ...UNREAD_PROCESS_COLUMNS,
          src_ip: r.w_src_ip,
          src_port: r.w_src_port,
          dst_ip: r.w_dst_ip,
          dst_port: r.w_dst_port,
          net_protocol: r.w_net_protocol,
          net_direction: r.w_net_direction,
          logon_type_id: r.w_logon_type_id,
          status_id: r.w_status_id,
          status_code: r.w_status_code,
          status_detail: r.w_status_detail,
          auth_protocol: r.w_auth_protocol,
          src_hostname: r.w_src_hostname,
          user_uid: r.w_user_uid,
          user_name: r.w_user_name,
          platform: r.w_platform,
          event_time: r.w_event_time,
          arrived_at: r.w_arrived_at,
        },
        none,
        none,
      ),
    );
    return { rows, capped };
  });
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
