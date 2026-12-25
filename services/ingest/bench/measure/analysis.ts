// The analysis of the sizing note's measurements of #61 and r (docs/product/sizing-note.md),
// shared by the in-process instruments (measure-61.test.ts, measure-r.test.ts) and the lab's
// (lab-endpoint.mjs, lab-analyze.ts; docs/product/validation-plan.md, *What Claude Code
// prepares*, P2): the ladder, the generators' files, and every count the instruments print.
// Pure functions but readLadder, which reads ladder.json beside this file.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

export interface LadderStep {
  name: string;
  proc: number;
  tcp: number;
}

export interface Ladder {
  stepMs: number;
  quietMs: number;
  tailMs: number;
  settleMs: number;
  /** A worker's share of a rate: processes and connections a second, each. */
  perWorker: { proc: number; tcp: number };
  steps: LadderStep[];
}

/** #61's generators, each a script of its own that both instruments run with Node.js. */
export const GENERATORS = {
  proc: fileURLToPath(new URL("./generators/proc-worker.cjs", import.meta.url)),
  tcpServer: fileURLToPath(new URL("./generators/tcp-server.cjs", import.meta.url)),
  tcp: fileURLToPath(new URL("./generators/tcp-worker.cjs", import.meta.url)),
};

function positive(value: unknown, what: string): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
    throw new Error(`ladder: ${what} must be a positive number`);
  }
  return value;
}

function rateOf(value: unknown, what: string): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0) {
    throw new Error(`ladder: ${what} must be a whole number, 0 or more`);
  }
  return value;
}

/** A ladder as ladder.json holds it; throws on any field out of shape. */
export function parseLadder(value: unknown): Ladder {
  const v = value as Record<string, unknown>;
  const perWorker = v?.perWorker as Record<string, unknown> | undefined;
  const steps = v?.steps;
  if (!Array.isArray(steps) || steps.length === 0) {
    throw new Error("ladder: steps must be a non-empty list");
  }
  const names = new Set<string>();
  const parsed = steps.map((s: Record<string, unknown>, i: number) => {
    const name = s?.name;
    if (typeof name !== "string" || name === "") {
      throw new Error(`ladder: step ${i} has no name`);
    }
    if (names.has(name)) {
      throw new Error(`ladder: step ${name} is named twice`);
    }
    names.add(name);
    const proc = rateOf(s.proc, `${name}.proc`);
    const tcp = rateOf(s.tcp, `${name}.tcp`);
    if (proc + tcp === 0) {
      throw new Error(`ladder: step ${name} makes no load`);
    }
    return { name, proc, tcp };
  });
  return {
    stepMs: positive(v.stepMs, "stepMs"),
    quietMs: positive(v.quietMs, "quietMs"),
    tailMs: positive(v.tailMs, "tailMs"),
    settleMs: positive(v.settleMs, "settleMs"),
    perWorker: {
      proc: positive(perWorker?.proc, "perWorker.proc"),
      tcp: positive(perWorker?.tcp, "perWorker.tcp"),
    },
    steps: parsed,
  };
}

/** The sizing note's ladder, ladder.json. */
export function readLadder(): Ladder {
  const path = fileURLToPath(new URL("./ladder.json", import.meta.url));
  return parseLadder(JSON.parse(readFileSync(path, "utf8")));
}

/** A ClickHouse DateTime64 as text (`YYYY-MM-DD hh:mm:ss.fffffffff`, UTC) in ms. */
export function chMs(text: string): number {
  return Date.parse(`${text.slice(0, 10)}T${text.slice(11, 23)}Z`);
}

export interface RateStats {
  events: number;
  mean_per_s: number;
  max_aligned_1s: number;
  max_sliding_1s: number;
  max_sliding_10s_per_s: number;
  p50_1s: number | null;
  p99_1s: number | null;
  p999_1s: number | null;
  seconds_with_events: number;
  seconds: number;
}

function quantile(sorted: number[], q: number): number | null {
  if (sorted.length === 0) return null;
  return sorted[Math.min(sorted.length - 1, Math.floor(q * sorted.length))] ?? null;
}

/**
 * The rate of `times` (ms) over [t0, t1): the mean per second; the highest count in an aligned
 * second and in any sliding 1 s and 10 s window; and the quantiles of the per-second counts.
 */
export function rate(times: number[], t0: number, t1: number): RateStats {
  const ts = times.filter((t) => t >= t0 && t < t1).sort((a, b) => a - b);
  const seconds = Math.max(1, Math.floor((t1 - t0) / 1000));
  const perSecond = new Array<number>(seconds).fill(0);
  for (const t of ts) {
    const i = Math.floor((t - t0) / 1000);
    if (i >= 0 && i < seconds) perSecond[i] = (perSecond[i] ?? 0) + 1;
  }
  const sliding = (width: number): number => {
    let best = 0;
    let j = 0;
    for (let i = 0; i < ts.length; i++) {
      while ((ts[i] ?? 0) - (ts[j] ?? 0) >= width) j++;
      best = Math.max(best, i - j + 1);
    }
    return best;
  };
  const sortedCounts = [...perSecond].sort((a, b) => a - b);
  return {
    events: ts.length,
    mean_per_s: ts.length / seconds,
    max_aligned_1s: sortedCounts[sortedCounts.length - 1] ?? 0,
    max_sliding_1s: sliding(1000),
    max_sliding_10s_per_s: sliding(10_000) / 10,
    p50_1s: quantile(sortedCounts, 0.5),
    p99_1s: quantile(sortedCounts, 0.99),
    p999_1s: quantile(sortedCounts, 0.999),
    seconds_with_events: perSecond.filter((n) => n > 0).length,
    seconds: seconds,
  };
}

export interface LogmanReading {
  lines: string[];
  lost: number | null;
}

/**
 * The lines that name a loss, in English or Spanish, in what `logman query <name> -ets` says of
 * each of the agent's sessions, each after a line `== <name>` (a text without one is one
 * session's); and the sum of the counts at the end of each session's first, null when a session
 * has none, as one that was not read.
 */
export function parseLogmanLost(text: string): LogmanReading {
  const sessions = text.split(/^== .*$/m);
  if (sessions.length > 1) sessions.shift(); // what comes before the first name
  const lossLines = sessions.map((s) => s.split(/\r?\n/).filter((l) => /lost|perdid/i.test(l)));
  const counts = lossLines.map((lines) => lines[0]?.match(/(\d+)\s*$/)?.[1]);
  return {
    lines: lossLines.flat(),
    lost: counts.includes(undefined) ? null : counts.reduce((sum, n) => sum + Number(n), 0),
  };
}

export interface AgentLogLine {
  t: string;
  message: string;
  fields: Record<string, unknown>;
}

export interface AgentLogSummary {
  /**
   * The agent's id, the last given by `enrollment response received` (`agent_id`) or `agent
   * identity ready` (`agent.id`), if the text holds one.
   */
  agentId: string | null;
  /** `signed heartbeat sent` lines, and the events they carried. */
  posts: number;
  postedEvents: number;
  /** Lines by level; `?` for a line with none. */
  levels: Record<string, number>;
  warnErrorMessages: Record<string, number>;
  warnLines: AgentLogLine[];
  /** The session's losses, "ETW reported lost events". */
  lostEventLines: AgentLogLine[];
  /** The ring's drops, "captured events dropped", which carry `events_dropped_total`. */
  ringDropLines: AgentLogLine[];
}

/** The agent's JSON lines, from its standard output or its log file; other lines are skipped. */
export function summarizeAgentLog(text: string): AgentLogSummary {
  const s: AgentLogSummary = {
    agentId: null,
    posts: 0,
    postedEvents: 0,
    levels: {},
    warnErrorMessages: {},
    warnLines: [],
    lostEventLines: [],
    ringDropLines: [],
  };
  for (const line of text.split(/\r?\n/)) {
    let j: { timestamp?: string; level?: string; fields?: Record<string, unknown> };
    try {
      j = JSON.parse(line);
    } catch {
      continue;
    }
    if (j === null || typeof j !== "object") continue;
    const level = j.level ?? "?";
    s.levels[level] = (s.levels[level] ?? 0) + 1;
    const fields = j.fields ?? {};
    const message = String(fields.message ?? "");
    const entry: AgentLogLine = { t: String(j.timestamp), message, fields };
    if (level === "WARN" || level === "ERROR") {
      s.warnErrorMessages[message] = (s.warnErrorMessages[message] ?? 0) + 1;
      s.warnLines.push(entry);
    }
    if (message === "signed heartbeat sent") {
      s.posts += 1;
      s.postedEvents += Number(fields.events_count ?? 0);
    } else if (message === "enrollment response received" && typeof fields.agent_id === "string") {
      s.agentId = fields.agent_id;
    } else if (message === "agent identity ready" && typeof fields["agent.id"] === "string") {
      s.agentId = fields["agent.id"];
    } else if (message === "ETW reported lost events") {
      s.lostEventLines.push(entry);
    } else if (message === "captured events dropped") {
      s.ringDropLines.push(entry);
    }
  }
  return s;
}

export interface StepRecord {
  name: string;
  procRate: number;
  tcpRate: number;
  startMs: number;
  endMs: number;
  /** The process generators' pids: the parents of the step's cmd.exe Launches. */
  procWorkers: number[];
  made: { processes: number; procFailed: number; connections: number; tcpFailed: number };
  lostBefore: LogmanReading;
  lostAfter: LogmanReading;
}

/** A row of `cges_events` as the instruments read it, `time` as text. */
export interface EventRow {
  class_uid: number;
  activity_id: number;
  process_pid: number;
  process_uid: string;
  process_parent_pid: number | null;
  image_file_name: string;
  src_port: number | null;
  dst_port: number | null;
  net_direction: string | null;
  time: string;
}

export interface StepResult {
  name: string;
  process_rate: number;
  tcp_rate: number;
  event_rate_made: number;
  made: StepRecord["made"];
  arrived: {
    launches: number;
    terminates: number;
    connects: number;
    accepts: number;
    other_events: number;
  };
  missing: number;
  session_lost_before: number | null;
  session_lost_after: number | null;
  session_lost_in_step: number | null;
  logman_after: string[];
  ms: number;
}

const isCmd = (r: EventRow) => /\\cmd\.exe$/i.test(r.image_file_name);

/**
 * What arrived, per step: the generators' cmd.exe Launches (by parent pid) and the Terminates of
 * those processes, and the connections to the server's port, both ways; a row belongs to a step
 * from 1 s before its start to 5 s after its end. Two events were made for each process and
 * each connection.
 */
export function stepArrivals(
  rows: EventRow[],
  records: StepRecord[],
  tcpPort: number,
): StepResult[] {
  const workerPids = new Set(records.flatMap((r) => r.procWorkers));
  const launchUids = new Map<string, number>();
  for (const r of rows) {
    if (
      r.class_uid === 1007 &&
      r.activity_id === 1 &&
      isCmd(r) &&
      r.process_parent_pid !== null &&
      workerPids.has(r.process_parent_pid)
    ) {
      launchUids.set(r.process_uid, chMs(r.time));
    }
  }
  const inStep = (rec: StepRecord, t: number) => t >= rec.startMs - 1000 && t <= rec.endMs + 5000;
  return records.map((rec) => {
    const pids = new Set(rec.procWorkers);
    let launches = 0;
    let terminates = 0;
    let connects = 0;
    let accepts = 0;
    let otherEvents = 0;
    for (const r of rows) {
      const t = chMs(r.time);
      if (!inStep(rec, t)) continue;
      if (
        r.class_uid === 1007 &&
        r.activity_id === 1 &&
        isCmd(r) &&
        r.process_parent_pid !== null &&
        pids.has(r.process_parent_pid)
      ) {
        launches += 1;
      } else if (r.class_uid === 1007 && r.activity_id === 2 && launchUids.has(r.process_uid)) {
        terminates += 1;
      } else if (r.class_uid === 4001 && r.net_direction === "outbound" && r.dst_port === tcpPort) {
        connects += 1;
      } else if (r.class_uid === 4001 && r.net_direction === "inbound" && r.dst_port === tcpPort) {
        accepts += 1;
      } else {
        otherEvents += 1;
      }
    }
    const made = rec.made.processes * 2 + rec.made.connections * 2;
    const arrived = launches + terminates + connects + accepts;
    return {
      name: rec.name,
      process_rate: rec.procRate,
      tcp_rate: rec.tcpRate,
      event_rate_made: made / ((rec.endMs - rec.startMs) / 1000),
      made: rec.made,
      arrived: { launches, terminates, connects, accepts, other_events: otherEvents },
      missing: made - arrived,
      session_lost_before: rec.lostBefore.lost,
      session_lost_after: rec.lostAfter.lost,
      session_lost_in_step:
        rec.lostBefore.lost === null || rec.lostAfter.lost === null
          ? null
          : rec.lostAfter.lost - rec.lostBefore.lost,
      logman_after: rec.lostAfter.lines,
      ms: rec.endMs - rec.startMs,
    };
  });
}

export interface ClassRates {
  /** The window's start on the events' clock: the first counted event, or the fallback. */
  t0: number;
  /** Connection events that touch an excluded port, counted apart. */
  excluded: number;
  all_classes: RateStats;
  class_1007: RateStats;
  by_class: Record<string, RateStats>;
  /** The 15 images launched most, by file name. */
  top_launches: [string, number][];
}

/**
 * r's rates over [t0, t1): all classes, process events, and each class (1007 by activity), once
 * the connection events that touch `excludePorts` are set apart, as measure_r sets apart the
 * harness's. t0 is the first counted event's time, or `fallbackT0` when none is counted.
 */
export function classRates(
  rows: EventRow[],
  fallbackT0: number,
  t1: number,
  excludePorts: Set<number>,
): ClassRates {
  const excluded = (r: EventRow): boolean =>
    r.class_uid === 4001 &&
    ((r.src_port !== null && excludePorts.has(r.src_port)) ||
      (r.dst_port !== null && excludePorts.has(r.dst_port)));
  const host = rows.filter((r) => !excluded(r));
  const times = host.map((r) => chMs(r.time));
  const t0 = times.length > 0 ? times.reduce((a, b) => Math.min(a, b)) : fallbackT0;
  const classOf = (r: EventRow): string =>
    r.class_uid === 1007 ? `1007_activity_${r.activity_id}` : String(r.class_uid);
  const byClass: Record<string, RateStats> = {};
  for (const k of [...new Set(host.map(classOf))].sort()) {
    byClass[k] = rate(
      host.filter((r) => classOf(r) === k).map((r) => chMs(r.time)),
      t0,
      t1,
    );
  }
  const launches: Record<string, number> = {};
  for (const r of host) {
    if (r.class_uid !== 1007 || r.activity_id !== 1) continue;
    const name = r.image_file_name.split("\\").pop() ?? r.image_file_name;
    launches[name] = (launches[name] ?? 0) + 1;
  }
  return {
    t0,
    excluded: rows.length - host.length,
    all_classes: rate(times, t0, t1),
    class_1007: rate(
      host.filter((r) => r.class_uid === 1007).map((r) => chMs(r.time)),
      t0,
      t1,
    ),
    by_class: byClass,
    top_launches: Object.entries(launches)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 15),
  };
}
