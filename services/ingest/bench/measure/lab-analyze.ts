// The lab's analysis of #61's and r's measurements (docs/product/validation-plan.md, *What
// Claude Code prepares*, P2), on the development host: it reads the endpoint's record
// (lab-endpoint.mjs's folder) and the rows lab-export.sh wrote on the server, and prints the
// lines measure-61.test.ts and measure-r.test.ts print, computed by the same functions
// (analysis.ts), each with `venue: "lab"`. From services/ingest:
//
//   node --import tsx bench/measure/lab-analyze.ts 61 --run <dir> --rows <rows.jsonl>
//   node --import tsx bench/measure/lab-analyze.ts r --run <dir> --rows <rows.jsonl>
//
// With --node-shasums <SHASUMS256.txt>, nodejs.org's list for the run's Node.js version, the
// summary names the file whose SHA-256 the endpoint's node.exe has (false if none). In r's
// summary the agent's connections to S are set apart by S's ports, never 80 or 443, which web
// traffic shares.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import {
  type EventRow,
  type StepRecord,
  classRates,
  parseLogmanLost,
  stepArrivals,
  summarizeAgentLog,
} from "./analysis.js";

type Line = Record<string, unknown> & { event: string };

interface RunRecord {
  mode: "61" | "r";
  dry: boolean;
  startMs: number;
  endMs: number;
  started_at?: string;
  ended_at?: string;
  host: { cpus: number; total_memory_gb: number };
  node?: { version: string; sha256: string };
  agent_id: string | null;
  server_ports?: number[];
  tcp_server?: { pid: number; port: number; accepted: number | null };
}

interface EndpointStep extends Omit<StepRecord, "lostBefore" | "lostAfter"> {
  logmanBefore: string;
  logmanAfter: string;
}

const num = (v: unknown): number => Number(v);
const numOrNull = (v: unknown): number | null => (v === null || v === undefined ? null : Number(v));

/**
 * The export's JSONEachRow, one row per line. ClickHouse may quote 64-bit numbers: each numeric
 * column is read as a number.
 */
export function parseRows(text: string): EventRow[] {
  const rows: EventRow[] = [];
  for (const line of text.split(/\r?\n/)) {
    if (line.trim() === "") continue;
    const r = JSON.parse(line) as Record<string, unknown>;
    rows.push({
      class_uid: num(r.class_uid),
      activity_id: num(r.activity_id),
      process_pid: num(r.process_pid),
      process_uid: String(r.process_uid ?? ""),
      process_parent_pid: numOrNull(r.process_parent_pid),
      image_file_name: String(r.image_file_name ?? ""),
      src_port: numOrNull(r.src_port),
      dst_port: numOrNull(r.dst_port),
      net_direction: r.net_direction === null ? null : String(r.net_direction ?? ""),
      time: String(r.time),
    });
  }
  return rows;
}

function readRun(runDir: string): { run: RunRecord; log: ReturnType<typeof summarizeAgentLog> } {
  const run = JSON.parse(readFileSync(join(runDir, "run.json"), "utf8")) as RunRecord;
  let logText = "";
  try {
    logText = readFileSync(join(runDir, "agent-log.jsonl"), "utf8");
  } catch {
    logText = "";
  }
  return { run, log: summarizeAgentLog(logText) };
}

export interface Options {
  /** nodejs.org's SHASUMS256.txt for the run's Node.js version, against which its SHA-256 is read. */
  nodeShasums?: string;
}

/** The file SHASUMS256.txt lists with this SHA-256, or null when none. */
export function nodeListedAs(shasumsText: string, sha256: string): string | null {
  for (const line of shasumsText.split(/\r?\n/)) {
    const m = line.trim().match(/^([0-9a-f]{64})\s+\*?(.+)$/i);
    if (m !== null && m[1]?.toLowerCase() === sha256.toLowerCase()) return m[2] ?? null;
  }
  return null;
}

/** The run's node.exe against SHASUMS256.txt: the file it is listed as, false, or null unread. */
function nodeCheck(run: RunRecord, options: Options): string | false | null {
  if (options.nodeShasums === undefined) return null;
  return nodeListedAs(options.nodeShasums, run.node?.sha256 ?? "") ?? false;
}

/** #61's run: measure_61's step lines and its summary. */
export function analyzeRun61(runDir: string, rowsText: string, options: Options = {}): Line[] {
  const { run, log } = readRun(runDir);
  const steps = readFileSync(join(runDir, "steps.jsonl"), "utf8")
    .split(/\r?\n/)
    .filter((l) => l.trim() !== "")
    .map((l) => JSON.parse(l) as EndpointStep);
  const records: StepRecord[] = steps.map((s) => ({
    name: s.name,
    procRate: s.procRate,
    tcpRate: s.tcpRate,
    startMs: s.startMs,
    endMs: s.endMs,
    procWorkers: s.procWorkers,
    made: s.made,
    lostBefore: parseLogmanLost(readFileSync(join(runDir, s.logmanBefore), "utf8")),
    lostAfter: parseLogmanLost(readFileSync(join(runDir, s.logmanAfter), "utf8")),
  }));
  const rows = parseRows(rowsText);
  const tcpPort = run.tcp_server?.port ?? -1;
  const lines: Line[] = stepArrivals(rows, records, tcpPort).map((s) => ({
    event: "measure_61_step",
    venue: "lab",
    ...s,
  }));
  lines.push({
    event: "measure_61_summary",
    venue: "lab",
    dry: run.dry,
    host_cpus: run.host.cpus,
    agent_id: run.agent_id ?? log.agentId,
    run_ms: run.endMs - run.startMs,
    posts_logged_by_agent: log.posts,
    events_logged_by_agent: log.postedEvents,
    events_stored: rows.length,
    tcp_server: run.tcp_server ?? null,
    node_sha256_listed: nodeCheck(run, options),
    lost_event_lines: log.lostEventLines,
    ring_drop_lines: log.ringDropLines,
    warn_lines: log.warnLines.slice(0, 100),
  });
  return lines;
}

/** Ports that web traffic shares: an agent's connections there cannot be told apart by port. */
const WEB_PORTS = new Set([80, 443]);

/** r's run: measure_r's summary and its top launches; the agent's connections to S apart. */
export function analyzeRunR(runDir: string, rowsText: string, options: Options = {}): Line[] {
  const { run, log } = readRun(runDir);
  const rows = parseRows(rowsText);
  const serverPorts = run.server_ports ?? [];
  const setApart = serverPorts.filter((p) => !WEB_PORTS.has(p));
  const r = classRates(rows, run.startMs, run.endMs, new Set(setApart));
  return [
    {
      event: "measure_r_summary",
      venue: "lab",
      dry: run.dry,
      window_ms: run.endMs - run.startMs,
      started_at: new Date(run.startMs).toISOString(),
      ended_at: new Date(run.endMs).toISOString(),
      host_cpus: run.host.cpus,
      host_memory_gb: run.host.total_memory_gb,
      agent_id: run.agent_id ?? log.agentId,
      node_sha256_listed: nodeCheck(run, options),
      posts_logged_by_agent: log.posts,
      events_logged_by_agent: log.postedEvents,
      events_stored: rows.length,
      server_ports: serverPorts,
      server_ports_set_apart: setApart,
      server_ports_not_set_apart: serverPorts.filter((p) => WEB_PORTS.has(p)),
      server_connection_events: r.excluded,
      window_on_event_clock_s: (run.endMs - r.t0) / 1000,
      all_classes: r.all_classes,
      class_1007: r.class_1007,
      by_class: r.by_class,
      agent_log_levels: log.levels,
      agent_warn_error_messages: log.warnErrorMessages,
    },
    { event: "measure_r_top_launches", venue: "lab", top: r.top_launches },
  ];
}

function main(argv: string[]): number {
  const [mode, ...rest] = argv;
  const opt = (flag: string): string | undefined => {
    const i = rest.indexOf(flag);
    return i >= 0 ? rest[i + 1] : undefined;
  };
  const runDir = opt("--run");
  const rowsPath = opt("--rows");
  const shasumsPath = opt("--node-shasums");
  if ((mode !== "61" && mode !== "r") || runDir === undefined || rowsPath === undefined) {
    console.error(
      "usage: lab-analyze.ts 61|r --run <dir> --rows <rows.jsonl> [--node-shasums <SHASUMS256.txt>]",
    );
    return 2;
  }
  const rowsText = readFileSync(rowsPath, "utf8");
  const options: Options =
    shasumsPath === undefined ? {} : { nodeShasums: readFileSync(shasumsPath, "utf8") };
  const lines =
    mode === "61"
      ? analyzeRun61(runDir, rowsText, options)
      : analyzeRunR(runDir, rowsText, options);
  for (const line of lines) console.info(JSON.stringify(line));
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exitCode = main(process.argv.slice(2));
}
