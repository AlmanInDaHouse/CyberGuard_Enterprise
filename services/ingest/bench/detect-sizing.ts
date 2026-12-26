// The harness of the sizing note's #25 and #35 measurements (docs/product/sizing-note.md): the
// production detection driver over the testcontainers backends, under the load of
// detect-load.ts, one step of the ladder after another. Not a test of the suite; see
// bench/README.md.
//
// Per step: the stores emptied; N agents enrolled in one org; a day of history inserted at the
// step's rate and the org's cursor set after it, as a driver that kept up would have left it;
// then the driver, wired as startProdDetectionDriver wires it (services/ingest/src/detect/
// driver.ts) with each cycle timed, for the step's minutes of load, and until the canaries are
// alerted or the drain wait ends. Each step prints one JSON line, `sizing_step`.
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import {
  appendFileSync,
  copyFileSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  writeFileSync,
} from "node:fs";
import { cpus, tmpdir, totalmem } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { type ClickHouseClient, type ClickHouseSettings, createClient } from "@clickhouse/client";
import pg from "pg";
import { pino } from "pino";
import { type Config, loadConfig } from "../src/config.js";
import {
  buildDetectConfig,
  listEnrolledOrgs,
  loadDetectionRules,
  startDetectionDriver,
} from "../src/detect/driver.js";
import { BATCH_LIMIT, runDetectionCycle } from "../src/detect/index.js";
import type { DetectCycleResult } from "../src/detect/types.js";
import { buildServices } from "../src/services.js";
import { startBackends } from "../test/helpers/backends.js";
import { RULES_WINDOWS_DIR, WAVE2_RULES } from "../test/helpers/detect.js";
import type { LoadSpec } from "./detect-load.js";

const here = dirname(fileURLToPath(import.meta.url));
const ORG = "sizing";
/** INGEST_DETECT_INTERVAL_MS's default (services/ingest/src/config.ts). */
const DEFAULT_INTERVAL_MS = 5000;
const SAMPLE_MS = 10_000;
const MAX_UUID = "ffffffff-ffff-ffff-ffff-ffffffffffff";

const { values: opt } = parseArgs({
  options: {
    n: { type: "string", default: "500" },
    launch: { type: "string" },
    terminate: { type: "string" },
    network: { type: "string" },
    logon: { type: "string", default: "0" },
    steps: { type: "string", default: "0.5,1,2,4" },
    f: { type: "string", default: "0.001" },
    "step-minutes": { type: "string", default: "15" },
    "history-hours": { type: "string", default: "24" },
    "canary-every-s": { type: "string", default: "10" },
    "drain-wait-s": { type: "string", default: "180" },
    insert: { type: "string", default: "post" },
    "connection-bench": { type: "string", default: "200" },
    seed: { type: "string", default: "111" },
    out: { type: "string" },
    // The api's events-sizing.ts (SPEC-032 explore_ac_013): the stores of its suite's backends,
    // which hold ingest's tables, named in a JSON file (AttachSpec); and a hold after each step's
    // history, until a line on stdin.
    attach: { type: "string" },
    hold: { type: "boolean", default: false },
    // SPEC-034 corr_ac_012: the correlation canaries (an L1 burst and an N6 sweep) every this
    // many seconds, 0 for none; logons from the endpoints' private addresses, a share of them
    // failures; a share of the connections to private addresses; and the run without the
    // wave-2 rules, its comparison.
    "correlation-canary-every-s": { type: "string", default: "0" },
    "network-logons": { type: "boolean", default: false },
    "private-share": { type: "string", default: "0" },
    "without-wave2": { type: "boolean", default: false },
  },
});

function num(name: string, value: string | undefined): number {
  const v = Number(value);
  if (value === undefined || !Number.isFinite(v) || v < 0) {
    throw new Error(`--${name} takes a number at least 0`);
  }
  return v;
}

const N = num("n", opt.n);
/** Per-endpoint mean rates at T, events a second: r, measured (the note's *The load*). */
const R = {
  launch: num("launch", opt.launch),
  terminate: num("terminate", opt.terminate),
  network: num("network", opt.network),
  logon: num("logon", opt.logon),
};
const STEPS = (opt.steps ?? "").split(",").map((s) => num("steps", s));
const F = num("f", opt.f);
const STEP_MS = num("step-minutes", opt["step-minutes"]) * 60_000;
const HISTORY_S = Math.round(num("history-hours", opt["history-hours"]) * 3600);
const CANARY_MS = num("canary-every-s", opt["canary-every-s"]) * 1000;
const DRAIN_WAIT_MS = num("drain-wait-s", opt["drain-wait-s"]) * 1000;
const BENCH = num("connection-bench", opt["connection-bench"]);
const SEED = num("seed", opt.seed);
const INSERT = opt.insert === "second" ? "second" : "post";
const CORRELATION_CANARY_MS =
  num("correlation-canary-every-s", opt["correlation-canary-every-s"]) * 1000;
const NETWORK_LOGONS = opt["network-logons"] === true;
const PRIVATE_SHARE = num("private-share", opt["private-share"]);
const WITHOUT_WAVE2 = opt["without-wave2"] === true;

/**
 * The rules directory of a run without SPEC-034's eight rules: the repository's other rule files,
 * copied to a directory of their own.
 */
function rulesWithoutWave2(): string {
  const dir = mkdtempSync(join(tmpdir(), "cg-sizing-rules-"));
  const wave2 = new Set(WAVE2_RULES.map((id) => `${id.replace(/^rule\./, "")}.yml`));
  for (const file of readdirSync(RULES_WINDOWS_DIR)) {
    if (/\.ya?ml$/.test(file) && !wave2.has(file)) {
      copyFileSync(join(RULES_WINDOWS_DIR, file), join(dir, file));
    }
  }
  return dir;
}

/** `--attach`'s file: the stores another harness started, which this one neither starts nor stops
 *  nor migrates. Postgres's URL sets ingest's search path. */
interface AttachSpec {
  pgUrl: string;
  chUrl: string;
  chUser: string;
  chPassword: string;
  chDb: string;
  redisUrl: string;
}

/** `--hold`: the next line on stdin. */
function nextLine(): Promise<void> {
  return new Promise((resolve) => {
    const done = () => {
      process.stdin.off("data", done);
      process.stdin.off("end", done);
      process.stdin.pause();
      resolve();
    };
    process.stdin.on("data", done);
    process.stdin.on("end", done);
    process.stdin.resume();
  });
}

function out(event: string, fields: Record<string, unknown>): void {
  const line = JSON.stringify({ event, at: new Date().toISOString(), ...fields });
  console.info(line);
  if (opt.out !== undefined) appendFileSync(opt.out, `${line}\n`);
}

function stats(values: number[]) {
  const s = [...values].sort((a, b) => a - b);
  const at = (q: number) => s[Math.min(s.length - 1, Math.floor(q * s.length))] ?? null;
  const mean = s.length > 0 ? s.reduce((a, b) => a + b, 0) / s.length : null;
  return { n: s.length, mean, p50: at(0.5), p95: at(0.95), max: s[s.length - 1] ?? null };
}

const median = (values: number[]) => stats(values).p50;
const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

function chClient(config: Config, requestTimeout = 600_000): ClickHouseClient {
  return createClient({
    url: config.INGEST_CH_URL,
    username: config.INGEST_CH_USER,
    password: config.INGEST_CH_PASSWORD,
    database: config.INGEST_CH_DB,
    request_timeout: requestTimeout,
    // A long INSERT ... SELECT keeps its connection busy with progress headers, so that no
    // proxy between here and the server closes it as idle.
    clickhouse_settings: {
      send_progress_in_http_headers: 1,
      http_headers_progress_interval_ms: "10000",
    },
  });
}

async function chRows<T>(
  ch: ClickHouseClient,
  query: string,
  params: Record<string, unknown> = {},
): Promise<T[]> {
  const rs = await ch.query({ query, query_params: params, format: "JSONEachRow" });
  return (await rs.json()) as T[];
}

/** ClickHouse's clock, the Docker VM's: arrived_at's default and query_log's event_time. Under
 *  memory pressure the VM's clock stepped back from the host's (Session 111). */
async function serverNowMs(ch: ClickHouseClient): Promise<number> {
  const [r] = await chRows<{ ms: string }>(ch, "SELECT toUnixTimestamp64Milli(now64(3)) AS ms");
  if (r === undefined) throw new Error("ClickHouse gave no clock");
  return Number(r.ms);
}

/** The cost of one connection: opened, queried with SELECT 1 and closed, against the same query
 *  on a client kept open (the note's #25, *What is measured*). */
async function connectionBench(config: Config, pool: pg.Pool, shared: ClickHouseClient) {
  const time = async (fn: () => Promise<unknown>) => {
    const t0 = performance.now();
    await fn();
    return performance.now() - t0;
  };
  const pgFresh: number[] = [];
  const pgPooled: number[] = [];
  const chFresh: number[] = [];
  const chShared: number[] = [];
  const select1 = async (ch: ClickHouseClient) =>
    (await ch.query({ query: "SELECT 1", format: "JSONEachRow" })).json();
  for (let i = 0; i < BENCH; i++) {
    pgFresh.push(
      await time(async () => {
        const p = new pg.Pool({ connectionString: config.INGEST_PG_URL });
        try {
          await p.query("SELECT 1");
        } finally {
          await p.end();
        }
      }),
    );
    pgPooled.push(await time(() => pool.query("SELECT 1")));
    chFresh.push(
      await time(async () => {
        const c = chClient(config, 30_000);
        try {
          await select1(c);
        } finally {
          await c.close();
        }
      }),
    );
    chShared.push(await time(() => select1(shared)));
  }
  const pg1 = (median(pgFresh) ?? 0) - (median(pgPooled) ?? 0);
  const ch1 = (median(chFresh) ?? 0) - (median(chShared) ?? 0);
  return {
    iterations: BENCH,
    pg_fresh_ms: stats(pgFresh),
    pg_pooled_ms: stats(pgPooled),
    ch_fresh_ms: stats(chFresh),
    ch_shared_ms: stats(chShared),
    pg_connection_ms: pg1,
    ch_connection_ms: ch1,
  };
}

/** The stores emptied of the last step: events, heartbeats, the alerts and incidents, the cursor
 *  and the agents. The server CA stays. Rows are deleted, not truncated: a TRUNCATE of agents
 *  cascades to playbook_executions, whose trigger refuses any TRUNCATE (migration 0008); with
 *  SOAR idle that table holds no row a DELETE would reach. */
async function resetStores(ch: ClickHouseClient, pool: pg.Pool): Promise<void> {
  await ch.command({ query: "TRUNCATE TABLE cges_events" });
  await ch.command({ query: "TRUNCATE TABLE heartbeats" });
  for (const table of ["alerts", "incidents", "detect_watermark", "agents"]) {
    await pool.query(`DELETE FROM ${table}`);
  }
}

async function enrollAgents(pool: pg.Pool, ids: string[]): Promise<void> {
  await pool.query(
    `INSERT INTO agents (agent_id, org_id, pubkey, cert_pem, expires_at)
     SELECT id, $2, '\\x00'::bytea, 'sizing', now() + interval '1 day' FROM unnest($1::uuid[]) AS id`,
    [ids, ORG],
  );
}

const HISTORY_IMAGES = [
  ["C:\\Windows\\System32\\svchost.exe", "svchost.exe"],
  ["C:\\Windows\\System32\\conhost.exe", "conhost.exe"],
  ["C:\\Windows\\System32\\RuntimeBroker.exe", "RuntimeBroker.exe"],
  ["C:\\Windows\\System32\\backgroundTaskHost.exe", "backgroundTaskHost.exe"],
  ["C:\\Windows\\System32\\SearchProtocolHost.exe", "SearchProtocolHost.exe"],
  ["C:\\Windows\\System32\\taskhostw.exe", "taskhostw.exe"],
  ["C:\\Windows\\System32\\dllhost.exe", "dllhost.exe"],
  ["C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "chrome.exe"],
  ["C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe", "msedge.exe"],
  ["C:\\Windows\\System32\\cmd.exe", "cmd.exe"],
] as const;

/** Each endpoint's long-lived processes, the parents of its Launches: explorer.exe and the
 *  services' hosts. Each launches once in the history, so the parent resolution finds them. */
const PARENT_IMAGES = [
  ["C:\\Windows\\explorer.exe", "explorer.exe"],
  ["C:\\Windows\\System32\\services.exe", "services.exe"],
  ["C:\\Windows\\System32\\svchost.exe", "svchost.exe"],
  ["C:\\Windows\\System32\\svchost.exe", "svchost.exe"],
  ["C:\\Windows\\System32\\taskhostw.exe", "taskhostw.exe"],
  ["C:\\Windows\\System32\\sihost.exe", "sihost.exe"],
  ["C:\\Windows\\System32\\RuntimeBroker.exe", "RuntimeBroker.exe"],
  ["C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "chrome.exe"],
] as const;

/** Endpoint i's parents' pids, distinct within the endpoint; the load's Launches use them too. */
function parentPids(n: number): number[][] {
  return Array.from({ length: n }, (_, i) =>
    PARENT_IMAGES.map((_, k) => 4 * (1 + ((i * 7919 + k * 104_729 + 17) % 65_000))),
  );
}

const asTime = (ms: string) => `toDateTime64(fromUnixTimestamp64Milli(${ms}, 'UTC'), 9, 'UTC')`;

// The history goes in by chunks of numbers, each INSERT on one thread under a memory bound:
// one INSERT of a day at T/2 took about 4 GB of the development host within a minute (Session
// 111). Each chunk keeps the global number, so the rows are the same as in one INSERT. Its insert
// blocks are a quarter of ClickHouse's default: with the default's 1 048 576 rows a chunk's peak
// was 1098 MiB, and one chunk of Session 112's first run reached the bound; with these it is 521
// MiB (bench/chunk-memory.ts). The parts are smaller and more, and merge before the step.
const HISTORY_CHUNK = 1_000_000;
const HISTORY_SETTINGS: ClickHouseSettings = {
  max_insert_threads: "1",
  max_threads: 2,
  max_memory_usage: "1500000000",
  min_insert_block_size_rows: "262144",
  min_insert_block_size_bytes: "67108864",
};

async function inChunks(
  total: number,
  insert: (start: number, count: number) => Promise<unknown>,
): Promise<void> {
  for (let start = 0; start < total; start += HISTORY_CHUNK) {
    await insert(start, Math.min(HISTORY_CHUNK, total - start));
  }
}

/**
 * A day of history at the step's rate, inserted by ClickHouse itself (INSERT ... SELECT from
 * numbers), its events spread evenly over [t0, t0 + span) and each arrived 5 s after its time,
 * in the step's class mix. The parent resolution reads a day back (PARENT_LOOKBACK_SECONDS,
 * services/ingest/src/detect/types.ts), so a cycle's cost depends on it. As the agent writes
 * them: each endpoint's parents launch once, 30 minutes into the day; each process's Launch
 * names one of them as its parent, and its Terminate, 1 s to 10 minutes later, carries the
 * Launch's process_uid (ADR-0011 §6).
 */
async function prefillHistory(
  config: Config,
  ids: string[],
  rates: typeof R,
  endMs: number,
  pools: number[][],
): Promise<{ rows: number; ms: number }> {
  const spanMs = HISTORY_S * 1000;
  const t0 = endMs - spanMs;
  const procs = Math.round(rates.launch * ids.length * HISTORY_S);
  const others = Math.round((rates.network + rates.logon) * ids.length * HISTORY_S);
  const ch = chClient(config, 3_600_000);
  const started = performance.now();
  const common = { org: ORG, agents: ids, pools, t0, spanMs };
  try {
    await ch.command({
      query: `
        INSERT INTO cges_events
          (agent_id, org_id, event_id, class_uid, activity_id, process_pid, process_uid,
           process_name, process_created_time, image_file_name, time, arrived_at)
        SELECT toUUID(agents[i]), {org:String}, generateUUIDv4(number), 1007, 1, pid,
               concat(toString(pid), '-', toString(tms)), names[k], ${asTime("tms")}, images[k],
               ${asTime("tms")}, fromUnixTimestamp64Milli(tms + 5000, 'UTC')
        FROM (
          SELECT number, {agents:Array(String)} AS agents, {pools:Array(Array(UInt32))} AS pools,
                 {images:Array(String)} AS images, {names:Array(String)} AS names,
                 intDiv(number, length(images)) + 1 AS i, (number % length(images)) + 1 AS k,
                 pools[i][k] AS pid, toInt64({t0:Int64} + 1800000) AS tms
          FROM numbers({n:UInt64})
        )
      `,
      query_params: {
        ...common,
        images: PARENT_IMAGES.map((i) => i[0]),
        names: PARENT_IMAGES.map((i) => i[1]),
        n: ids.length * PARENT_IMAGES.length,
      },
    });
    if (procs > 0) {
      await inChunks(procs, (start, count) =>
        ch.command({
          query: `
          INSERT INTO cges_events
            (agent_id, org_id, event_id, class_uid, activity_id, process_pid, process_uid,
             process_name, process_created_time, process_exit_code, process_parent_pid,
             image_file_name, time, arrived_at)
          SELECT toUUID(agents[i]), {org:String}, generateUUIDv4(number * 2 + act), 1007, act, pid,
                 concat(toString(pid), '-', toString(tl)), names[idx],
                 if(act = 1, toNullable(${asTime("tl")}), NULL),
                 if(act = 2, toNullable(toInt32(0)), NULL),
                 if(act = 1, toNullable(pools[i][1 + cityHash64(number, 4) % length(pools[i])]), NULL),
                 images[idx], ${asTime("t")}, fromUnixTimestamp64Milli(t + 5000, 'UTC')
          FROM (
            SELECT number, {agents:Array(String)} AS agents, {pools:Array(Array(UInt32))} AS pools,
                   {images:Array(String)} AS images, {names:Array(String)} AS names,
                   (number % length(agents)) + 1 AS i,
                   toInt64({t0:Int64} + intDiv(number * {spanMs:UInt64}, {procs:UInt64})) AS tl,
                   toUInt32(4 * (1 + cityHash64(number, 2) % 65000)) AS pid,
                   (cityHash64(number, 3) % length(images)) + 1 AS idx,
                   arrayJoin(if((cityHash64(number, 8) % 1000000) / 1000000.0 < {pT:Float64},
                                [1, 2], [1])) AS act,
                   toInt64(if(act = 1, tl, least(tl + 1000 + toInt64(cityHash64(number, 7) % 600000),
                                                 {t0:Int64} + toInt64({spanMs:UInt64}) - 1))) AS t
            FROM numbers({start:UInt64}, {count:UInt64})
          )
        `,
          query_params: {
            ...common,
            images: HISTORY_IMAGES.map((i) => i[0]),
            names: HISTORY_IMAGES.map((i) => i[1]),
            procs,
            pT: Math.min(1, rates.terminate / rates.launch),
            start,
            count,
          },
          clickhouse_settings: HISTORY_SETTINGS,
        }),
      );
    }
    if (others > 0) {
      await inChunks(others, (start, count) =>
        ch.command({
          query: `
          INSERT INTO cges_events
            (agent_id, org_id, event_id, class_uid, activity_id, process_pid, process_uid,
             process_name, image_file_name, time, arrived_at, src_ip, src_port, dst_ip, dst_port,
             net_protocol, net_direction, user_uid, user_name, user_domain, logon_type_id,
             status_id, auth_protocol)
          SELECT toUUID(agents[i]), {org:String}, generateUUIDv4(number), cls, 1,
                 if(cls = 4001, pools[i][length(pools[i])], 0), '',
                 if(cls = 4001, 'chrome.exe', ''), if(cls = 4001, {chrome:String}, ''),
                 ${asTime("tms")}, fromUnixTimestamp64Milli(tms + 5000, 'UTC'),
                 if(cls = 4001, '10.0.0.10', ''),
                 if(cls = 4001, toUInt16(49152 + cityHash64(number, 5) % 16000), toUInt16(0)),
                 if(cls = 4001, concat('203.0.113.', toString(1 + cityHash64(number, 6) % 250)), ''),
                 if(cls = 4001, toUInt16(443), toUInt16(0)),
                 if(cls = 4001, 'tcp', ''), if(cls = 4001, 'outbound', ''),
                 if(cls = 3002, 'S-1-5-18', ''), if(cls = 3002, 'SYSTEM', ''),
                 if(cls = 3002, 'NT AUTHORITY', ''), if(cls = 3002, toUInt8(5), toUInt8(0)),
                 if(cls = 3002, toUInt8(1), toUInt8(0)), if(cls = 3002, 'Negotiate', '')
          FROM (
            SELECT number, {agents:Array(String)} AS agents, {pools:Array(Array(UInt32))} AS pools,
                   (number % length(agents)) + 1 AS i,
                   if((cityHash64(number, 1) % 1000000) / 1000000.0 < {pN:Float64}, 4001, 3002) AS cls,
                   toInt64({t0:Int64} + intDiv(number * {spanMs:UInt64}, {others:UInt64})) AS tms
            FROM numbers({start:UInt64}, {count:UInt64})
          )
        `,
          query_params: {
            ...common,
            chrome: PARENT_IMAGES[PARENT_IMAGES.length - 1]?.[0] ?? "",
            others,
            pN: rates.network / (rates.network + rates.logon),
            start,
            count,
          },
          clickhouse_settings: HISTORY_SETTINGS,
        }),
      );
    }
    const [c] = await chRows<{ n: string }>(
      ch,
      "SELECT count() AS n FROM cges_events WHERE org_id = {org:String}",
      { org: ORG },
    );
    return { rows: Number(c?.n ?? 0), ms: performance.now() - started };
  } finally {
    await ch.close();
  }
}

/** Wait until no merge of cges_events runs, twice in a row, or `limitMs`. */
async function settleMerges(ch: ClickHouseClient, limitMs: number): Promise<number> {
  const t0 = Date.now();
  let quiet = 0;
  while (Date.now() - t0 < limitMs && quiet < 2) {
    const [m] = await chRows<{ n: string }>(
      ch,
      "SELECT count() AS n FROM system.merges WHERE database = currentDatabase() AND table = 'cges_events'",
    );
    quiet = Number(m?.n ?? 0) === 0 ? quiet + 1 : 0;
    await sleep(5000);
  }
  return Date.now() - t0;
}

/**
 * cges_events' parts: the active ones, and the inactive ones ClickHouse keeps for a while after
 * a merge, with their bytes on disk (debt #188); and the merges running.
 */
async function storeShape(ch: ClickHouseClient) {
  const byState = await chRows<{ active: number; parts: string; rows: string; bytes: string }>(
    ch,
    `SELECT active, count() AS parts, sum(rows) AS rows, sum(bytes_on_disk) AS bytes
     FROM system.parts
     WHERE database = currentDatabase() AND table = 'cges_events'
     GROUP BY active`,
  );
  const p = byState.find((s) => Number(s.active) === 1);
  const i = byState.find((s) => Number(s.active) === 0);
  const [m] = await chRows<{ n: string }>(
    ch,
    "SELECT count() AS n FROM system.merges WHERE database = currentDatabase() AND table = 'cges_events'",
  );
  return {
    parts: Number(p?.parts ?? 0),
    rows: Number(p?.rows ?? 0),
    bytes: Number(p?.bytes ?? 0),
    inactiveParts: Number(i?.parts ?? 0),
    inactiveBytes: Number(i?.bytes ?? 0),
    merges: Number(m?.n ?? 0),
  };
}

async function pgSessions(pool: pg.Pool): Promise<number> {
  const r = await pool.query<{ sessions: string }>(
    "SELECT sessions FROM pg_stat_database WHERE datname = current_database()",
  );
  return Number(r.rows[0]?.sessions ?? 0);
}

interface Cycle {
  atMs: number;
  wallMs: number;
  events: number;
  alerts: number;
}

interface Canary {
  /** `process`, the Launch pair; `burst` and `sweep`, SPEC-034's L1 and N6 (corr_ac_012). */
  kind: "process" | "burst" | "sweep";
  seq: number;
  agentId: string;
  eventId: string;
  sentAtMs: number;
  offsetMs: number;
}

async function runStep(
  config: Config,
  services: Awaited<ReturnType<typeof buildServices>>,
  k: number,
  conn: { pg_connection_ms: number; ch_connection_ms: number },
): Promise<void> {
  const ch = services.ch;
  const pool = services.pool;
  const rates = {
    launch: R.launch * k,
    terminate: R.terminate * k,
    network: R.network * k,
    logon: R.logon * k,
  };
  const tRows = N * (rates.launch + rates.terminate + rates.network + rates.logon);
  const tpRows = N * (rates.launch + rates.terminate);

  await resetStores(ch, pool);
  const ids = Array.from({ length: N }, () => randomUUID());
  await enrollAgents(pool, ids);
  const pools = parentPids(N);
  // The history ends on ClickHouse's clock: the load's rows take arrived_at's default, and the
  // cursor starts after the history's last row, so a VM clock behind the host's would put the
  // load's first rows behind the cursor.
  const stepStart = Date.now();
  const stepServerMs = await serverNowMs(ch);
  const history = await prefillHistory(config, ids, rates, stepServerMs - 10_000, pools);
  const mergeWaitMs = await settleMerges(ch, 300_000);
  const shapeBefore = await storeShape(ch);
  const [sample] = await chRows<{ image: string }>(
    ch,
    `SELECT image_file_name AS image FROM cges_events
     WHERE org_id = {org:String} AND class_uid = 1007 LIMIT 1`,
    { org: ORG },
  );
  const [last] = await chRows<{ at: string }>(
    ch,
    "SELECT toString(max(arrived_at)) AS at FROM cges_events WHERE org_id = {org:String}",
    { org: ORG },
  );
  if (history.rows > 0 && last !== undefined) {
    await pool.query(
      `INSERT INTO detect_watermark (org_id, last_arrived_at, last_event_id, updated_at)
       VALUES ($1, $2, $3, now())`,
      [ORG, last.at, MAX_UUID],
    );
  }
  if (opt.hold) {
    // The history in place and the cursor after it, the stores quiet: another harness measures
    // them (the api's events-sizing.ts) and sends a line when the load may start.
    out("sizing_history", {
      k,
      org: ORG,
      agent_ids: ids,
      rows: history.rows,
      end_ms: stepServerMs - 10_000,
      hours: HISTORY_S / 3600,
    });
    await nextLine();
  }

  // The driver, wired as startProdDetectionDriver wires it, each cycle and pass recorded.
  const rules = loadDetectionRules(config);
  const cycles: Cycle[] = [];
  const logs: Record<string, number> = {};
  const passErrors: string[] = [];
  let passes = 0;
  const sessionsBefore = await pgSessions(pool);
  const loadStartServerMs = await serverNowMs(ch);
  const loadStart = Date.now();
  if (opt.hold) out("sizing_load_start", { k, minutes: STEP_MS / 60_000 });
  const driver = startDetectionDriver({
    intervalMs: config.INGEST_DETECT_INTERVAL_MS,
    listOrgs: () => {
      passes += 1;
      return listEnrolledOrgs(pool);
    },
    runCycle: async (orgId): Promise<DetectCycleResult> => {
      const t0 = performance.now();
      const atMs = Date.now() - loadStart;
      const result = await runDetectionCycle(
        { ...buildDetectConfig(config, orgId, { pool, ch }), rules },
        services.notify ?? undefined,
        services.soar ?? undefined,
      );
      cycles.push({
        atMs,
        wallMs: performance.now() - t0,
        events: result.eventsEvaluated,
        alerts: result.alertsWritten,
      });
      return result;
    },
    log: (event, fields) => {
      logs[event] = (logs[event] ?? 0) + 1;
      if (event === "detect_driver_pass_error") passErrors.push(JSON.stringify(fields));
    },
  });

  // The load, in a process of its own.
  const dir = mkdtempSync(join(tmpdir(), "cg-sizing-"));
  const specPath = join(dir, "spec.json");
  const spec: LoadSpec = {
    chUrl: config.INGEST_CH_URL,
    chUser: config.INGEST_CH_USER,
    chPassword: config.INGEST_CH_PASSWORD,
    chDb: config.INGEST_CH_DB,
    orgId: ORG,
    agentIds: ids,
    parentPids: pools,
    rates,
    f: F,
    durationMs: STEP_MS,
    canaryEveryMs: CANARY_MS,
    insert: INSERT,
    seed: SEED + Math.round(k * 1000),
    correlationCanaryEveryMs: CORRELATION_CANARY_MS,
    networkLogons: NETWORK_LOGONS,
    privateShare: PRIVATE_SHARE,
  };
  writeFileSync(specPath, JSON.stringify(spec));
  const canaries: Canary[] = [];
  const progress: Record<string, unknown>[] = [];
  let done: Record<string, unknown> | null = null;
  const child = spawn(
    process.execPath,
    ["--import", "tsx", join(here, "detect-load.ts"), specPath],
    { stdio: ["ignore", "pipe", "inherit"] },
  );
  let buffered = "";
  child.stdout.on("data", (d: Buffer) => {
    buffered += d.toString("utf8");
    let nl = buffered.indexOf("\n");
    while (nl >= 0) {
      const line = buffered.slice(0, nl);
      buffered = buffered.slice(nl + 1);
      nl = buffered.indexOf("\n");
      try {
        const m = JSON.parse(line) as Record<string, unknown> & { type: string };
        if (m.type === "canary") canaries.push({ kind: "process", ...m } as unknown as Canary);
        else if (m.type === "progress") progress.push(m);
        else if (m.type === "done" || m.type === "error") done = m;
      } catch {
        // not a line of the load's
      }
    }
  });
  const exited = new Promise<number | null>((resolve) => child.on("exit", resolve));

  // Every SAMPLE_MS: the backlog behind the cursor, its oldest row's age, and the store.
  const samples: Record<string, number>[] = [];
  let sampling = true;
  const sampler = (async () => {
    while (sampling) {
      await sleep(SAMPLE_MS);
      try {
        const c = await pool.query<{ last_arrived_at: string; last_event_id: string }>(
          "SELECT last_arrived_at, last_event_id FROM detect_watermark WHERE org_id = $1",
          [ORG],
        );
        const cur = c.rows[0] ?? {
          last_arrived_at: "1970-01-01 00:00:00.000",
          last_event_id: "00000000-0000-0000-0000-000000000000",
        };
        const [b] = await chRows<{ n: string; oldest: string; now: string }>(
          ch,
          `SELECT count() AS n, toUnixTimestamp64Milli(min(arrived_at)) AS oldest,
                  toUnixTimestamp64Milli(now64(3)) AS now
           FROM cges_events
           WHERE org_id = {org:String} AND class_uid = 1007
             AND arrived_at >= {at:DateTime64(3, 'UTC')}
             AND (arrived_at, event_id) > ({at:DateTime64(3, 'UTC')}, {id:UUID})`,
          { org: ORG, at: cur.last_arrived_at, id: cur.last_event_id },
        );
        const shape = await storeShape(ch);
        const n = Number(b?.n ?? 0);
        samples.push({
          atMs: Date.now() - loadStart,
          backlogRows: n,
          backlogAgeMs: n > 0 ? Number(b?.now ?? 0) - Number(b?.oldest ?? 0) : 0,
          parts: shape.parts,
          inactiveParts: shape.inactiveParts,
          inactiveBytes: shape.inactiveBytes,
          merges: shape.merges,
        });
      } catch (e) {
        samples.push({ atMs: Date.now() - loadStart, sampleError: 1 });
        console.error(String(e));
      }
    }
  })();

  const exitCode = await exited;
  const loadEnd = Date.now();
  const loadEndOffsetMs = (await serverNowMs(ch)) - Date.now();

  // The drain: until every canary a rule of the run alerts is alerted, or DRAIN_WAIT_MS. Without
  // the wave-2 rules the bursts and the sweeps alert nothing.
  const awaited = canaries.filter((c) => c.kind === "process" || !WITHOUT_WAVE2);
  const alertedAt = new Map<string, number>();
  const readAlerts = async () => {
    const r = await pool.query<{ event_id: string; created_at: Date }>(
      `SELECT e::text AS event_id, a.created_at FROM alerts a, unnest(a.source_events) AS e
       WHERE a.org_id = $1 AND e = ANY($2::uuid[])`,
      [ORG, canaries.map((c) => c.eventId)],
    );
    for (const row of r.rows) alertedAt.set(row.event_id, row.created_at.getTime());
  };
  const drainStart = Date.now();
  while (Date.now() - drainStart < DRAIN_WAIT_MS) {
    await readAlerts();
    if (awaited.every((c) => alertedAt.has(c.eventId))) break;
    await sleep(5000);
  }
  await readAlerts();
  const drainMs = Date.now() - drainStart;
  await driver.stop();
  sampling = false;
  await sampler;
  const sessionsAfter = await pgSessions(pool);
  const loadSeconds = (loadEnd - loadStart) / 1000;

  // The canaries' lag: the alert's created_at less the child's arrived_at.
  const arrived = new Map<string, number>();
  if (canaries.length > 0) {
    const rows = await chRows<{ id: string; ms: string }>(
      ch,
      `SELECT toString(event_id) AS id, toUnixTimestamp64Milli(arrived_at) AS ms FROM cges_events
       WHERE org_id = {org:String} AND event_id IN {ids:Array(UUID)}`,
      { org: ORG, ids: canaries.map((c) => c.eventId) },
    );
    for (const r of rows) arrived.set(r.id, Number(r.ms));
  }
  /** The lags of the canaries of `kind`: the alert's created_at less the end's arrived_at. */
  const lagsOf = (kind: Canary["kind"]) =>
    canaries
      .filter((c) => c.kind === kind)
      .map((c) => {
        const a = alertedAt.get(c.eventId);
        const t = arrived.get(c.eventId);
        return a === undefined || t === undefined ? null : { offsetMs: c.offsetMs, lagMs: a - t };
      })
      .filter((x): x is { offsetMs: number; lagMs: number } => x !== null);
  const lags = lagsOf("process");
  const processCanaries = canaries.filter((c) => c.kind === "process").length;
  const firstLags = lags.filter((l) => l.offsetMs < 5 * 60_000).map((l) => l.lagMs);
  const lastLags = lags.filter((l) => l.offsetMs >= STEP_MS - 5 * 60_000).map((l) => l.lagMs);
  /** SPEC-034 corr_ac_012: a correlation canary's lags, and #35's two thresholds over them. */
  const correlationCanary = (kind: "burst" | "sweep") => {
    const own = lagsOf(kind);
    const first = median(own.filter((l) => l.offsetMs < 5 * 60_000).map((l) => l.lagMs));
    const last = median(own.filter((l) => l.offsetMs >= STEP_MS - 5 * 60_000).map((l) => l.lagMs));
    const lagStats = stats(own.map((l) => l.lagMs));
    return {
      sent: canaries.filter((c) => c.kind === kind).length,
      alerted: own.length,
      lag_ms: lagStats,
      median_first_5_min_ms: first,
      median_last_5_min_ms: last,
      lag_p95_over_25s: lagStats.p95 === null ? null : lagStats.p95 > 25_000,
      lag_drift_over_5s: first === null || last === null ? null : last - first > 5_000,
    };
  };

  // The read-model's queries in ClickHouse's own log: their times and rows, and the client
  // ports that carried them, one per connection. The log holds each query as the server
  // formatted it, its parameters substituted: `(org_id = 'sizing')`.
  await ch.command({ query: "SYSTEM FLUSH LOGS" });
  const readModel = `
     type = 'QueryFinish' AND event_time >= toDateTime({since:UInt32})
       AND position(query, 'FROM cges_events') > 0
       AND position(query, {orgClause:String}) > 0
       AND position(query, 'system.query_log') = 0`;
  // query_log's event_time is ClickHouse's clock: the window starts at the load's start on it.
  const logParams = {
    since: Math.floor(loadStartServerMs / 1000),
    orgClause: `(org_id = '${ORG}')`,
  };
  // The two parent queries are told apart by their pairs' filter and their activity, with or
  // without FINAL (SPEC-018 Amendment 2026-12-06 dropped it). A correlation's window read
  // (SPEC-034 §Data contracts §4) by its query id, its rule's id and a UUID, first: N6's
  // filters on the same pairs' columns.
  const parents = `position(query, '(agent_id, process_pid) IN') > 0`;
  const kindOf = `multiIf(startsWith(query_id, 'rule.'),
               concat('window:', splitByChar('/', query_id)[1]),
               query LIKE '%subtractMilliseconds(now64(3)%', 'children',
               ${parents} AND position(query, 'activity_id = 1') > 0, 'launches',
               ${parents} AND position(query, 'activity_id = 2') > 0, 'terminates', 'other')`;
  const [connRow] = await chRows<{ ports: string }>(
    ch,
    `SELECT uniqExact(port) AS ports FROM system.query_log
     WHERE ${readModel} AND ${kindOf} != 'other'`,
    logParams,
  );
  const kinds = await chRows<{
    kind: string;
    n: string;
    p50: number;
    p95: number;
    max: number;
    rows_p50: number;
    rows_p95: number;
    rows_max: number;
    result_rows_max: number;
    bytes_p50: number;
    mem_p50: number;
    mem_p95: number;
    mem_max: number;
    ports: string;
  }>(
    ch,
    `SELECT
       ${kindOf} AS kind,
       count() AS n,
       quantile(0.5)(query_duration_ms) AS p50,
       quantile(0.95)(query_duration_ms) AS p95,
       max(query_duration_ms) AS max,
       quantile(0.5)(read_rows) AS rows_p50,
       quantile(0.95)(read_rows) AS rows_p95,
       max(read_rows) AS rows_max,
       max(result_rows) AS result_rows_max,
       quantile(0.5)(read_bytes) AS bytes_p50,
       quantile(0.5)(memory_usage) AS mem_p50,
       quantile(0.95)(memory_usage) AS mem_p95,
       max(memory_usage) AS mem_max,
       uniqExact(port) AS ports
     FROM system.query_log
     WHERE ${readModel}
     GROUP BY kind ORDER BY kind`,
    logParams,
  );

  const shapeAfter = await storeShape(ch);
  const [alertCount] = (
    await pool.query<{ n: string }>("SELECT count(*) AS n FROM alerts WHERE org_id = $1", [ORG])
  ).rows;
  const wall = cycles.map((c) => c.wallMs);
  const full = cycles.filter((c) => c.events === BATCH_LIMIT).map((c) => c.wallMs);
  const cycleStats = stats(wall);
  const readConnections = Number(connRow?.ports ?? 0);
  const chPerCycle = cycles.length > 0 ? readConnections / cycles.length : 0;
  const pgPerCycle = cycles.length > 0 ? (sessionsAfter - sessionsBefore) / cycles.length : 0;
  // A connection that measured no dearer than a kept one costs nothing here.
  const connMsPerCycle =
    pgPerCycle * Math.max(0, conn.pg_connection_ms) +
    chPerCycle * Math.max(0, conn.ch_connection_ms);
  const lagStats = stats(lags.map((l) => l.lagMs));
  const rowsPerS = progress
    .map((p, i) => {
      const prev = i === 0 ? 0 : Number(progress[i - 1]?.rowsInserted ?? 0);
      return (Number(p.rowsInserted ?? 0) - prev) / (SAMPLE_MS / 1000);
    })
    .slice(1);
  const insertP95 = progress.map((p) =>
    Number((p.insertMs as { p95?: number } | undefined)?.p95 ?? 0),
  );
  const drainCaps = logs.detect_driver_drain_cap_reached ?? 0;

  out("sizing_step", {
    k,
    n: N,
    rates_per_endpoint: rates,
    t_rows_per_s: tRows,
    tp_rows_per_s: tpRows,
    f: F,
    insert: INSERT,
    step_minutes: STEP_MS / 60_000,
    rules: rules.length,
    without_wave2: WITHOUT_WAVE2,
    network_logons: NETWORK_LOGONS,
    private_share: PRIVATE_SHARE,
    // ClickHouse's clock less the host's, at the history, the load's start and its end.
    clock_offset_ms: {
      history: stepServerMs - stepStart,
      load_start: loadStartServerMs - loadStart,
      load_end: loadEndOffsetMs,
    },
    history: {
      hours: HISTORY_S / 3600,
      rows: history.rows,
      insert_ms: history.ms,
      merge_wait_ms: mergeWaitMs,
      store: shapeBefore,
      sample_image: sample?.image ?? null,
    },
    load: {
      exit_code: exitCode,
      seconds: loadSeconds,
      done,
      rows_per_s: stats(rowsPerS),
      insert_ms_p95_per_interval: stats(insertP95),
    },
    driver: {
      passes,
      cycles: cycles.length,
      cycle_ms: cycleStats,
      full_cycles: full.length,
      c_ms: stats(full),
      events_evaluated: cycles.reduce((a, c) => a + c.events, 0),
      alerts_written: cycles.reduce((a, c) => a + c.alerts, 0),
      drain_cap_reached: drainCaps,
      pass_errors: passErrors.slice(0, 5),
      pass_error_count: passErrors.length,
    },
    connections: {
      pg_sessions: sessionsAfter - sessionsBefore,
      pg_per_cycle: pgPerCycle,
      ch_read_connections: readConnections,
      ch_per_cycle: chPerCycle,
      ms_per_cycle: connMsPerCycle,
      share_of_cycle: cycleStats.mean ? connMsPerCycle / cycleStats.mean : null,
    },
    query_log: kinds,
    backlog: {
      rows: stats(samples.map((s) => s.backlogRows ?? 0)),
      age_ms: stats(samples.map((s) => s.backlogAgeMs ?? 0)),
      final: samples.at(-1) ?? null,
      // [seconds, backlog rows, backlog age, active parts, inactive parts, their bytes]: #188's.
      series: samples.map((s) => [
        Math.round((s.atMs ?? 0) / 1000),
        s.backlogRows,
        s.backlogAgeMs,
        s.parts,
        s.inactiveParts,
        s.inactiveBytes,
      ]),
      inactive_parts: stats(samples.map((s) => s.inactiveParts ?? 0)),
      inactive_bytes: stats(samples.map((s) => s.inactiveBytes ?? 0)),
    },
    store_after: shapeAfter,
    canaries: {
      sent: processCanaries,
      alerted: lags.length,
      drain_ms: drainMs,
      lag_ms: lagStats,
      median_first_5_min_ms: median(firstLags),
      median_last_5_min_ms: median(lastLags),
    },
    // SPEC-034 corr_ac_012: the L1 bursts' and the N6 sweeps' lags and #35's thresholds over
    // them; none when the run has no correlation canary, or without the wave-2 rules.
    correlation_canaries:
      CORRELATION_CANARY_MS > 0 && !WITHOUT_WAVE2
        ? { burst: correlationCanary("burst"), sweep: correlationCanary("sweep") }
        : null,
    alerts_in_org: Number(alertCount?.n ?? 0),
    thresholds: {
      lag_p95_over_25s: lagStats.p95 === null ? null : lagStats.p95 > 25_000,
      lag_drift_over_5s:
        median(firstLags) === null || median(lastLags) === null
          ? null
          : (median(lastLags) ?? 0) - (median(firstLags) ?? 0) > 5_000,
      unalerted_canaries: processCanaries - lags.length,
      drain_cap_on_most_passes: passes > 0 ? drainCaps > passes / 2 : null,
      cycle_p95_over_2500ms: cycleStats.p95 === null ? null : cycleStats.p95 > 2500,
      connections_share_20pct_or_more:
        cycleStats.mean === null ? null : connMsPerCycle / cycleStats.mean >= 0.2,
    },
  });
}

async function main(): Promise<void> {
  if (R.launch + R.terminate + R.network + R.logon === 0) {
    throw new Error("give r: --launch, --terminate, --network and --logon, events a second");
  }
  const backends = opt.attach === undefined ? await startBackends() : null;
  // Docker Desktop on Windows now and then hangs a new connection to localhost that goes to
  // ::1 (Session 111); the harness and the driver it runs connect to 127.0.0.1.
  const v4 = (url: string) =>
    url.replace("//localhost:", "//127.0.0.1:").replace("@localhost:", "@127.0.0.1:");
  const base = backends?.config ?? attachedConfig(opt.attach as string);
  const config: Config = {
    ...base,
    INGEST_CH_URL: v4(base.INGEST_CH_URL),
    INGEST_PG_URL: v4(base.INGEST_PG_URL),
    INGEST_REDIS_URL: v4(base.INGEST_REDIS_URL),
    INGEST_DETECT_INTERVAL_MS: DEFAULT_INTERVAL_MS,
    // The comparison of SPEC-034 corr_ac_012: the rule set less its eight rules.
    ...(WITHOUT_WAVE2 ? { INGEST_DETECT_RULES_DIR: rulesWithoutWave2() } : {}),
  };
  const services = await buildServices(config, [], pino({ level: "warn" }));
  try {
    const [v] = await chRows<{ v: string }>(services.ch, "SELECT version() AS v");
    const pv = await services.pool.query<{ v: string }>("SHOW server_version");
    const conn = await connectionBench(config, services.pool, services.ch);
    out("sizing_start", {
      n: N,
      r_per_endpoint: R,
      t_rows_per_s: N * (R.launch + R.terminate + R.network + R.logon),
      tp_rows_per_s: N * (R.launch + R.terminate),
      steps: STEPS,
      f: F,
      step_minutes: STEP_MS / 60_000,
      history_hours: HISTORY_S / 3600,
      canary_every_s: CANARY_MS / 1000,
      insert: INSERT,
      interval_ms: config.INGEST_DETECT_INTERVAL_MS,
      host: { cpus: cpus().length, memory_gb: totalmem() / 2 ** 30, node: process.version },
      clickhouse: v?.v,
      postgres: pv.rows[0]?.v,
      connection_bench: conn,
    });
    for (const k of STEPS) {
      await runStep(config, services, k, conn);
    }
  } finally {
    await services.close();
    await backends?.stop();
  }
}

/** `--attach`'s stores, as ingest's configuration reads them: the repository's rule set,
 *  notification unset, no migration (the other harness's suite ran ingest's); SOAR is idle, as
 *  in the harness's own runs, with no playbook given to the services. */
function attachedConfig(path: string): Config {
  const spec = JSON.parse(readFileSync(path, "utf8")) as AttachSpec;
  return loadConfig({
    INGEST_PG_URL: spec.pgUrl,
    INGEST_CH_URL: spec.chUrl,
    INGEST_CH_USER: spec.chUser,
    INGEST_CH_PASSWORD: spec.chPassword,
    INGEST_CH_DB: spec.chDb,
    INGEST_REDIS_URL: spec.redisUrl,
    INGEST_CA_PASSPHRASE: "sizing-ca-passphrase",
    INGEST_LOG_LEVEL: "warn",
    INGEST_DETECT_RULES_DIR: RULES_WINDOWS_DIR,
  });
}

main().catch((e: unknown) => {
  console.error(e);
  process.exitCode = 1;
});
