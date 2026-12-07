// Session 112, debts #25 and #35: what one chunk of the sizing harness's history costs in
// ClickHouse's memory (bench/detect-sizing.ts, prefillHistory), at N = 500. Session 112's first
// run failed at T/2 with "Memory limit (for query) exceeded: would use 1.40 GiB" under the
// harness's own bound. One ClickHouse container, no load and no driver. Not part of the
// harness: an experiment whose numbers go in the handoff.
//
//   node --import tsx bench/chunk-memory.ts [--n 500] [--k 0.5] [--count 1000000] --out <file.jsonl>
//
// Each variant inserts one chunk of Launches and Terminates and one chunk of connections, the
// harness's two chunk queries as they stand, under its settings or a variant of them; the store is
// emptied between variants. query_log gives each query's peak memory, time and rows.
import { randomUUID } from "node:crypto";
import { appendFileSync } from "node:fs";
import { freemem } from "node:os";
import { parseArgs } from "node:util";
import { type ClickHouseClient, type ClickHouseSettings, createClient } from "@clickhouse/client";
import { GenericContainer, Wait } from "testcontainers";
import { RETENTION_DEFAULTS, bootstrapClickHouseTables } from "../src/db/clickhouse-bootstrap.js";

const ORG = "sizing";
const HISTORY_S = 86_400;
const { values: opt } = parseArgs({
  options: {
    n: { type: "string", default: "500" },
    k: { type: "string", default: "0.5" },
    count: { type: "string", default: "1000000" },
    out: { type: "string" },
  },
});
const N = Number(opt.n);
const K = Number(opt.k);
const COUNT = Number(opt.count);
const OUT = opt.out;
if (!OUT) throw new Error("--out <file.jsonl>");
// Session 110's r per endpoint, events a second, scaled by k (the sizing note's ladder).
const R = { launch: 0.535 * K, terminate: 0.535 * K, network: 0.1 * K, logon: 0 };
// The host's guard, as the harness's launcher: stop below 1.5 GB free; start a variant only
// with 2.5 GB free.
const GUARD_BYTES = 1_500_000_000;
const START_BYTES = 2_500_000_000;

function out(event: string, fields: Record<string, unknown>): void {
  const line = JSON.stringify({ event, at: new Date().toISOString(), ...fields });
  console.log(line);
  appendFileSync(OUT as string, `${line}${String.fromCharCode(10)}`);
}

async function rows<T>(ch: ClickHouseClient, query: string, params: Record<string, unknown> = {}) {
  const rs = await ch.query({ query, query_params: params, format: "JSONEachRow" });
  return rs.json<T>();
}

// The harness's images, built without a backslash in this file's text.
const win = (...parts: string[]) => parts.join(String.fromCharCode(92));
const HISTORY_IMAGES = [
  [win("C:", "Windows", "System32", "svchost.exe"), "svchost.exe"],
  [win("C:", "Windows", "System32", "conhost.exe"), "conhost.exe"],
  [win("C:", "Windows", "System32", "RuntimeBroker.exe"), "RuntimeBroker.exe"],
  [win("C:", "Windows", "System32", "backgroundTaskHost.exe"), "backgroundTaskHost.exe"],
  [win("C:", "Windows", "System32", "SearchProtocolHost.exe"), "SearchProtocolHost.exe"],
  [win("C:", "Windows", "System32", "taskhostw.exe"), "taskhostw.exe"],
  [win("C:", "Windows", "System32", "dllhost.exe"), "dllhost.exe"],
  [win("C:", "Program Files", "Google", "Chrome", "Application", "chrome.exe"), "chrome.exe"],
  [
    win("C:", "Program Files (x86)", "Microsoft", "Edge", "Application", "msedge.exe"),
    "msedge.exe",
  ],
  [win("C:", "Windows", "System32", "cmd.exe"), "cmd.exe"],
];
const PARENT_COUNT = 8;
const CHROME = win("C:", "Program Files", "Google", "Chrome", "Application", "chrome.exe");

function parentPids(n: number): number[][] {
  return Array.from({ length: n }, (_, i) =>
    Array.from(
      { length: PARENT_COUNT },
      (_, k) => 4 * (1 + ((i * 7919 + k * 104_729 + 17) % 65_000)),
    ),
  );
}

const asTime = (ms: string) => `toDateTime64(fromUnixTimestamp64Milli(${ms}, 'UTC'), 9, 'UTC')`;

// The harness's two chunk queries, as bench/detect-sizing.ts writes them.
const PROCS_QUERY = `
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
        `;

const OTHERS_QUERY = `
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
        `;

// The harness's settings for a chunk (bench/detect-sizing.ts, HISTORY_SETTINGS), and variants.
const HARNESS: ClickHouseSettings = {
  max_insert_threads: "1",
  max_threads: 2,
  max_memory_usage: "1500000000",
};
const VARIANTS: { name: string; settings: ClickHouseSettings }[] = [
  { name: "small_select_blocks", settings: { ...HARNESS, max_block_size: "8192" } },
  {
    name: "small_insert_blocks",
    settings: {
      ...HARNESS,
      min_insert_block_size_rows: "262144",
      min_insert_block_size_bytes: "67108864",
    },
  },
  { name: "harness", settings: HARNESS },
  { name: "bound_3g", settings: { ...HARNESS, max_memory_usage: "3000000000" } },
];

type LogRow = {
  query_id: string;
  log_type: string;
  query_duration_ms: string;
  memory_usage: string;
  written_rows: string;
  read_rows: string;
  exception_code: number;
};

async function main(): Promise<void> {
  if (freemem() < START_BYTES) throw new Error(`only ${freemem()} bytes free`);
  const container = await new GenericContainer("clickhouse/clickhouse-server:24.8.14.39")
    .withEnvironment({
      CLICKHOUSE_USER: "cyberguard",
      CLICKHOUSE_PASSWORD: "cyberguard_dev",
      CLICKHOUSE_DB: "cyberguard",
    })
    .withExposedPorts(8123)
    .withWaitStrategy(Wait.forHttp("/ping", 8123).forStatusCode(200))
    .start();
  const guard = setInterval(() => {
    const free = freemem();
    if (free < GUARD_BYTES) {
      out("chunk_memory_guard", { free_bytes: free });
      void container.stop().finally(() => process.exit(3));
    }
  }, 2000);
  const ch = createClient({
    url: `http://127.0.0.1:${container.getMappedPort(8123)}`,
    username: "cyberguard",
    password: "cyberguard_dev",
    database: "cyberguard",
    request_timeout: 3_600_000,
  });
  try {
    await bootstrapClickHouseTables(ch, RETENTION_DEFAULTS);
    const ids = Array.from({ length: N }, () => randomUUID());
    const pools = parentPids(N);
    const spanMs = HISTORY_S * 1000;
    const t0 = Date.now() - 10_000 - spanMs;
    const procs = Math.round(R.launch * N * HISTORY_S);
    const others = Math.round((R.network + R.logon) * N * HISTORY_S);
    const common = { org: ORG, agents: ids, pools, t0, spanMs, start: 0, count: COUNT };
    out("chunk_memory_start", { n: N, k: K, count: COUNT, procs, others, free_bytes: freemem() });
    for (const v of VARIANTS) {
      if (freemem() < START_BYTES) {
        out("chunk_memory_skipped", { variant: v.name, free_bytes: freemem() });
        continue;
      }
      const ids2: Record<string, string> = { procs: randomUUID(), others: randomUUID() };
      const errors: Record<string, string> = {};
      const runs: [string, string, Record<string, unknown>][] = [
        [
          "procs",
          PROCS_QUERY,
          {
            ...common,
            images: HISTORY_IMAGES.map((i) => i[0]),
            names: HISTORY_IMAGES.map((i) => i[1]),
            procs,
            pT: Math.min(1, R.terminate / R.launch),
          },
        ],
        ["others", OTHERS_QUERY, { ...common, chrome: CHROME, others, pN: 1 }],
      ];
      for (const [kind, query, params] of runs) {
        try {
          await ch.command({
            query,
            query_params: params,
            query_id: ids2[kind],
            clickhouse_settings: v.settings,
          });
        } catch (e) {
          errors[kind] = String(e).slice(0, 300);
        }
      }
      await ch.command({ query: "SYSTEM FLUSH LOGS" });
      const log = await rows<LogRow>(
        ch,
        `SELECT query_id, toString(type) AS log_type, query_duration_ms, memory_usage, written_rows,
                read_rows, exception_code
         FROM system.query_log
         WHERE query_id IN {ids:Array(String)} AND type != 'QueryStart'`,
        { ids: Object.values(ids2) },
      );
      const [parts] = await rows<{ part_count: string; row_count: string }>(
        ch,
        `SELECT count() AS part_count, sum(rows) AS row_count FROM system.parts
         WHERE active AND database = currentDatabase() AND table = 'cges_events'`,
      );
      const byKind = Object.fromEntries(
        Object.entries(ids2).map(([kind, id]) => {
          const r = log.find((l) => l.query_id === id);
          return [
            kind,
            r === undefined
              ? { logged: false, error: errors[kind] ?? null }
              : {
                  type: r.log_type,
                  ms: Number(r.query_duration_ms),
                  memory_mib: Number(r.memory_usage) / 1048576,
                  written_rows: Number(r.written_rows),
                  read_rows: Number(r.read_rows),
                  exception_code: r.exception_code,
                  error: errors[kind] ?? null,
                },
          ];
        }),
      );
      out("chunk_memory_variant", {
        variant: v.name,
        settings: v.settings,
        ...byKind,
        parts: Number(parts?.part_count ?? 0),
        rows: Number(parts?.row_count ?? 0),
        free_bytes: freemem(),
      });
      await ch.command({ query: "TRUNCATE TABLE cges_events" });
    }
  } finally {
    clearInterval(guard);
    await ch.close();
    await container.stop();
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
