// Session 111, debt #184: what the parent resolution's two queries cost on a day of history at
// T/2 (N = 500, Session 110's r halved), and what each alternative would cost. One ClickHouse
// container, no load and no driver. Not part of the harness: an experiment whose numbers go in
// the handoff.
//
//   node --import tsx bench/parent-lookup.ts [--n 500] [--k 0.5] [--runs 5] --out <file.jsonl>
//
// Variants, each on the parents of the 500 Launches that arrived last (the driver's batch):
//   cges_events with FINAL (the production queries, services/ingest/src/detect/read-model.ts),
//   without FINAL, and with ADR-0012 §2's GROUP BY event_id + argMax(_, arrived_at); and a
//   derived table ordered by (org_id, agent_id, process_pid, time, event_id), with FINAL and
//   with the GROUP BY form.
import { appendFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { type ClickHouseClient, TupleParam, createClient } from "@clickhouse/client";
import { GenericContainer, Wait } from "testcontainers";
import { RETENTION_DEFAULTS, bootstrapClickHouseTables } from "../src/db/clickhouse-bootstrap.js";

const ORG = "sizing";
const LOOKBACK_S = 86_400;
const { values: opt } = parseArgs({
  options: {
    n: { type: "string", default: "500" },
    k: { type: "string", default: "0.5" },
    runs: { type: "string", default: "5" },
    "history-hours": { type: "string", default: "24" },
    out: { type: "string" },
    "index-table": { type: "boolean", default: false },
  },
});
const N = Number(opt.n);
const K = Number(opt.k);
const RUNS = Number(opt.runs);
const HISTORY_S = Math.round(Number(opt["history-hours"]) * 3600);
const OUT = opt.out;
if (!OUT) throw new Error("--out <file.jsonl>");
// Session 110's r per endpoint, events a second, scaled by k (the sizing note's ladder).
const R = { launch: 0.535 * K, terminate: 0.535 * K, network: 0.1 * K };

function out(event: string, fields: Record<string, unknown>): void {
  const line = JSON.stringify({ event, at: new Date().toISOString(), ...fields });
  console.log(line);
  appendFileSync(OUT as string, `${line}${String.fromCharCode(10)}`);
}

async function rows<T>(ch: ClickHouseClient, query: string, params: Record<string, unknown> = {}) {
  const rs = await ch.query({ query, query_params: params, format: "JSONEachRow" });
  return rs.json<T>();
}

async function settle(ch: ClickHouseClient, limitMs: number): Promise<number> {
  const t0 = Date.now();
  let quiet = 0;
  while (Date.now() - t0 < limitMs && quiet < 2) {
    const [m] = await rows<{ n: string }>(
      ch,
      "SELECT (SELECT count() FROM system.merges WHERE database = currentDatabase()) + (SELECT count() FROM system.mutations WHERE database = currentDatabase() AND NOT is_done) AS n",
    );
    quiet = Number(m?.n ?? 0) === 0 ? quiet + 1 : 0;
    await new Promise((r) => setTimeout(r, 3000));
  }
  return Date.now() - t0;
}

const names = ["svchost.exe", "conhost.exe", "RuntimeBroker.exe", "dllhost.exe", "cmd.exe"];
const parents = [
  "explorer.exe",
  "services.exe",
  "svchost.exe",
  "svchost.exe",
  "taskhostw.exe",
  "sihost.exe",
  "RuntimeBroker.exe",
  "chrome.exe",
];
const asTime = (ms: string) => `toDateTime64(fromUnixTimestamp64Milli(${ms}, 'UTC'), 9, 'UTC')`;

/** The harness's history (bench/detect-sizing.ts, prefillHistory), the same shape: each
 *  endpoint's parents launch once 30 minutes into the day; each Launch names one of them;
 *  a Terminate 1 s to 10 min later carries the Launch's uid; connections besides. */
async function prefill(ch: ClickHouseClient, ids: string[], pools: number[][], endMs: number) {
  const spanMs = HISTORY_S * 1000;
  const t0 = endMs - spanMs;
  const procs = Math.round(R.launch * ids.length * HISTORY_S);
  const others = Math.round(R.network * ids.length * HISTORY_S);
  const common = { org: ORG, agents: ids, pools, t0, spanMs };
  await ch.command({
    query: `
      INSERT INTO cges_events
        (agent_id, org_id, event_id, class_uid, activity_id, process_pid, process_uid,
         process_name, process_created_time, image_file_name, time, arrived_at)
      SELECT toUUID(agents[i]), {org:String}, generateUUIDv4(number), 1007, 1, pid,
             concat(toString(pid), '-', toString(tms)), names[k], ${asTime("tms")}, names[k],
             ${asTime("tms")}, fromUnixTimestamp64Milli(tms + 5000, 'UTC')
      FROM (
        SELECT number, {agents:Array(String)} AS agents, {pools:Array(Array(UInt32))} AS pools,
               {names:Array(String)} AS names,
               intDiv(number, length(names)) + 1 AS i, (number % length(names)) + 1 AS k,
               pools[i][k] AS pid, toInt64({t0:Int64} + 1800000) AS tms
        FROM numbers({n:UInt64})
      )`,
    query_params: { ...common, names: parents, n: ids.length * parents.length },
  });
  await ch.command({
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
             names[idx], ${asTime("t")}, fromUnixTimestamp64Milli(t + 5000, 'UTC')
      FROM (
        SELECT number, {agents:Array(String)} AS agents, {pools:Array(Array(UInt32))} AS pools,
               {names:Array(String)} AS names,
               (number % length(agents)) + 1 AS i,
               toInt64({t0:Int64} + intDiv(number * {spanMs:UInt64}, {procs:UInt64})) AS tl,
               toUInt32(4 * (1 + cityHash64(number, 2) % 65000)) AS pid,
               (cityHash64(number, 3) % length(names)) + 1 AS idx,
               arrayJoin(if((cityHash64(number, 8) % 1000000) / 1000000.0 < {pT:Float64},
                            [1, 2], [1])) AS act,
               toInt64(if(act = 1, tl, least(tl + 1000 + toInt64(cityHash64(number, 7) % 600000),
                                             {t0:Int64} + toInt64({spanMs:UInt64}) - 1))) AS t
        FROM numbers({procs:UInt64})
      )`,
    query_params: { ...common, names, procs, pT: Math.min(1, R.terminate / R.launch) },
  });
  await ch.command({
    query: `
      INSERT INTO cges_events
        (agent_id, org_id, event_id, class_uid, activity_id, process_pid, process_uid,
         process_name, image_file_name, time, arrived_at, src_ip, src_port, dst_ip, dst_port,
         net_protocol, net_direction)
      SELECT toUUID(agents[i]), {org:String}, generateUUIDv4(number), 4001, 1,
             pools[i][length(pools[i])], '', 'chrome.exe', 'chrome.exe',
             ${asTime("tms")}, fromUnixTimestamp64Milli(tms + 5000, 'UTC'),
             '10.0.0.10', toUInt16(49152 + cityHash64(number, 5) % 16000),
             concat('203.0.113.', toString(1 + cityHash64(number, 6) % 250)), toUInt16(443),
             'tcp', 'outbound'
      FROM (
        SELECT number, {agents:Array(String)} AS agents, {pools:Array(Array(UInt32))} AS pools,
               (number % length(agents)) + 1 AS i,
               toInt64({t0:Int64} + intDiv(number * {spanMs:UInt64}, {others:UInt64})) AS tms
        FROM numbers({others:UInt64})
      )`,
    query_params: { ...common, others },
  });
}

type Batch = { pairs: TupleParam[]; lo: string; hi: string; children: number };

/** The driver's batch: a batch of 1000 process rows holds about 500 Launches, so the 500
 *  Launches that arrived last, and their parents. (The history's last rows by arrival are
 *  Terminates: those of the day's last 10 minutes are clamped to its end.) */
async function lastBatch(ch: ClickHouseClient): Promise<Batch> {
  const kids = await rows<{ agent_id: string; ppid: number | null; t: string }>(
    ch,
    `SELECT agent_id, process_parent_pid AS ppid, toString(time) AS t FROM cges_events
     WHERE org_id = {org:String} AND class_uid = 1007 AND activity_id = 1
     ORDER BY arrived_at DESC, event_id DESC LIMIT 500`,
    { org: ORG },
  );
  const pairs = new Map<string, TupleParam>();
  const times: string[] = [];
  for (const c of kids) {
    if (c.ppid === null) continue;
    times.push(c.t);
    const key = `${c.agent_id}:${c.ppid}`;
    if (!pairs.has(key)) pairs.set(key, new TupleParam([c.agent_id, c.ppid]));
  }
  times.sort();
  return {
    pairs: [...pairs.values()],
    lo: times[0] ?? "",
    hi: times[times.length - 1] ?? "",
    children: kids.length,
  };
}

type Mode = "final" | "plain" | "group";

function queries(table: string, mode: Mode) {
  const f = mode === "final" ? " FINAL" : "";
  const inSpan = `
        AND (agent_id, process_pid) IN ({pairs:Array(Tuple(UUID, UInt32))})
        AND time >= subtractSeconds(parseDateTime64BestEffort({lo:String}, 9, 'UTC'), {lookback:UInt32})
        AND time <= parseDateTime64BestEffort({hi:String}, 9, 'UTC')`;
  const where = table === "cges_events" ? "AND class_uid = 1007 " : "";
  if (mode === "group") {
    // ADR-0012 §2's other form: the filter first, then one row per event, its newest arrival.
    return {
      launches: `
        SELECT argMax(agent_id, arrived_at) AS launch_agent,
               argMax(process_pid, arrived_at) AS launch_pid,
               argMax(process_uid, arrived_at) AS process_uid,
               argMax(image_file_name, arrived_at) AS launch_image,
               argMax(time, arrived_at) AS launch_time,
               toString(launch_time) AS event_time
        FROM ${table}
        WHERE org_id = {org:String}
          ${where}AND activity_id = 1${inSpan}
        GROUP BY event_id
        ORDER BY launch_time ASC`,
      terminates: `
        SELECT argMax(agent_id, arrived_at) AS terminate_agent,
               argMax(process_uid, arrived_at) AS terminate_uid,
               toString(argMax(time, arrived_at)) AS event_time
        FROM ${table}
        WHERE org_id = {org:String}
          ${where}AND activity_id = 2
          AND process_uid != ''${inSpan}
        GROUP BY event_id`,
    };
  }
  return {
    launches: `
        SELECT agent_id, process_pid, process_uid, image_file_name, toString(time) AS event_time
        FROM ${table}${f}
        WHERE org_id = {org:String}
          ${where}AND activity_id = 1${inSpan}
        ORDER BY time ASC`,
    terminates: `
        SELECT agent_id, process_uid, toString(time) AS event_time
        FROM ${table}${f}
        WHERE org_id = {org:String}
          ${where}AND activity_id = 2
          AND process_uid != ''${inSpan}`,
  };
}

async function variant(
  ch: ClickHouseClient,
  name: string,
  table: string,
  mode: Mode,
  batch: Batch,
  settings: Record<string, string> = {},
) {
  const q = queries(table, mode);
  const params = { org: ORG, pairs: batch.pairs, lo: batch.lo, hi: batch.hi, lookback: LOOKBACK_S };
  const ids: { kind: string; run: number; id: string }[] = [];
  const results: Record<string, string> = {};
  for (let run = 1; run <= RUNS; run += 1) {
    for (const kind of ["launches", "terminates"] as const) {
      const id = `${name}-${kind}-${run}-${Date.now()}`;
      ids.push({ kind, run, id });
      const rs = await ch.query({
        query: q[kind],
        query_params: params,
        format: "JSONEachRow",
        query_id: id,
        clickhouse_settings: settings,
      });
      // The GROUP BY form's Terminates name the uid terminate_uid: an alias process_uid would
      // stand for the column in its WHERE (the alias trap of read-model.ts).
      const got = await rs.json<{ process_uid?: string; terminate_uid?: string }>();
      if (run === 1) {
        results[kind] = got
          .map((r) => r.process_uid ?? r.terminate_uid)
          .sort()
          .join(",");
      }
    }
  }
  const explain = await rows<{ explain: string }>(
    ch,
    `EXPLAIN indexes = 1 ${q.launches}`,
    params,
  ).catch((e: unknown) => [{ explain: `explain failed: ${String(e)}` }]);
  await ch.command({ query: "SYSTEM FLUSH LOGS" });
  const log = await rows<{
    query_id: string;
    ms: string;
    rows: string;
    bytes: string;
    mem: string;
    result: string;
  }>(
    ch,
    `SELECT query_id, query_duration_ms AS ms, read_rows AS rows, read_bytes AS bytes,
            memory_usage AS mem, result_rows AS result
     FROM system.query_log WHERE type = 'QueryFinish' AND query_id IN {ids:Array(String)}`,
    { ids: ids.map((i) => i.id) },
  );
  const byId = new Map(log.map((l) => [l.query_id, l]));
  for (const kind of ["launches", "terminates"]) {
    const runs = ids
      .filter((i) => i.kind === kind)
      .map((i) => byId.get(i.id))
      .map((l) => ({
        ms: Number(l?.ms),
        rows: Number(l?.rows),
        bytes: Number(l?.bytes),
        mem: Number(l?.mem),
        result: Number(l?.result),
      }));
    const warm = runs
      .slice(1)
      .map((r) => r.ms)
      .sort((a, b) => a - b);
    out("parent_lookup_variant", {
      name,
      kind,
      table,
      mode,
      settings,
      cold: runs[0],
      warm_ms_p50: warm[Math.floor(warm.length / 2)] ?? null,
      warm_ms_max: warm[warm.length - 1] ?? null,
      runs,
    });
  }
  out("parent_lookup_explain", {
    name,
    granules: explain
      .map((e) => e.explain.trim())
      .filter((e) => /^(Granules|Parts|Name|Type|Keys|Condition|Indexes|PrimaryKey|Skip)/.test(e)),
  });
  return results;
}

async function main(): Promise<void> {
  const container = await new GenericContainer("clickhouse/clickhouse-server:24.8.14.39")
    .withEnvironment({
      CLICKHOUSE_USER: "cyberguard",
      CLICKHOUSE_PASSWORD: "cyberguard_dev",
      CLICKHOUSE_DB: "cyberguard",
    })
    .withExposedPorts(8123)
    .withWaitStrategy(Wait.forHttp("/ping", 8123).forStatusCode(200))
    .start();
  const ch = createClient({
    url: `http://127.0.0.1:${container.getMappedPort(8123)}`,
    username: "cyberguard",
    password: "cyberguard_dev",
    database: "cyberguard",
    request_timeout: 3_600_000,
    clickhouse_settings: { max_memory_usage: "2000000000" },
  });
  try {
    await bootstrapClickHouseTables(ch, RETENTION_DEFAULTS);
    const ids = Array.from({ length: N }, () => crypto.randomUUID());
    const pools = Array.from({ length: N }, (_, i) =>
      parents.map((_, k) => 4 * (1 + ((i * 7919 + k * 104_729 + 17) % 65_000))),
    );
    let t = performance.now();
    await prefill(ch, ids, pools, Date.now() - 10_000);
    const insertMs = performance.now() - t;
    const settleMs = await settle(ch, 300_000);
    const [shape] = await rows<{ parts: string; rows: string; bytes: string }>(
      ch,
      `SELECT count() AS parts, sum(rows) AS rows, sum(bytes_on_disk) AS bytes FROM system.parts
       WHERE active AND database = currentDatabase() AND table = 'cges_events'`,
    );
    const batch = await lastBatch(ch);
    out("parent_lookup_start", {
      n: N,
      k: K,
      r: R,
      history_hours: HISTORY_S / 3600,
      insert_ms: insertMs,
      settle_ms: settleMs,
      store: shape,
      batch: { children: batch.children, pairs: batch.pairs.length, lo: batch.lo, hi: batch.hi },
    });

    const reference = await variant(ch, "events_final", "cges_events", "final", batch);
    const same = (name: string, got: Record<string, string>) =>
      out("parent_lookup_same", {
        name,
        launches: got.launches === reference.launches,
        terminates: got.terminates === reference.terminates,
        launches_n: (got.launches ?? "").split(",").filter(Boolean).length,
        terminates_n: (got.terminates ?? "").split(",").filter(Boolean).length,
      });
    same("events_final", reference);
    same("events_plain", await variant(ch, "events_plain", "cges_events", "plain", batch));
    same("events_group", await variant(ch, "events_group", "cges_events", "group", batch));
    if (!opt["index-table"]) {
      out("parent_lookup_done", { index_table: false });
      return;
    }

    // (The first pass, 14:45Z, measured a bloom_filter skip index on (agent_id, process_pid):
    // it pruned no granule, with FINAL or without. Not repeated.)
    t = performance.now();
    await ch.command({
      query: `
        CREATE TABLE process_index (
          org_id String, agent_id UUID, process_pid UInt32, activity_id UInt8,
          time DateTime64(9, 'UTC'), event_id UUID, process_uid String,
          image_file_name String, arrived_at DateTime64(3, 'UTC')
        ) ENGINE = ReplacingMergeTree(arrived_at)
        PARTITION BY (org_id, toYYYYMMDD(time))
        ORDER BY (org_id, agent_id, process_pid, time, event_id)`,
    });
    // Filled an hour at a time: one INSERT ... SELECT of the day ran the host out of memory
    // (the first pass's guard, 14:47Z). In production a materialized view would fill it per
    // insert.
    const [span] = await rows<{ lo: string; hi: string }>(
      ch,
      "SELECT toUnixTimestamp(min(time)) AS lo, toUnixTimestamp(max(time)) + 1 AS hi FROM cges_events",
    );
    for (let s = Number(span?.lo); s < Number(span?.hi); s += 3600) {
      await ch.command({
        query: `
          INSERT INTO process_index
          SELECT org_id, agent_id, process_pid, activity_id, time, event_id, process_uid,
                 image_file_name, arrived_at
          FROM cges_events
          WHERE class_uid = 1007 AND time >= toDateTime64({s:UInt32}, 9, 'UTC')
            AND time < toDateTime64({e:UInt32}, 9, 'UTC')`,
        query_params: { s, e: s + 3600 },
      });
    }
    const idxSettle = await settle(ch, 300_000);
    const [idxShape] = await rows<{ parts: string; rows: string; bytes: string }>(
      ch,
      `SELECT count() AS parts, sum(rows) AS rows, sum(bytes_on_disk) AS bytes FROM system.parts
       WHERE active AND database = currentDatabase() AND table = 'process_index'`,
    );
    out("parent_lookup_index_table", {
      ms: performance.now() - t,
      settle_ms: idxSettle,
      store: idxShape,
    });
    same("index_final", await variant(ch, "index_final", "process_index", "final", batch));
    same("index_group", await variant(ch, "index_group", "process_index", "group", batch));
    out("parent_lookup_done", {});
  } finally {
    await ch.close();
    await container.stop();
  }
}

main().catch((e: unknown) => {
  console.error(e);
  process.exitCode = 1;
});
