// Session 113, debt #187: whether a copy of the process rows ordered by
// (org_id, agent_id, process_pid, time) can serve the parent resolution's two queries
// (services/ingest/src/detect/read-model.ts, resolveParents) under the store's own retention and
// deduplication, and what it costs. Manuel chose a projection of cges_events (option A) on
// 2026-12-08, on the condition that its rows leave with the table's; the checks showed they do
// not, and he chose to measure a table filled by a materialized view (option B) as well, for the
// decision at SPEC-023's Linux baseline. One ClickHouse container per phase, no load and no
// driver. Not part of the harness: an experiment whose numbers go in the handoff.
//
//   node --import tsx bench/parent-store.ts --phase checks --out <file.jsonl>
//   node --import tsx bench/parent-store.ts --phase cost [--n 500] [--k 0.5] [--runs 5] --out <file.jsonl>
//   node --import tsx bench/parent-store.ts --phase table [--n 500] [--k 0.5] [--runs 5] --out <file.jsonl>
//   node --import tsx bench/parent-store.ts --phase index [--n 500] [--k 0.5] [--runs 5] --out <file.jsonl>
//
// Session 113 ran checks twice and table and index once, at N = 500 and k = 0.5; cost was not
// run, since the checks ruled the projection out. Each phase's lines are in the handoff.
//
// checks: the projection on the table as the bootstrap makes it, then
//   1. ADD PROJECTION as the engine stands, and with deduplicate_merge_projection_mode = rebuild;
//   2. a resend's copies, merged: the projection keeps one row per event, as the table does;
//   3. retention at a merge: rows past their class's period leave the projection too;
//   4. retention at a change of period (the bootstrap's MODIFY TTL, materialized): the same;
//   5. the two parent queries read the projection, and return what they return without it.
// cost: the sizing note's day of history at N and k (bench/parent-lookup.ts's prefill), then the
//   group form without the projection (the production queries), the projection added and
//   materialized (the migration an existing store would run), the same queries with it, the
//   projection's bytes, and an hour of rows inserted with and without it.
// table: a table of the process rows the two queries read, ordered by
//   (org_id, agent_id, process_pid, time, event_id), its own ReplacingMergeTree and retention,
//   filled by a materialized view on every insert into cges_events. First its own deduplication
//   and retention at a merge, on a table of the same form; then the day of history inserted with
//   the view in place, the production queries on cges_events and the same on the table, their
//   bytes, an hour of rows inserted with and without the view, and the table filled again from
//   cges_events an hour at a time (the migration an existing store would run).
// index: the day of history with the view in place, then the two queries on cges_events and on
//   the table, each with the pairs as the production array parameter and as a subquery's set,
//   with the primary key's selection of each (EXPLAIN indexes = 1).
import { appendFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { type ClickHouseClient, TupleParam, createClient } from "@clickhouse/client";
import { GenericContainer, Wait } from "testcontainers";
import { RETENTION_DEFAULTS, bootstrapClickHouseTables } from "../src/db/clickhouse-bootstrap.js";

const ORG = "sizing";
const LOOKBACK_S = 86_400;
const PROJECTION = "p_parent_lookup";
const { values: opt } = parseArgs({
  options: {
    phase: { type: "string" },
    n: { type: "string", default: "500" },
    k: { type: "string", default: "0.5" },
    runs: { type: "string", default: "5" },
    out: { type: "string" },
  },
});
const PHASE = opt.phase;
const N = Number(opt.n);
const K = Number(opt.k);
const RUNS = Number(opt.runs);
const HISTORY_S = 86_400;
const OUT = opt.out;
if (!OUT) throw new Error("--out <file.jsonl>");
if (PHASE !== "checks" && PHASE !== "cost" && PHASE !== "table" && PHASE !== "index") {
  throw new Error("--phase checks|cost|table|index");
}
// Session 110's r per endpoint, events a second, scaled by k (the sizing note's ladder).
const R = { launch: 0.535 * K, terminate: 0.535 * K, network: 0.1 * K };
// The harness's insert blocks (Session 112, a49241f): the block, not the query, sets the peak.
const INSERT_SETTINGS = {
  max_insert_block_size: "262144",
  min_insert_block_size_rows: "262144",
  min_insert_block_size_bytes: "67108864",
};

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

const ADD_PROJECTION = `
  ALTER TABLE cges_events ADD PROJECTION IF NOT EXISTS ${PROJECTION} (
    SELECT org_id, agent_id, process_pid, class_uid, activity_id, time, event_id, process_uid,
           image_file_name, arrived_at
    ORDER BY (org_id, agent_id, process_pid, time)
  )`;
const REBUILD =
  "ALTER TABLE cges_events MODIFY SETTING deduplicate_merge_projection_mode = 'rebuild'";

/** The table's active rows, and its projection's, from the parts' own counts. */
async function counts(ch: ClickHouseClient) {
  const [t] = await rows<{ rows: string; parts: string; bytes: string }>(
    ch,
    `SELECT sum(rows) AS rows, count() AS parts, sum(bytes_on_disk) AS bytes FROM system.parts
     WHERE active AND database = currentDatabase() AND table = 'cges_events'`,
  );
  const [p] = await rows<{ rows: string; parts: string; bytes: string }>(
    ch,
    `SELECT sum(rows) AS rows, count() AS parts, sum(bytes_on_disk) AS bytes FROM system.projection_parts
     WHERE active AND database = currentDatabase() AND table = 'cges_events' AND name = {p:String}`,
    { p: PROJECTION },
  );
  return {
    table_rows: Number(t?.rows ?? 0),
    table_parts: Number(t?.parts ?? 0),
    table_bytes: Number(t?.bytes ?? 0),
    projection_rows: Number(p?.rows ?? 0),
    projection_parts: Number(p?.parts ?? 0),
    projection_bytes: Number(p?.bytes ?? 0),
  };
}

/** Rows of an org read through the projection alone (force_optimize_projection fails a query
 *  that cannot use one), by class and by whether their arrival is older than `days`. */
const NL = String.fromCharCode(10);

async function throughProjection(ch: ClickHouseClient, org: string, days: number) {
  const agents = await rows<{ a: string }>(
    ch,
    "SELECT DISTINCT toString(agent_id) AS a FROM cges_events WHERE org_id = {org:String}",
    { org },
  );
  if (agents.length === 0) return [];
  const rs = await ch
    .query({
      query: `
      SELECT class_uid AS cls, arrived_at < now64(3) - toIntervalDay({days:UInt32}) AS old,
             count() AS n, uniqExact(event_id) AS events
      FROM cges_events
      WHERE org_id = {org:String} AND agent_id IN ({agents:Array(UUID)})
      GROUP BY cls, old ORDER BY cls, old`,
      query_params: { org, days, agents: agents.map((a) => a.a) },
      format: "JSONEachRow",
      clickhouse_settings: {
        optimize_use_projections: 1,
        force_optimize_projection: 1,
        preferred_optimize_projection_name: PROJECTION,
      },
    })
    .catch((e: unknown) => ({ error: String(e).split(NL)[0] }));
  if ("error" in rs) return [rs];
  return rs.json<{ cls: number; old: number; n: string; events: string }>();
}

/** `count` Launch-shaped rows of class `cls` for one org, spread over `agents`, each agent
 *  with 50 pids, that arrived `ageDays` ago. */
async function insertSmall(
  ch: ClickHouseClient,
  org: string,
  agents: string[],
  count: number,
  ageDays: number,
  cls: number,
) {
  await ch.command({
    query: `
      INSERT INTO cges_events
        (agent_id, org_id, event_id, class_uid, activity_id, process_pid, process_uid,
         process_name, process_parent_pid, image_file_name, time, arrived_at)
      SELECT toUUID(agents[1 + number % length(agents)]), {org:String}, generateUUIDv4(number), {cls:UInt32},
             1, toUInt32(4 * (1 + intDiv(number, length(agents)) % 50)), concat('uid-', toString(number)), 'cmd.exe',
             toNullable(toUInt32(4 * (1 + (intDiv(number, length(agents)) + 1) % 50))), 'cmd.exe',
             now64(9) - toIntervalDay({age:UInt32}) + toIntervalMillisecond(number),
             now64(3) - toIntervalDay({age:UInt32}) + toIntervalMillisecond(number)
      FROM (SELECT number, {agents:Array(String)} AS agents FROM numbers({count:UInt64}))`,
    query_params: { org, agents, count, age: ageDays, cls },
  });
}

async function checks(ch: ClickHouseClient): Promise<void> {
  // 1. The projection on the table as the bootstrap makes it.
  let error: string | null = null;
  try {
    await ch.command({ query: ADD_PROJECTION });
  } catch (e) {
    error = String(e).split(String.fromCharCode(10))[0] ?? String(e);
  }
  out("check_add_as_is", { error });
  let rebuildError: string | null = null;
  try {
    await ch.command({ query: REBUILD });
  } catch (e) {
    rebuildError = String(e).split(NL)[0] ?? String(e);
  }
  if (error !== null) await ch.command({ query: ADD_PROJECTION });
  const [create] = await rows<{ statement: string }>(ch, "SHOW CREATE TABLE cges_events");
  out("check_add", { rebuild_error: rebuildError, create: create?.statement });

  const agents = Array.from({ length: 5 }, () => crypto.randomUUID());

  // 2. A resend's copies: each row again with a later arrival, in an insert of its own; merged.
  await insertSmall(ch, "dedup", agents, 1000, 0, 1007);
  await ch.command({
    query: `
      INSERT INTO cges_events
      SELECT * REPLACE (arrived_at + toIntervalSecond(1) AS arrived_at)
      FROM cges_events WHERE org_id = 'dedup'`,
  });
  const before = await counts(ch);
  out("check_projection_parts_sample", {
    rows: await rows(
      ch,
      "SELECT name, parent_name, rows, active FROM system.projection_parts WHERE database = currentDatabase() AND table = 'cges_events' LIMIT 3",
    ),
  });
  const beforeRead = await throughProjection(ch, "dedup", 7);
  await ch.command({ query: "OPTIMIZE TABLE cges_events FINAL" });
  await settle(ch, 120_000);
  out("check_dedup", {
    before,
    before_read: beforeRead,
    after: await counts(ch),
    after_read: await throughProjection(ch, "dedup", 7),
    expect: "1000 rows in the table and in the projection, one per event",
  });

  // 3. Retention at a merge. The bootstrap sets the process period to 7 days; rows of class 1007
  //    that arrived 30 days ago are past it, logons of the same age are not (365 days).
  await ch.command({ query: "TRUNCATE TABLE cges_events" });
  await bootstrapClickHouseTables(ch, { ...RETENTION_DEFAULTS, processDays: 7 });
  await settle(ch, 120_000);
  await insertSmall(ch, "ttl", agents, 500, 30, 1007);
  await insertSmall(ch, "ttl", agents, 500, 0, 1007);
  await insertSmall(ch, "ttl", agents, 500, 30, 3002);
  const ttlBefore = await counts(ch);
  const ttlBeforeRead = await throughProjection(ch, "ttl", 7);
  await ch.command({ query: "OPTIMIZE TABLE cges_events FINAL" });
  await settle(ch, 120_000);
  out("check_ttl_merge", {
    before: ttlBefore,
    before_read: ttlBeforeRead,
    after: await counts(ch),
    after_read: await throughProjection(ch, "ttl", 7),
    expect:
      "1000 rows: the fresh process rows and the logons; no old process row through the projection",
  });

  // 4. Retention at a change of period: rows stored under 365 days, then the bootstrap sets 7
  //    (MODIFY TTL, materialized: SPEC-023 §Operational §9's path), with no OPTIMIZE.
  await ch.command({ query: "TRUNCATE TABLE cges_events" });
  await bootstrapClickHouseTables(ch, RETENTION_DEFAULTS);
  await settle(ch, 120_000);
  await insertSmall(ch, "period", agents, 500, 30, 1007);
  await insertSmall(ch, "period", agents, 500, 0, 1007);
  const periodBefore = await counts(ch);
  const periodBeforeRead = await throughProjection(ch, "period", 7);
  await bootstrapClickHouseTables(ch, { ...RETENTION_DEFAULTS, processDays: 7 });
  const periodSettle = await settle(ch, 300_000);
  const mutations = await rows<{ command: string; is_done: number; latest_fail_reason: string }>(
    ch,
    "SELECT command, is_done, latest_fail_reason FROM system.mutations WHERE database = currentDatabase() AND table = 'cges_events'",
  );
  out("check_ttl_period", {
    before: periodBefore,
    before_read: periodBeforeRead,
    settle_ms: periodSettle,
    mutations,
    after: await counts(ch),
    after_read: await throughProjection(ch, "period", 7),
    expect: "500 rows: the fresh ones; no old process row through the projection",
  });

  // 5. The parent queries read the projection and return what they return without it.
  await ch.command({ query: "TRUNCATE TABLE cges_events" });
  const many = Array.from({ length: 50 }, () => crypto.randomUUID());
  await insertSmall(ch, "uses", many, 200_000, 0, 1007);
  const [span] = await rows<{ lo: string; hi: string }>(
    ch,
    "SELECT toString(min(time)) AS lo, toString(max(time)) AS hi FROM cges_events WHERE org_id = 'uses'",
  );
  const pairs = many.slice(0, 5).flatMap((a) => [new TupleParam([a, 8]), new TupleParam([a, 12])]);
  const batch = { pairs, lo: span?.lo ?? "", hi: span?.hi ?? "", children: 0 };
  const off = await variant(ch, "uses_off", "uses", batch, { optimize_use_projections: "0" }, 1);
  const on = await variant(ch, "uses_on", "uses", batch, {}, 1);
  out("check_uses", {
    launches_same: off.launches === on.launches,
    terminates_same: off.terminates === on.terminates,
    launches_n: off.launches.split(",").filter(Boolean).length,
  });
}

// ---- cost: bench/parent-lookup.ts's history, unchanged -------------------------------------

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

async function prefill(
  ch: ClickHouseClient,
  ids: string[],
  pools: number[][],
  endMs: number,
  spanS: number,
  queryId: string,
) {
  const spanMs = spanS * 1000;
  const t0 = endMs - spanMs;
  const procs = Math.round(R.launch * ids.length * spanS);
  const others = Math.round(R.network * ids.length * spanS);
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
    clickhouse_settings: INSERT_SETTINGS,
    query_id: `${queryId}-parents`,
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
    clickhouse_settings: INSERT_SETTINGS,
    query_id: `${queryId}-processes`,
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
    clickhouse_settings: INSERT_SETTINGS,
    query_id: `${queryId}-connections`,
  });
}

type Batch = { pairs: TupleParam[]; lo: string; hi: string; children: number };

/** The driver's batch: the 500 Launches that arrived last, and their parents. */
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

/** The production queries (read-model.ts, resolveParents), word for word but the table: the
 *  copy holds process rows alone, so its queries leave out the class. */
function queries(table = "cges_events", form: "array" | "set" = "array") {
  const cls = table === "cges_events" ? "AND class_uid = 1007" : "";
  // "array": the production form, IN an array parameter. "set": the same pairs as a subquery's
  // set, which the primary key's analysis can read (use_index_for_in_with_subqueries).
  const pairs =
    form === "array"
      ? "{pairs:Array(Tuple(UUID, UInt32))}"
      : "SELECT tupleElement(p, 1), tupleElement(p, 2) FROM (SELECT arrayJoin({pairs:Array(Tuple(UUID, UInt32))}) AS p)";
  const inSpan = `
        AND (agent_id, process_pid) IN (${pairs})
        AND time >= subtractSeconds(parseDateTime64BestEffort({lo:String}, 9, 'UTC'), {lookback:UInt32})
        AND time <= parseDateTime64BestEffort({hi:String}, 9, 'UTC')`;
  return {
    launches: `
        SELECT argMax(agent_id, arrived_at) AS launch_agent,
               argMax(process_pid, arrived_at) AS launch_pid,
               argMax(process_uid, arrived_at) AS launch_uid,
               argMax(image_file_name, arrived_at) AS launch_image,
               argMax(time, arrived_at) AS launch_time,
               toString(launch_time) AS event_time
        FROM ${table}
        WHERE org_id = {org:String}
          ${cls}
          AND activity_id = 1${inSpan}
        GROUP BY event_id
        ORDER BY launch_time ASC`,
    terminates: `
        SELECT argMax(agent_id, arrived_at) AS terminate_agent,
               argMax(process_uid, arrived_at) AS terminate_uid,
               toString(argMax(time, arrived_at)) AS event_time
        FROM ${table}
        WHERE org_id = {org:String}
          ${cls}
          AND activity_id = 2
          AND process_uid != ''${inSpan}
        GROUP BY event_id`,
  };
}

async function variant(
  ch: ClickHouseClient,
  name: string,
  org: string,
  batch: Batch,
  settings: Record<string, string>,
  runs: number,
  table = "cges_events",
  form: "array" | "set" = "array",
) {
  const q = queries(table, form);
  const params = { org, pairs: batch.pairs, lo: batch.lo, hi: batch.hi, lookback: LOOKBACK_S };
  const ids: { kind: string; run: number; id: string }[] = [];
  const results = { launches: "", terminates: "" };
  for (let run = 1; run <= runs; run += 1) {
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
      const got = await rs.json<{
        launch_uid?: string;
        terminate_uid?: string;
        launch_image?: string;
      }>();
      if (run === 1) {
        results[kind] = got
          .map((r) => `${r.launch_uid ?? r.terminate_uid}:${r.launch_image ?? ""}`)
          .sort()
          .join(",");
      }
    }
  }
  await ch.command({ query: "SYSTEM FLUSH LOGS" });
  const log = await rows<{
    query_id: string;
    ms: string;
    rows: string;
    bytes: string;
    mem: string;
    result: string;
    projections: string[];
  }>(
    ch,
    `SELECT query_id, query_duration_ms AS ms, read_rows AS rows, read_bytes AS bytes,
            memory_usage AS mem, result_rows AS result, projections
     FROM system.query_log WHERE type = 'QueryFinish' AND query_id IN {ids:Array(String)}`,
    { ids: ids.map((i) => i.id) },
  );
  const byId = new Map(log.map((l) => [l.query_id, l]));
  for (const kind of ["launches", "terminates"]) {
    const each = ids
      .filter((i) => i.kind === kind)
      .map((i) => byId.get(i.id))
      .map((l) => ({
        ms: Number(l?.ms),
        rows: Number(l?.rows),
        bytes: Number(l?.bytes),
        mem: Number(l?.mem),
        result: Number(l?.result),
        projections: l?.projections ?? [],
      }));
    const warm = each
      .slice(1)
      .map((r) => r.ms)
      .sort((a, b) => a - b);
    out("parent_projection_variant", {
      name,
      kind,
      settings,
      cold: each[0],
      warm_ms_p50: warm[Math.floor(warm.length / 2)] ?? null,
      warm_ms_max: warm[warm.length - 1] ?? null,
      runs: each,
    });
  }
  return results;
}

/** One query's own figures from query_log. */
async function logged(ch: ClickHouseClient, prefix: string) {
  await ch.command({ query: "SYSTEM FLUSH LOGS" });
  return rows<{ query_id: string; ms: string; rows: string; mem: string; written: string }>(
    ch,
    `SELECT query_id, query_duration_ms AS ms, written_rows AS written, read_rows AS rows,
            memory_usage AS mem
     FROM system.query_log WHERE type = 'QueryFinish' AND startsWith(query_id, {p:String})
     ORDER BY event_time_microseconds`,
    { p: prefix },
  );
}

async function cost(ch: ClickHouseClient): Promise<void> {
  const ids = Array.from({ length: N }, () => crypto.randomUUID());
  const pools = Array.from({ length: N }, (_, i) =>
    parents.map((_, k) => 4 * (1 + ((i * 7919 + k * 104_729 + 17) % 65_000))),
  );
  let t = performance.now();
  await prefill(ch, ids, pools, Date.now() - 3_610_000, HISTORY_S - 3600, "prefill");
  const insertMs = performance.now() - t;
  const settleMs = await settle(ch, 600_000);
  const batch = await lastBatch(ch);
  out("parent_projection_start", {
    n: N,
    k: K,
    r: R,
    insert_ms: insertMs,
    settle_ms: settleMs,
    store: await counts(ch),
    batch: { children: batch.children, pairs: batch.pairs.length, lo: batch.lo, hi: batch.hi },
  });

  // The production queries on the table as it stands.
  const reference = await variant(ch, "without", ORG, batch, {}, RUNS);

  // The migration an existing store would run.
  t = performance.now();
  await ch.command({ query: REBUILD });
  await ch.command({ query: ADD_PROJECTION });
  await ch.command({ query: `ALTER TABLE cges_events MATERIALIZE PROJECTION ${PROJECTION}` });
  const materializeSettle = await settle(ch, 1_800_000);
  const mutations = await rows<{ command: string; is_done: number; latest_fail_reason: string }>(
    ch,
    "SELECT command, is_done, latest_fail_reason FROM system.mutations WHERE database = currentDatabase() AND table = 'cges_events'",
  );
  const [peak] = await rows<{ mem: string }>(
    ch,
    "SELECT max(peak_memory_usage) AS mem FROM system.part_log WHERE database = currentDatabase() AND table = 'cges_events' AND event_type = 'MutatePart'",
  ).catch(() => [{ mem: "unread" }]);
  out("parent_projection_materialized", {
    ms: performance.now() - t,
    settle_ms: materializeSettle,
    mutations,
    mutate_part_peak_memory: peak?.mem,
    store: await counts(ch),
  });

  const withIt = await variant(ch, "with", ORG, batch, {}, RUNS);
  out("parent_projection_same", {
    launches: withIt.launches === reference.launches,
    terminates: withIt.terminates === reference.terminates,
    launches_n: reference.launches.split(",").filter(Boolean).length,
    terminates_n: reference.terminates.split(",").filter(Boolean).length,
  });

  // An hour of rows, with the projection, then without it.
  const end = Date.now() - 10_000;
  await prefill(ch, ids, pools, end, 3600, "hour-with");
  const hourWith = await logged(ch, "hour-with");
  await ch.command({ query: `ALTER TABLE cges_events DROP PROJECTION ${PROJECTION}` });
  await settle(ch, 600_000);
  await prefill(ch, ids, pools, end, 3600, "hour-without");
  const hourWithout = await logged(ch, "hour-without");
  out("parent_projection_insert_hour", { with: hourWith, without: hourWithout });
  out("parent_projection_done", {});
}

// ---- table: option B ------------------------------------------------------------------------

/** The copy's table: the columns the two queries read, the process rows alone, ordered by the
 *  pairs' columns; a resend's copies collapse as cges_events's do, and the process period is its
 *  retention. */
const createParents = (name: string, days: number) => `
  CREATE TABLE IF NOT EXISTS ${name} (
    org_id String, agent_id UUID, process_pid UInt32, activity_id UInt8,
    time DateTime64(9, 'UTC'), event_id UUID, process_uid String,
    image_file_name String, arrived_at DateTime64(3, 'UTC')
  ) ENGINE = ReplacingMergeTree(arrived_at)
  PARTITION BY (org_id, toYYYYMMDD(time))
  ORDER BY (org_id, agent_id, process_pid, time, event_id)
  TTL toDateTime(arrived_at) + toIntervalDay(${days}) DELETE`;
const PARENT_COLUMNS =
  "org_id, agent_id, process_pid, activity_id, time, event_id, process_uid, image_file_name, arrived_at";
const createView = (name: string, target: string) => `
  CREATE MATERIALIZED VIEW IF NOT EXISTS ${name} TO ${target} AS
  SELECT ${PARENT_COLUMNS} FROM cges_events WHERE class_uid = 1007`;

async function tableCounts(ch: ClickHouseClient, table: string) {
  const [t] = await rows<{ rows: string; parts: string; bytes: string }>(
    ch,
    `SELECT sum(rows) AS rows, count() AS parts, sum(bytes_on_disk) AS bytes FROM system.parts
     WHERE active AND database = currentDatabase() AND table = {t:String}`,
    { t: table },
  );
  return { rows: Number(t?.rows ?? 0), parts: Number(t?.parts ?? 0), bytes: Number(t?.bytes ?? 0) };
}

async function tablePhase(ch: ClickHouseClient): Promise<void> {
  // 1. The copy's own deduplication and retention at a merge, on a table of its form with a
  //    7-day period: rows inserted directly, a resend's copies besides, rows 30 days old besides.
  await ch.command({ query: createParents("parents_check", 7) });
  const agents = Array.from({ length: 5 }, () => crypto.randomUUID());
  const insertCheck = (ageDays: number, count: number) =>
    ch.command({
      query: `
        INSERT INTO parents_check
        SELECT 'check', toUUID(agents[1 + number % length(agents)]),
               toUInt32(4 * (1 + intDiv(number, length(agents)) % 50)), 1,
               now64(9) - toIntervalDay({age:UInt32}) + toIntervalMillisecond(number),
               generateUUIDv4(number), concat('uid-', toString(number)), 'cmd.exe',
               now64(3) - toIntervalDay({age:UInt32}) + toIntervalMillisecond(number)
        FROM (SELECT number, {agents:Array(String)} AS agents FROM numbers({count:UInt64}))`,
      query_params: { agents, age: ageDays, count },
    });
  await insertCheck(0, 1000);
  await ch.command({
    query: `INSERT INTO parents_check SELECT * REPLACE (arrived_at + toIntervalSecond(1) AS arrived_at)
            FROM parents_check`,
  });
  await insertCheck(30, 500);
  const before = await tableCounts(ch, "parents_check");
  await ch.command({ query: "OPTIMIZE TABLE parents_check FINAL" });
  await settle(ch, 120_000);
  const [old] = await rows<{ n: string }>(
    ch,
    "SELECT count() AS n FROM parents_check WHERE arrived_at < now64(3) - toIntervalDay(7)",
  );
  out("table_check", {
    before,
    after: await tableCounts(ch, "parents_check"),
    old_rows_after: Number(old?.n ?? -1),
    expect: "2500 rows before; 1000 after, one per fresh event, and no row past its period",
  });
  await ch.command({ query: "DROP TABLE parents_check" });

  // 2. The day of history inserted with the view in place, as production would insert it.
  await ch.command({ query: createParents("process_parents", 365) });
  await ch.command({ query: createView("process_parents_mv", "process_parents") });
  const ids = Array.from({ length: N }, () => crypto.randomUUID());
  const pools = Array.from({ length: N }, (_, i) =>
    parents.map((_, k) => 4 * (1 + ((i * 7919 + k * 104_729 + 17) % 65_000))),
  );
  let t = performance.now();
  await prefill(ch, ids, pools, Date.now() - 3_610_000, HISTORY_S - 3600, "prefill-view");
  const insertMs = performance.now() - t;
  const settleMs = await settle(ch, 600_000);
  const batch = await lastBatch(ch);
  out("table_start", {
    n: N,
    k: K,
    r: R,
    insert_ms: insertMs,
    settle_ms: settleMs,
    prefill: await logged(ch, "prefill-view"),
    events: await tableCounts(ch, "cges_events"),
    parents: await tableCounts(ch, "process_parents"),
    batch: { children: batch.children, pairs: batch.pairs.length, lo: batch.lo, hi: batch.hi },
  });

  const reference = await variant(ch, "events", ORG, batch, {}, RUNS);
  const copy = await variant(ch, "parents", ORG, batch, {}, RUNS, "process_parents");
  out("table_same", {
    launches: copy.launches === reference.launches,
    terminates: copy.terminates === reference.terminates,
    launches_n: reference.launches.split(",").filter(Boolean).length,
    terminates_n: reference.terminates.split(",").filter(Boolean).length,
  });

  // 3. An hour of rows, with the view, then without it.
  const end = Date.now() - 10_000;
  await prefill(ch, ids, pools, end, 3600, "hour-view");
  const hourWith = await logged(ch, "hour-view");
  await ch.command({ query: "DROP VIEW process_parents_mv" });
  await settle(ch, 600_000);
  await prefill(ch, ids, pools, end, 3600, "hour-noview");
  const hourWithout = await logged(ch, "hour-noview");
  out("table_insert_hour", { with: hourWith, without: hourWithout });

  // 4. The migration: a table of the same form filled from cges_events an hour at a time, with
  //    the harness's insert blocks.
  await ch.command({ query: createParents("process_parents_fill", 365) });
  const [span] = await rows<{ lo: string; hi: string }>(
    ch,
    "SELECT toUnixTimestamp(min(time)) AS lo, toUnixTimestamp(max(time)) + 1 AS hi FROM cges_events",
  );
  t = performance.now();
  let hours = 0;
  for (let s = Number(span?.lo); s < Number(span?.hi); s += 3600) {
    await ch.command({
      query: `
        INSERT INTO process_parents_fill
        SELECT ${PARENT_COLUMNS} FROM cges_events
        WHERE class_uid = 1007 AND time >= toDateTime64({s:UInt32}, 9, 'UTC')
          AND time < toDateTime64({e:UInt32}, 9, 'UTC')`,
      query_params: { s, e: s + 3600 },
      clickhouse_settings: INSERT_SETTINGS,
      query_id: `fill-${s}`,
    });
    hours += 1;
  }
  const fillMs = performance.now() - t;
  const fill = await logged(ch, "fill-");
  out("table_fill", {
    hours,
    ms: fillMs,
    peak_mem: Math.max(...fill.map((f) => Number(f.mem))),
    settle_ms: await settle(ch, 600_000),
    table: await tableCounts(ch, "process_parents_fill"),
  });
  out("table_done", {});
}

/** The primary key's selection of a query, as EXPLAIN indexes = 1 prints it. */
async function explain(ch: ClickHouseClient, query: string, params: Record<string, unknown>) {
  const lines = await rows<{ explain: string }>(ch, `EXPLAIN indexes = 1 ${query}`, params).catch(
    (e: unknown) => [{ explain: `explain failed: ${String(e)}` }],
  );
  return lines
    .map((l) => l.explain.trim())
    .filter((l) =>
      /^(Parts|Granules|Name|Type|Keys|Condition|PrimaryKey|Partition|MinMax|explain failed)/.test(
        l,
      ),
    );
}

/** index: the day of history with the view in place, then the two queries on cges_events and on
 *  the copy, each with the pairs as the production array and as a subquery's set. */
async function indexPhase(ch: ClickHouseClient): Promise<void> {
  await ch.command({ query: createParents("process_parents", 365) });
  await ch.command({ query: createView("process_parents_mv", "process_parents") });
  const ids = Array.from({ length: N }, () => crypto.randomUUID());
  const pools = Array.from({ length: N }, (_, i) =>
    parents.map((_, k) => 4 * (1 + ((i * 7919 + k * 104_729 + 17) % 65_000))),
  );
  await prefill(ch, ids, pools, Date.now() - 3_610_000, HISTORY_S - 3600, "prefill-index");
  await settle(ch, 600_000);
  const batch = await lastBatch(ch);
  out("index_start", {
    events: await tableCounts(ch, "cges_events"),
    parents: await tableCounts(ch, "process_parents"),
    batch: { children: batch.children, pairs: batch.pairs.length },
  });
  const params = { org: ORG, pairs: batch.pairs, lo: batch.lo, hi: batch.hi, lookback: LOOKBACK_S };
  const results: Record<string, { launches: string; terminates: string }> = {};
  for (const table of ["cges_events", "process_parents"]) {
    for (const form of ["array", "set"] as const) {
      const name = `${table}-${form}`;
      results[name] = await variant(ch, name, ORG, batch, {}, RUNS, table, form);
      out("index_explain", {
        name,
        launches: await explain(ch, queries(table, form).launches, params),
      });
    }
  }
  const reference = results["cges_events-array"];
  out("index_same", {
    each: Object.fromEntries(
      Object.entries(results).map(([k, v]) => [
        k,
        v.launches === reference?.launches && v.terminates === reference?.terminates,
      ]),
    ),
  });
  out("index_done", {});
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
    const [v] = await rows<{ v: string }>(ch, "SELECT version() AS v");
    out("parent_projection_phase", { phase: PHASE, clickhouse: v?.v });
    await bootstrapClickHouseTables(ch, RETENTION_DEFAULTS);
    if (PHASE === "checks") await checks(ch);
    else if (PHASE === "table") await tablePhase(ch);
    else if (PHASE === "index") await indexPhase(ch);
    else await cost(ch);
  } finally {
    await ch.close();
    await container.stop();
  }
}

main().catch((e: unknown) => {
  console.error(e);
  process.exitCode = 1;
});
