import { type ClickHouseClient, createClient } from "@clickhouse/client";
import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { runDetectionCycle } from "../src/detect/index.js";
import { advanceCursor, getCursor, readNewEvents } from "../src/detect/read-model.js";
import type { DetectConfig } from "../src/detect/types.js";
import {
  type InsertCgesEventRow,
  enrollTestAgent,
  getAlerts,
  insertCgesEvents,
} from "./helpers/db.js";
import { detectConfig } from "./helpers/detect.js";

// Debt #193: ClickHouse 24.8 writes an exception raised after a response's first rows into
// the body of its 200, as the JSONEachRow row {"exception": "..."}, and @clickhouse/client
// 1.19.0 returns it as a row. Each of detection's three reads (the forward read, the parent
// look-back's Launches and its Terminates) fails on it as ClickHouse's, with ClickHouse's code
// and name; and a cycle whose parent read so fails writes no alert and leaves its cursor
// (SPEC-018 §Operational §1, SPEC-016 §Operational §1).
//
// The parent reads' exception is ClickHouse's own: a client whose settings stop a result past
// LIMIT rows, one row a block on one thread, over rows of PAD's size, so that ClickHouse has
// sent its 200 and the first rows before the exception, which each test checks before it
// reads. The client also sets http_write_exception_in_output_format to 0, as a server's profile
// may: each read's own setting keeps the exception a row, without which it would be text that
// fails the read as a JSON parse. The forward read cannot be so made to fail after its first
// rows: ClickHouse refuses
// its result limits before any row, with a 500 (measured in Session 116); there the row
// ClickHouse writes for a query cancelled after its first rows is added to its result.

const ID_PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
/** The client's max_result_rows: a result of more rows ends with ClickHouse's exception. */
const LIMIT = 20;
/** The rows of a read that is to fail. */
const OVER = 30;
/** About 100 KB in the column each read selects: LIMIT rows exceed the 1 MiB buffer. */
const PAD = "p".repeat(100_000);
const PARENT_PID = 7193;
const T0 = Date.parse("2026-12-09T08:00:00Z");
/** ClickHouse 24.8's last row for a query cancelled after its first rows (Session 116). */
const CANCELLED = {
  exception:
    "Code: 394. DB::Exception: Query was cancelled. (QUERY_WAS_CANCELLED) (version 24.8.14.39 (official build))",
};

let config: Config;
let limited: ClickHouseClient;
let pool: pg.Pool;

beforeAll(() => {
  config = inject("ingestConfig");
  limited = createClient({
    url: config.INGEST_CH_URL,
    username: config.INGEST_CH_USER,
    password: config.INGEST_CH_PASSWORD,
    database: config.INGEST_CH_DB,
    clickhouse_settings: {
      max_result_rows: String(LIMIT),
      result_overflow_mode: "throw",
      max_block_size: "1",
      max_threads: 1,
      preferred_block_size_bytes: "1",
      http_write_exception_in_output_format: 0,
    },
  });
  pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
});

afterAll(async () => {
  await limited?.close();
  await pool?.end();
});

/** ClickHouse's DateTime64(9) literal `seconds` after T0. */
function at(seconds: number): string {
  return `${new Date(T0 + seconds * 1000).toISOString().replace("T", " ").replace("Z", "")}000000`;
}

/** An image in a folder named PAD. */
function padded(name: string): string {
  return `C:\\${PAD}\\${name}`;
}

function launch(
  org: string,
  agent: string,
  pid: number,
  image: string,
  seconds: number,
  parentPid: number | null = null,
): InsertCgesEventRow {
  return {
    agentId: agent,
    orgId: org,
    eventId: globalThis.crypto.randomUUID(),
    activityId: 1,
    processPid: pid,
    processUid: `${agent}:${pid}:${seconds}`,
    processName: image.slice(image.lastIndexOf("\\") + 1),
    imageFileName: image,
    processParentPid: parentPid,
    time: at(seconds),
  };
}

/**
 * Store each row by an INSERT of its own, so that each is a part of its own, as rows from
 * several POSTs are.
 */
async function insertEach(rows: InsertCgesEventRow[]): Promise<void> {
  for (const row of rows) await insertCgesEvents(config, [row]);
}

/** The cycle's config on `ch`. */
function configOn(org: string, ch: ClickHouseClient): DetectConfig {
  return { ...detectConfig(config, org), stores: { pool, ch } };
}

/** Move the org's cursor past every row stored, on the ordinary client. */
async function drain(org: string): Promise<void> {
  const cfg = detectConfig(config, org);
  for (;;) {
    const { events, cursor } = await readNewEvents(cfg, await getCursor(cfg), 1000);
    if (cursor !== null) await advanceCursor(cfg, cursor);
    if (events.length < 1000) return;
  }
}

/**
 * The precondition: through the limited client a read of the org's rows by event, as the
 * parent reads group them, PAD's columns among them, ends with ClickHouse's in-body
 * exception row after the first rows.
 */
async function expectInBodyException(org: string): Promise<void> {
  const rs = await limited.query({
    query: `SELECT argMax(image_file_name, arrived_at) AS image, argMax(process_uid, arrived_at) AS uid
            FROM cges_events WHERE org_id = {org:String} GROUP BY event_id`,
    query_params: { org },
    format: "JSONEachRow",
    clickhouse_settings: { http_write_exception_in_output_format: 1 },
  });
  const rows = await rs.json<Record<string, unknown>>();
  expect(rows.length).toBeGreaterThan(1);
  expect(Object.keys(rows.at(-1) ?? {})).toEqual(["exception"]);
}

const IN_BODY = {
  name: "ClickHouseResultError",
  code: "396",
  type: "TOO_MANY_ROWS_OR_BYTES",
};

/** OVER Launches of the parent's pid, the most recent Word, the child's parent. */
function parentLaunches(org: string, agent: string): InsertCgesEventRow[] {
  return Array.from({ length: OVER }, (_, i) =>
    launch(org, agent, PARENT_PID, padded(i === OVER - 1 ? "winword.exe" : "other.exe"), i),
  );
}

/** The child, PowerShell, whose parent's pid is PARENT_PID. */
function child(org: string, agent: string, seconds: number): InsertCgesEventRow {
  return launch(org, agent, 20_000, "C:\\Windows\\System32\\powershell.exe", seconds, PARENT_PID);
}

test("the forward read fails on the row ClickHouse writes for a query cancelled after its first rows", async () => {
  const org = `inbody-forward-${ID_PREFIX}`;
  const agent = globalThis.crypto.randomUUID();
  await insertEach(
    Array.from({ length: 3 }, (_, i) => launch(org, agent, 10_000 + i, "C:\\Tools\\child.exe", i)),
  );
  const plain = createClient({
    url: config.INGEST_CH_URL,
    username: config.INGEST_CH_USER,
    password: config.INGEST_CH_PASSWORD,
    database: config.INGEST_CH_DB,
  });
  // The forward read alone (its LIMIT parameter) gets CANCELLED after its rows.
  const cancelling = new Proxy(plain, {
    get(target, prop, receiver) {
      if (prop !== "query") return Reflect.get(target, prop, receiver);
      return async (params: Parameters<ClickHouseClient["query"]>[0]) => {
        const rs = await target.query(params);
        if (!params.query.includes("LIMIT {batch:UInt32}")) return rs;
        const rows = (await rs.json()) as unknown[];
        return Object.assign(rs, { json: async () => [...rows, CANCELLED] });
      };
    },
  });
  try {
    const cfg = configOn(org, cancelling);
    const err = await readNewEvents(cfg, await getCursor(cfg), 1000).then(
      () => null,
      (e: unknown) => e,
    );
    expect(err).toMatchObject({
      name: "ClickHouseResultError",
      code: "394",
      type: "QUERY_WAS_CANCELLED",
    });
    // The error's own text names the code and the name alone. (The driver logs no message,
    // whatever error fails the pass: SPEC-021 §Data contracts §6.)
    expect(String(err)).not.toContain("DB::Exception");
    expect(String(err)).not.toContain("Query was cancelled");
  } finally {
    await plain.close();
  }
});

test("the parent look-back's Launches fail on ClickHouse's in-body exception", async () => {
  const org = `inbody-launches-${ID_PREFIX}`;
  const agent = globalThis.crypto.randomUUID();
  await insertEach(parentLaunches(org, agent));
  await expectInBodyException(org);
  await drain(org);
  await insertCgesEvents(config, [child(org, agent, OVER)]);

  const cfg = configOn(org, limited);
  await expect(readNewEvents(cfg, await getCursor(cfg), 1000)).rejects.toMatchObject(IN_BODY);
});

test("the parent look-back's Terminates fail on ClickHouse's in-body exception", async () => {
  const org = `inbody-terminates-${ID_PREFIX}`;
  const agent = globalThis.crypto.randomUUID();
  // One Launch of the parent's pid, and OVER Terminates of other processes with that pid,
  // each with a process_uid of PAD's size.
  const rows: InsertCgesEventRow[] = [launch(org, agent, PARENT_PID, "C:\\Office\\winword.exe", 0)];
  for (let i = 1; i <= OVER; i += 1) {
    rows.push({
      ...launch(org, agent, PARENT_PID, "C:\\Tools\\other.exe", i),
      activityId: 2,
      processUid: `${agent}:${PARENT_PID}:${i}:${PAD}`,
    });
  }
  await insertEach(rows);
  await expectInBodyException(org);
  await drain(org);
  await insertCgesEvents(config, [child(org, agent, OVER + 1)]);

  const cfg = configOn(org, limited);
  await expect(readNewEvents(cfg, await getCursor(cfg), 1000)).rejects.toMatchObject(IN_BODY);
});

test("a cycle whose parent read fails writes no alert and leaves its cursor; the next writes it", async () => {
  const org = `inbody-cycle-${ID_PREFIX}`;
  const agent = globalThis.crypto.randomUUID();
  // An alert names an enrolled agent (alerts.agent_id's foreign key).
  await enrollTestAgent(config, agent, org);
  // A read that kept only the first Launches by time would resolve the child to another
  // process than Word.
  await insertEach(parentLaunches(org, agent));
  await expectInBodyException(org);
  await drain(org);
  await insertCgesEvents(config, [child(org, agent, OVER)]);
  const plain = detectConfig(config, org);
  const before = await getCursor(plain);

  await expect(runDetectionCycle(configOn(org, limited))).rejects.toMatchObject(IN_BODY);
  expect(await getCursor(plain)).toEqual(before);
  expect(await getAlerts(config, { agentId: agent })).toHaveLength(0);

  // The next cycle, its reads whole, evaluates the child against its parent, Word.
  const result = await runDetectionCycle(plain);
  expect(result.eventsEvaluated).toBe(1);
  const alerts = await getAlerts(config, { agentId: agent });
  expect(alerts.map((a) => a.rule_id)).toEqual(["rule.office_spawns_script_host"]);
  expect(await getCursor(plain)).not.toEqual(before);
});
