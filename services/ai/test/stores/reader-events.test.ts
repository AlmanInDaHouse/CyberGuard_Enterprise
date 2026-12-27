import { randomUUID } from "node:crypto";
import type { ClickHouseClient } from "@clickhouse/client";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import { ClickHouseResultError } from "../../src/reader/clickhouse.js";
import { type StoredEvent, readNewEvents } from "../../src/reader/events.js";
import { Hostnames } from "../../src/reader/hostnames.js";
import type { Cursor } from "../../src/reader/switches.js";
import { clickHouse } from "./helpers/backends.js";
import {
  DAY,
  HOUR,
  Kit,
  SECOND,
  chTime,
  connectionRow,
  logonRow,
  newOrg,
  processRow,
} from "./reader-kit.js";

// SPEC-039 §Operational §1.1 and triage_ac_007: the forward read of the view as cg_ai.

const ZERO = "00000000-0000-0000-0000-000000000000";
const from = (ms: number): Cursor => ({ arrivedAt: chTime(ms), eventId: ZERO });

let kit: Kit;
let admin: ClickHouseClient;
beforeAll(async () => {
  const stores = inject("stores");
  kit = await Kit.start(stores);
  admin = clickHouse(stores, "cg_admin");
});
afterAll(async () => {
  await admin?.close();
  await kit?.stop();
});

const byId = (events: StoredEvent[], row: { event_id: string }) =>
  events.find((e) => e.eventId === row.event_id)?.event;

test("triage_ac_007: with a million older rows, a read of new ones reads under 5 % of the table's rows", async () => {
  const org = newOrg();
  // Two months of one org, by the thousand, as ingest's inserts leave them once merged.
  await admin.command({
    query: `INSERT INTO cges_events
              (org_id, agent_id, event_id, class_uid, activity_id, process_pid, process_name,
               image_file_name, process_parent_pid, process_command_line, time, arrived_at)
            SELECT {org:String}, toUUID({agent:String}), generateUUIDv4(), 1007, 1, number % 60000,
                   'notepad.exe', 'C:\\\\Windows\\\\System32\\\\notepad.exe', number % 50000,
                   'notepad.exe', at, at
            FROM (SELECT number, now64(3) - toIntervalMinute(10)
                         - toIntervalMillisecond(intDiv(number * 60 * 86400000, 1000000)) AS at
                  FROM numbers(1000000))`,
    query_params: { org, agent: randomUUID() },
  });
  const agent = randomUUID();
  const arrived = kit.clock - 60 * SECOND;
  await kit.store([
    processRow({ org, agent, pid: 100, arrived }),
    ...Array.from({ length: 20 }, (_, i) =>
      processRow({ org, agent, pid: 200 + i, parentPid: 100, arrived: arrived + i + 1 }),
    ),
    connectionRow({ org, agent, pid: 100, uid: "u", arrived }),
  ]);
  const batch = await readNewEvents(kit.deps.ch, org, from(kit.clock - 5 * 60 * SECOND));
  expect(batch.events).toHaveLength(22);

  await admin.command({ query: "SYSTEM FLUSH LOGS" });
  const one = async <T>(query: string): Promise<T> => {
    const rs = await admin.query({ query, query_params: { org }, format: "JSONEachRow" });
    return (await rs.json<T>())[0] as T;
  };
  const logged = await one<{ queries: number; read: number }>(
    `SELECT toUInt32(count()) AS queries, toUInt32(sum(read_rows)) AS read FROM system.query_log
     WHERE type = 'QueryFinish' AND user = 'cg_ai' AND position(query, {org:String}) > 0`,
  );
  const table = await one<{ n: number }>("SELECT toUInt32(count()) AS n FROM cges_events");
  console.log(`rows read ${logged.read} of ${table.n} in ${logged.queries} queries`);
  expect(logged.queries).toBe(3);
  expect(table.n).toBeGreaterThan(1_000_000);
  expect(logged.read).toBeLessThan(table.n * 0.05);
});

test("triage_ac_007: a read that ClickHouse cuts short moves no cursor and marks nothing", async () => {
  const org = newOrg();
  await kit.switch(org, kit.clock - HOUR);
  const agent = randomUUID();
  const pad = "p".repeat(100_000);
  // Thirty starts of one pid, each of 100 KB: the read of the parents passes the limit of 20 rows
  // after its first ones left, and ClickHouse writes its exception inside the 200.
  for (let i = 0; i < 30; i++) {
    await kit.store([
      processRow({
        org,
        agent,
        pid: 7000,
        image: `C:\\${pad}\\parent.exe`,
        arrived: kit.clock - 2 * HOUR + i * SECOND,
      }),
    ]);
  }
  await kit.store([
    processRow({ org, agent, pid: 1, parentPid: 7000, arrived: kit.clock - 60 * SECOND }),
  ]);
  const on = await kit.on(org);
  const settings = {
    max_result_rows: "20",
    result_overflow_mode: "throw",
    max_block_size: "1",
    max_threads: 1,
    preferred_block_size_bytes: "1",
  } as const;
  const limited = new Proxy(kit.deps.ch, {
    get(target, name) {
      if (name !== "query") return Reflect.get(target, name);
      return (params: Parameters<ClickHouseClient["query"]>[0]) =>
        target.query({
          ...params,
          clickhouse_settings: { ...settings, ...params.clickhouse_settings },
        });
    },
  });
  const failure = await kit.read(org, { ch: limited }).then(
    () => null,
    (err: unknown) => err,
  );
  expect(failure).toBeInstanceOf(ClickHouseResultError);
  expect((failure as ClickHouseResultError).type).toBe("TOO_MANY_ROWS_OR_BYTES");
  expect(await kit.marks(org)).toHaveLength(0);
  expect((await kit.on(org)).cursor).toEqual(on.cursor);
  await kit.read(org);
  expect(await kit.marks(org)).toHaveLength(1);
});

test("triage_ac_007: the events come in the order they arrived, 5 seconds behind ClickHouse's clock, and a full batch says that there may be more", async () => {
  const org = newOrg();
  const agent = randomUUID();
  // ClickHouse's own clock: a container's can be seconds behind this process's, and steps back.
  const rs = await admin.query({
    query: "SELECT toUnixTimestamp64Milli(now64(3)) AS ms",
    format: "JSONEachRow",
  });
  const base = Number((await rs.json<{ ms: string }>())[0]?.ms);
  const rows = [3, 1, 2].map((i) => processRow({ org, agent, arrived: base - 60_000 + i }));
  const fresh = processRow({ org, agent, arrived: base - 2500 });
  await kit.store([...rows, fresh]);
  const first = await readNewEvents(kit.deps.ch, org, from(base - HOUR), { limit: 2 });
  expect(first.events.map((e) => e.eventId)).toEqual([rows[1]?.event_id, rows[2]?.event_id]);
  expect(first).toMatchObject({
    full: true,
    cursor: { arrivedAt: rows[2]?.arrived_at, eventId: rows[2]?.event_id },
  });
  const second = await readNewEvents(kit.deps.ch, org, first.cursor as Cursor, { limit: 2 });
  expect(second.events.map((e) => e.eventId)).toEqual([rows[0]?.event_id]);
  expect(second.full).toBe(false);
  const last = await readNewEvents(kit.deps.ch, org, second.cursor as Cursor, { settleMs: 0 });
  expect(last.events.map((e) => e.eventId)).toEqual([fresh.event_id]);
  expect(await readNewEvents(kit.deps.ch, org, last.cursor as Cursor)).toEqual({
    events: [],
    cursor: null,
    full: false,
  });
});

test("triage_ac_007: a process has its parent's image and a connection its process, as detection resolves them", async () => {
  const org = newOrg();
  const agent = randomUUID();
  const t = kit.clock - 600 * SECOND;
  const parent = (o: object, at: number) => processRow({ org, agent, arrived: at, ...o });
  const child = (parentPid: number, at = t, of = agent) =>
    processRow({ org, agent: of, pid: 9000 + parentPid, parentPid, arrived: at });
  const older = parent({ pid: 1, uid: "a", image: "C:\\older.exe" }, t - 3 * HOUR);
  const parents = [
    older,
    parent({ pid: 1, uid: "b", image: "C:\\newer.exe" }, t - 2 * HOUR),
    // It started after the child.
    parent({ pid: 1, uid: "c", image: "C:\\later.exe" }, t + SECOND),
    // It ended before the child started.
    parent({ pid: 2, uid: "d", image: "C:\\ended.exe" }, t - HOUR),
    parent({ pid: 2, uid: "d", activity: 2 }, t - 0.5 * HOUR),
    // More than a day before.
    parent({ pid: 3, uid: "e", image: "C:\\ancient.exe" }, t - DAY - HOUR),
  ];
  // Stored twice, as a resend leaves it.
  await kit.store(parents);
  await kit.store([{ ...older, arrived_at: chTime(t - 2.9 * HOUR) }]);
  const ofNewer = child(1);
  const ofEnded = child(2);
  const ofAncient = child(3);
  const ofOther = child(1, t, randomUUID());
  const open = connectionRow({ org, agent, pid: 1, uid: "a", arrived: t });
  const noUid = connectionRow({ org, agent, pid: 1, arrived: t });
  const logon = logonRow({ org, agent, arrived: t });
  await kit.store([ofNewer, ofEnded, ofAncient, ofOther, open, noUid, logon]);
  const { events } = await readNewEvents(kit.deps.ch, org, from(t));
  expect(byId(events, ofNewer)?.parent_image).toBe("C:\\newer.exe");
  expect(byId(events, ofEnded)?.parent_image).toBeNull();
  expect(byId(events, ofAncient)?.parent_image).toBeNull();
  expect(byId(events, ofOther)?.parent_image).toBeNull();
  // The uid names the process, though a later one has the pid.
  expect(byId(events, open)).toMatchObject({
    image_file_name: "C:\\older.exe",
    process_name: "older.exe",
    dst_ip: "198.51.100.7",
    dst_port: 443,
    net_direction: "outbound",
  });
  expect(byId(events, noUid)).toMatchObject({ image_file_name: null, process_name: null });
  expect(byId(events, logon)).toMatchObject({
    user_name: "someone",
    user_domain: "EXAMPLE",
    logon_type_id: 3,
    src_ip: "192.0.2.11",
    src_hostname: "WS-1",
  });
  expect(byId(events, ofNewer)).toMatchObject({
    process_user_uid: "S-1-5-21-1-2-3-1001",
    process_command_line: "notepad.exe",
    process_cmd_line_possibly_truncated: false,
    process_kernel_record_unavailable: false,
  });
});

test("triage_ac_006: the computers' names are read for a batch at a time and kept a short time", async () => {
  const [known, unknown] = [randomUUID(), randomUUID()];
  await kit.super.query(
    `INSERT INTO ingest.agents (agent_id, hostname, pubkey, cert_pem, expires_at)
     VALUES ($1, 'WS-1', '\\x00', 'none', now() + interval '1 day')`,
    [known],
  );
  let clock = 0;
  let queries = 0;
  const pool = kit.deps.pool;
  const counted = new Proxy(pool, {
    get(target, name) {
      if (name === "query") queries += 1;
      const value = Reflect.get(target, name);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
  const names = new Hostnames(counted, { now: () => new Date(clock), keptMs: 1000 });
  const both = new Map([
    [known, "WS-1"],
    [unknown, null],
  ]);
  expect(await names.of([known, unknown, known])).toEqual(both);
  expect(await names.of([unknown, known])).toEqual(both);
  expect(await names.of([])).toEqual(new Map());
  expect(queries).toBe(1);
  await kit.super.query("UPDATE ingest.agents SET hostname = 'WS-2' WHERE agent_id = $1", [known]);
  clock = 1000;
  expect((await names.of([known])).get(known)).toBe("WS-2");
  expect(queries).toBe(2);
});
