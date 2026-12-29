import type { ClickHouseClient } from "@clickhouse/client";
import { pino } from "pino";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { createClickHouseReader } from "../src/services.js";
import {
  alertCiting,
  alertLines,
  eventLine,
  incidentLines,
  incidentOf,
  insertLines,
  read,
  readingsOf,
} from "./helpers/command-lines.js";
import {
  type ExplorerApp,
  HOUR,
  MINUTE,
  chClient,
  chException,
  chTime,
  explorerApp,
  get,
  isoAt,
  session,
  startRecordingProxy,
  startStandIn,
} from "./helpers/explorer.js";

// cmdview_ac_006 — SPEC-041 §Operational §3 and §4: 60 reads a minute for each user, the three
// routes together, on a counter that the explorer's searches do not share; the query's settings and
// its bounds in time, which keep a read to a small part of the table.

const RUN = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `cmdview-006-${RUN}`;
const DAYS_ORG = `${ORG}-days`;
const AT = "2026-12-20T10:00:00.000Z";
const TIME = chTime(AT, "123456");
const AGENT = globalThis.crypto.randomUUID();
const EVENT = globalThis.crypto.randomUUID();
const EVENT_ROUTE = { agent_id: AGENT, event_time: TIME };

let config: Config;
let admin: ClickHouseClient;
let h: ExplorerApp;
let recorded: URL[];
let closeProxy: () => Promise<void>;
let alertId: string;
let incidentId: string;

beforeAll(async () => {
  config = inject("apiConfig");
  admin = chClient(config);
  await insertLines(config, [
    { eventId: EVENT, agentId: AGENT, orgId: ORG, time: TIME, line: "probe.exe" },
  ]);
  const cited = { orgId: ORG, agentId: AGENT, sourceEvents: [EVENT] };
  alertId = await alertCiting(config, { ...cited, time: TIME });
  // The incident's other alert is 20 minutes older.
  const older = await alertCiting(config, { ...cited, time: chTime(isoAt(AT, -20 * MINUTE)) });
  incidentId = await incidentOf(config, {
    orgId: ORG,
    agentId: AGENT,
    alertIds: [older, alertId],
  });
  const proxy = await startRecordingProxy(config.API_CH_URL);
  recorded = proxy.requests;
  closeProxy = proxy.close;
  h = await explorerApp(config, {
    over: {
      ch: createClickHouseReader({ ...config, API_CH_URL: proxy.url }, pino({ level: "silent" })),
    },
  });
});

afterAll(async () => {
  await h?.close();
  await closeProxy?.();
  await admin?.close();
});

test("cmdview_ac_006: a user's 61st read in a minute answers 429, the three routes together; searches and refused parameters do not count", async () => {
  const { token, userId } = await session(config, "analyst", ORG);
  const range = { from: isoAt(AT, -MINUTE), to: isoAt(AT, MINUTE) };
  for (let i = 0; i < 5; i++) {
    expect((await get(h.app, token, "/v1/events", range)).statusCode).toBe(200);
    expect((await read(h.app, token, eventLine(EVENT, {}))).statusCode).toBe(400);
  }
  const urls = [alertLines(alertId), incidentLines(incidentId), eventLine(EVENT, EVENT_ROUTE)];
  for (let i = 0; i < 60; i++) {
    const res = await read(h.app, token, String(urls[i % 3]));
    expect(res.statusCode, `read ${i + 1}`).toBe(200);
  }
  const queries = recorded.length;
  for (const url of urls) {
    const res = await read(h.app, token, url);
    expect(res.statusCode, url).toBe(429);
    expect(res.json(), url).toEqual({ error: "rate_limited" });
  }
  expect(recorded).toHaveLength(queries);
  expect(await readingsOf(config, userId)).toHaveLength(60);
  // The explorer's counter is its own, and so is another user's.
  expect((await get(h.app, token, "/v1/events", range)).statusCode).toBe(200);
  const another = await session(config, "admin", ORG);
  expect((await read(h.app, another.token, alertLines(alertId))).statusCode).toBe(200);
});

/** What ClickHouse logged of the query of a reading, by the request's id. */
async function logged(queryId: string) {
  await admin.command({ query: "SYSTEM FLUSH LOGS" });
  const rs = await admin.query({
    query: `SELECT query, Settings AS settings, toUInt32(read_rows) AS read_rows
              FROM system.query_log WHERE query_id = {id:String} AND type = 'QueryFinish'`,
    query_params: { id: queryId },
    format: "JSONEachRow",
  });
  const rows = await rs.json<{
    query: string;
    settings: Record<string, string>;
    read_rows: number;
  }>();
  expect(rows).toHaveLength(1);
  return rows[0] as (typeof rows)[number];
}

/** A read of `url` as a new analyst of `orgId`: the id of its request, and its answer. */
async function asked(orgId: string, url: string) {
  const { token, userId } = await session(config, "analyst", orgId);
  const res = await read(h.app, token, url);
  expect(res.statusCode, res.body).toBe(200);
  const [row] = await readingsOf(config, userId);
  return { queryId: String(row?.correlation_id), body: res.json() };
}

test("cmdview_ac_006: the query has its settings, and its bounds in time", async () => {
  const bounds = {
    alert: ["2026-12-20 09:00:00.000000000", "2026-12-20 10:05:00.000000000"],
    // From an hour before the earliest of the alerts to five minutes after the latest.
    incident: ["2026-12-20 08:40:00.000000000", "2026-12-20 10:05:00.000000000"],
    event: [TIME, TIME],
  };
  for (const [url, [from, to]] of [
    [alertLines(alertId), bounds.alert],
    [incidentLines(incidentId), bounds.incident],
    [eventLine(EVENT, EVENT_ROUTE), bounds.event],
  ] as const) {
    const { queryId } = await asked(ORG, url);
    const log = await logged(queryId);
    // ClickHouse logs no setting sent at its own default, as both overflow modes' `throw` is.
    expect(log.settings, url).toMatchObject({
      final: "1",
      max_execution_time: "15",
      max_rows_to_read: "200000000",
    });
    // It writes a time as the seconds since 1970, with its nanoseconds when it has any.
    const times = [...log.query.matchAll(/'(\d+)(?:\.(\d+))?', 'DateTime64/g)].map(
      ([, seconds, ns = ""]) =>
        `${chTime(new Date(Number(seconds) * 1000).toISOString()).slice(0, 20)}${ns.padEnd(9, "0")}`,
    );
    expect(times, url).toEqual([from, to]);
    expect(log.query, url).toContain(`'${AGENT}'`);
    expect(log.query, url).toContain(`'${ORG}'`);
    const sent = recorded.find((u) => u.searchParams.get("query_id") === queryId)?.searchParams;
    for (const [name, value] of [
      ["final", "1"],
      ["max_execution_time", "15"],
      ["max_rows_to_read", "200000000"],
      ["read_overflow_mode", "throw"],
      ["timeout_overflow_mode", "throw"],
    ] as const) {
      expect(sent?.get(name), `${url} ${name}`).toBe(value);
    }
  }
});

test("cmdview_ac_006: a query that ClickHouse stops at a limit answers 503, with no line and no row", async () => {
  const stopped = [
    {
      status: 500,
      body: chException(158, "TOO_MANY_ROWS", "Limit for rows"),
      exceptionCode: "158",
    },
    {
      status: 200,
      body: `${JSON.stringify({ exception: chException(159, "TIMEOUT_EXCEEDED", "Timeout") })}\n`,
    },
  ];
  for (const answer of stopped) {
    const standIn = await startStandIn(() => answer);
    const app = await explorerApp(config, {
      over: {
        ch: createClickHouseReader(
          { ...config, API_CH_URL: standIn.url },
          pino({ level: "silent" }),
        ),
      },
    });
    try {
      const { token, userId } = await session(config, "analyst", ORG);
      const res = await read(app.app, token, alertLines(alertId));
      expect(res.statusCode).toBe(503);
      expect(res.json()).toEqual({ error: "unavailable" });
      expect(standIn.queries()).toBe(1);
      expect(await readingsOf(config, userId)).toEqual([]);
    } finally {
      await app.close();
      await standIn.close();
    }
  }
});

test("cmdview_ac_006: over a table of 20 days an alert's read and an event's take less than a fifth of its rows", async () => {
  const PER_DAY = 40_000;
  const DAYS = 20;
  // The rows of a day are as far apart as fill it; one in ten is a process's start.
  await admin.command({
    query: `
      INSERT INTO cges_events (org_id, agent_id, event_id, class_uid, activity_id, process_pid,
        process_uid, process_name, process_command_line, process_kernel_record_unavailable, time)
      SELECT '${DAYS_ORG}', '${AGENT}', generateUUIDv4(), if(number % 10 = 0, 1007, 4001), 1, 1,
        'uid', 'probe.exe', if(number % 10 = 0, concat('probe.exe --n ', toString(number)), ''),
        false, toDateTime64('2026-12-01 00:00:00', 9, 'UTC')
          + toIntervalMillisecond(intDiv(number * 86400000, ${PER_DAY}))
      FROM numbers(${PER_DAY * DAYS})`,
  });
  const n = PER_DAY * 11.5;
  const rs = await admin.query({
    query: `SELECT toString(event_id) AS id, toString(time) AS time FROM cges_events
             WHERE org_id = '${DAYS_ORG}' AND process_command_line = 'probe.exe --n ${n}'`,
    format: "JSONEachRow",
  });
  const [event] = await rs.json<{ id: string; time: string }>();
  if (event === undefined) throw new Error("the event of the middle is not there");
  const alert = await alertCiting(config, {
    orgId: DAYS_ORG,
    agentId: AGENT,
    sourceEvents: [event.id],
    time: event.time,
  });
  const line = { event_id: event.id, command_line: `probe.exe --n ${n}` };
  const ofAlert = await asked(DAYS_ORG, alertLines(alert));
  expect(ofAlert.body).toMatchObject({ items: [line], more: false });
  const ofEvent = await asked(
    DAYS_ORG,
    eventLine(event.id, { agent_id: AGENT, event_time: event.time }),
  );
  expect(ofEvent.body).toMatchObject(line);
  for (const { queryId } of [ofAlert, ofEvent]) {
    const { read_rows } = await logged(queryId);
    expect(read_rows).toBeGreaterThan(0);
    expect(read_rows).toBeLessThan((PER_DAY * DAYS) / 5);
  }
  // The drill's read of the same event has no bound in time, and takes them all.
  const incident = await incidentOf(config, {
    orgId: DAYS_ORG,
    agentId: AGENT,
    alertIds: [alert],
  });
  const before = recorded.length;
  const { token } = await session(config, "analyst", DAYS_ORG);
  expect((await read(h.app, token, `/v1/incidents/${incident}/events`)).statusCode).toBe(200);
  const drill = recorded.slice(before).at(-1)?.searchParams.get("query_id");
  expect((await logged(String(drill))).read_rows).toBeGreaterThanOrEqual(PER_DAY * DAYS);
});
