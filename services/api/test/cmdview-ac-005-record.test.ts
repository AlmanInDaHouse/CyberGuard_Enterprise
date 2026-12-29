import type pg from "pg";
import { pino } from "pino";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { createClickHouseReader } from "../src/services.js";
import {
  type LineRow,
  alertCiting,
  alertLines,
  eventLine,
  inPostgres,
  incidentLines,
  incidentOf,
  insertLines,
  read,
  readingsOf,
  uncitingAlert,
} from "./helpers/command-lines.js";
import {
  type ExplorerApp,
  auditRowsOf,
  chTime,
  closedPort,
  explorerApp,
  isoAt,
  refusingAudit,
  session,
} from "./helpers/explorer.js";

// cmdview_ac_005 — SPEC-041 §Data contracts §4 and §Operational §2: each 200 writes one
// `command_line.read` row, committed before the answer leaves, and nothing else does. The row says
// what was read and never holds a line; when it cannot be written, no line is answered.

const ORG = `cmdview-005-${globalThis.crypto.randomUUID().slice(0, 8)}`;
const AT = "2026-12-20T10:00:00.000Z";
const AGENT = globalThis.crypto.randomUUID();
const WORD = `zqxrecord${globalThis.crypto.randomUUID().slice(0, 8)}`;

let config: Config;
let h: ExplorerApp;
let start: LineRow;
let alertId: string;
let incidentId: string;
let routes: { of: string; url: string; target: string; events: string; lines: string }[];

const row = (seconds: number, r: Partial<LineRow> = {}): LineRow => ({
  eventId: globalThis.crypto.randomUUID(),
  agentId: AGENT,
  orgId: ORG,
  time: chTime(isoAt(AT, seconds * 1000), "123456"),
  ...r,
});

beforeAll(async () => {
  config = inject("apiConfig");
  h = await explorerApp(config);
  start = row(0, { line: `probe.exe ${WORD}` });
  const rows = [
    start,
    row(1, { unknown: true }),
    row(2),
    row(3, { classUid: 4001 }),
    row(4, { line: `probe.exe ${WORD} 2` }),
  ];
  await insertLines(config, rows);
  const cited = { orgId: ORG, agentId: AGENT, time: start.time };
  alertId = await alertCiting(config, {
    ...cited,
    sourceEvents: rows.slice(0, 4).map((r) => r.eventId),
  });
  const second = await alertCiting(config, {
    ...cited,
    sourceEvents: rows.slice(3).map((r) => r.eventId),
  });
  incidentId = await incidentOf(config, {
    orgId: ORG,
    agentId: AGENT,
    alertIds: [alertId, second],
  });
  const event = eventLine(start.eventId, { agent_id: AGENT, event_time: start.time });
  routes = [
    { of: "alert", url: alertLines(alertId), target: alertId, events: "3", lines: "1" },
    { of: "incident", url: incidentLines(incidentId), target: incidentId, events: "4", lines: "2" },
    { of: "event", url: event, target: start.eventId, events: "1", lines: "1" },
  ];
});

afterAll(async () => {
  await h?.close();
});

test("cmdview_ac_005: each 200 writes one row: who, from where, of what, and how many lines", async () => {
  for (const r of routes) {
    const { token, userId } = await session(config, "analyst", ORG);
    const res = await read(h.app, token, r.url);
    expect(res.statusCode, r.of).toBe(200);
    expect(await auditRowsOf(config, userId), r.of).toEqual([
      {
        user_id: userId,
        org_id: ORG,
        action: "command_line.read",
        target_id: r.target,
        outcome: "ok",
        source_ip: "198.51.100.41",
        correlation_id: expect.stringMatching(/^[0-9a-f-]{36}$/),
        detail: { of: r.of, agent_id: AGENT, events: r.events, lines: r.lines },
      },
    ]);
  }
});

test("cmdview_ac_005: a reading that gives no line, or no event, writes its row too", async () => {
  const [unknown, connection] = [row(10, { unknown: true }), row(11, { classUid: 4001 })];
  await insertLines(config, [unknown, connection]);
  const { token, userId } = await session(config, "admin", ORG);
  const cited = { orgId: ORG, agentId: AGENT, time: unknown.time };
  const noStart = await alertCiting(config, { ...cited, sourceEvents: [connection.eventId] });
  const noAlert = await incidentOf(config, {
    orgId: ORG,
    agentId: AGENT,
    alertIds: [globalThis.crypto.randomUUID()],
  });
  for (const [url, events] of [
    [alertLines(noStart), "0"],
    [incidentLines(noAlert), "0"],
    [eventLine(unknown.eventId, { agent_id: AGENT, event_time: unknown.time }), "1"],
  ] as const) {
    expect((await read(h.app, token, url)).statusCode, url).toBe(200);
    expect((await readingsOf(config, userId)).at(-1)?.detail, url).toMatchObject({
      events,
      lines: "0",
    });
  }
  const none = await uncitingAlert(config, cited);
  expect((await read(h.app, token, alertLines(none))).statusCode).toBe(200);
  const readings = await readingsOf(config, userId);
  expect(readings).toHaveLength(4);
  expect(readings.at(-1)?.detail).toEqual({
    of: "alert",
    agent_id: AGENT,
    events: "0",
    lines: "0",
  });
});

test("cmdview_ac_005: a 400, a 404 and a 503 write no row", async () => {
  const { token, userId } = await session(config, "analyst", ORG);
  const time = { event_time: start.time };
  for (const [url, status] of [
    [eventLine(start.eventId, time), 400],
    [`${alertLines(alertId)}?limit=1`, 400],
    [`${incidentLines(incidentId)}?limit=1`, 400],
    [alertLines(globalThis.crypto.randomUUID()), 404],
    [incidentLines(globalThis.crypto.randomUUID()), 404],
    [eventLine(globalThis.crypto.randomUUID(), { ...time, agent_id: AGENT }), 404],
  ] as const) {
    expect((await read(h.app, token, url)).statusCode, url).toBe(status);
  }
  const noClickHouse = await explorerApp(config, {
    over: {
      ch: createClickHouseReader(
        { ...config, API_CH_URL: `http://127.0.0.1:${await closedPort()}` },
        pino({ level: "silent" }),
      ),
    },
  });
  try {
    for (const { of, url } of routes) {
      const res = await read(noClickHouse.app, token, url);
      expect(res.statusCode, of).toBe(503);
      expect(res.json(), of).toEqual({ error: "unavailable" });
    }
  } finally {
    await noClickHouse.close();
  }
  expect(await auditRowsOf(config, userId)).toEqual([]);
});

test("cmdview_ac_005: when the row cannot be written the answer is 503 and holds no line", async () => {
  const refusing = await explorerApp(config, { over: (s) => ({ pg: refusingAudit(s.pg) }) });
  try {
    const { token, userId } = await session(config, "admin", ORG);
    for (const { of, url } of routes) {
      const res = await read(refusing.app, token, url);
      expect(res.statusCode, of).toBe(503);
      expect(res.json(), of).toEqual({ error: "unavailable" });
    }
    expect(await auditRowsOf(config, userId)).toEqual([]);
  } finally {
    await refusing.close();
  }
});

/** A pool whose audit rows wait for `gate` before they are written. */
function waitingAudit(pool: pg.Pool, gate: Promise<void>): pg.Pool {
  return new Proxy(pool, {
    get(target, prop, receiver) {
      if (prop !== "query") return Reflect.get(target, prop, receiver);
      return async (text: unknown, ...rest: unknown[]) => {
        if (String(text).trimStart().startsWith("INSERT INTO audit_log")) await gate;
        return (target.query as (...a: unknown[]) => unknown).call(target, text, ...rest);
      };
    },
  });
}

test("cmdview_ac_005: no answer leaves before its row is written", async () => {
  let open: () => void = () => {};
  const gate = new Promise<void>((resolve) => {
    open = resolve;
  });
  const waiting = await explorerApp(config, { over: (s) => ({ pg: waitingAudit(s.pg, gate) }) });
  try {
    const { token, userId } = await session(config, "analyst", ORG);
    let answered = 0;
    const answers = routes.map(({ url }) =>
      read(waiting.app, token, url).then((res) => {
        answered += 1;
        return res.statusCode;
      }),
    );
    await new Promise((r) => setTimeout(r, 1500));
    expect(answered).toBe(0);
    open();
    expect(await Promise.all(answers)).toEqual([200, 200, 200]);
    expect(await readingsOf(config, userId)).toHaveLength(3);
  } finally {
    open();
    await waiting.close();
  }
});

test("cmdview_ac_005: no table of Postgres holds a word of the lines read", async () => {
  const tables = await inPostgres(
    config,
    `SELECT format('%I.%I', schemaname, tablename) AS name FROM pg_tables
      WHERE schemaname NOT IN ('pg_catalog', 'information_schema')`,
  );
  const names = tables.map((t) => String(t.name));
  expect(names).toEqual(expect.arrayContaining(["api.audit_log", "ingest.alerts", "ai.texts"]));
  // As text, and as the bytes a `bytea` column prints.
  const asBytes = Buffer.from(WORD).toString("hex");
  const holding = async (table: string, word: string) =>
    (
      await inPostgres(config, `SELECT 1 FROM ${table} AS t WHERE position($1 in t::text) > 0`, [
        word,
      ])
    ).length;
  // The search does find what a table holds.
  expect(await holding("api.audit_log", ORG)).toBeGreaterThan(0);
  for (const name of names) {
    expect((await holding(name, WORD)) + (await holding(name, asBytes)), name).toBe(0);
  }
});
