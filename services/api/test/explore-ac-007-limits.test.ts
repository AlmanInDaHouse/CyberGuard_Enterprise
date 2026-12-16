import { pino } from "pino";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { createClickHouseReader } from "../src/services.js";
import {
  type EventRow,
  type ExplorerApp,
  HOUR,
  chException,
  chTime,
  eventRowsOf,
  explorerApp,
  get,
  insertEvents,
  isoAt,
  queryLogOf,
  session,
  startRecordingProxy,
  startStandIn,
} from "./helpers/explorer.js";

// explore_ac_007 — SPEC-032 §Data contracts §4 and §6: each query sends the four settings of §6,
// as the request ClickHouse receives carries them; its `query_log` row holds the two whose values
// are not ClickHouse's defaults (24.8 records no setting sent at its default value, as both
// overflow modes' `throw` is). With the rows-read limit lowered below the fixture's rows, a
// search answers `422 too_many_rows` with no row. A query ClickHouse stops at the time limit
// answers `422 timeout` with no row, whether ClickHouse reports it in its response's error or
// after the first rows: both through a ClickHouse stand-in that answers as 24.8 does.

const ORG = `explore-007-${globalThis.crypto.randomUUID().slice(0, 8)}`;
const FROM = "2026-11-03T10:00:00.000Z";
const TO = isoAt(FROM, HOUR);
const AGENT = globalThis.crypto.randomUUID();
const ROWS = 50;

const TIMEOUT = chException(
  159,
  "TIMEOUT_EXCEEDED",
  "Timeout exceeded: elapsed 15.000116 seconds, maximum: 15",
);

let config: Config;
let h: ExplorerApp;
let lowered: ExplorerApp;
let inError: ExplorerApp;
let afterRows: ExplorerApp;
let recorded: URL[];
const standIns: { close: () => Promise<void> }[] = [];

beforeAll(async () => {
  config = inject("apiConfig");
  const rows: EventRow[] = Array.from({ length: ROWS }, (_, i) => ({
    eventId: globalThis.crypto.randomUUID(),
    agentId: AGENT,
    orgId: ORG,
    time: chTime(isoAt(FROM, i * 1000)),
    classUid: 1007,
    imageFileName: `C:\\p\\${i}.exe`,
  }));
  await insertEvents(config, rows);
  const proxy = await startRecordingProxy(config.API_CH_URL);
  standIns.push(proxy);
  recorded = proxy.requests;
  h = await explorerApp(config, {
    over: {
      ch: createClickHouseReader({ ...config, API_CH_URL: proxy.url }, pino({ level: "silent" })),
    },
  });
  lowered = await explorerApp(config, { limits: { maxRowsToRead: 10 } });

  // ClickHouse stops the query before its first row: a 500 whose body is the exception.
  const early = await startStandIn(() => ({
    status: 500,
    body: `${TIMEOUT}\n`,
    exceptionCode: "159",
  }));
  // ClickHouse stops the query after its first rows: its 200 ends with the exception, as the
  // row http_write_exception_in_output_format writes.
  const late = await startStandIn(() => ({
    status: 200,
    body: `${JSON.stringify(row(1))}\n${JSON.stringify(row(2))}\n${JSON.stringify({ exception: TIMEOUT })}\n`,
  }));
  standIns.push(early, late);
  const via = (url: string) =>
    explorerApp(config, {
      over: {
        ch: createClickHouseReader({ ...config, API_CH_URL: url }, pino({ level: "silent" })),
      },
    });
  inError = await via(early.url);
  afterRows = await via(late.url);
});

afterAll(async () => {
  for (const a of [h, lowered, inError, afterRows]) await a?.close();
  for (const s of standIns) await s.close();
});

/** A row as the explorer's query writes one. */
function row(n: number): Record<string, unknown> {
  return {
    event_id: `00000000-0000-4000-8000-00000000000${n}`,
    r_event_time: "2026-11-03 10:00:00.000000000",
  };
}

test("each query sends the four settings, and its query_log row holds them", async () => {
  for (const [path, params] of [
    ["/v1/events", { from: FROM, to: TO }],
    ["/v1/events/timeline", { from: FROM, to: TO, agent_id: AGENT }],
    ["/v1/events", { from: FROM, to: TO, parent_image: "explorer.exe" }],
  ] as const) {
    const { token, userId } = await session(config, "analyst", ORG);
    const res = await get(h.app, token, path, params);
    expect(res.statusCode, path).toBe(200);
    const [audit] = await eventRowsOf(config, userId);
    const finished = (await queryLogOf(config, String(audit?.correlation_id))).filter(
      (r) => r.type === "QueryFinish",
    );
    expect(finished, path).toHaveLength(1);
    expect(finished[0]?.settings).toMatchObject({
      max_execution_time: "15",
      max_rows_to_read: "200000000",
    });
    const sent = recorded.filter((u) => u.searchParams.get("query_id") === audit?.correlation_id);
    expect(sent, path).toHaveLength(1);
    const settings = Object.fromEntries(
      ["max_execution_time", "max_rows_to_read", "read_overflow_mode", "timeout_overflow_mode"].map(
        (name) => [name, sent[0]?.searchParams.get(name)],
      ),
    );
    expect(settings, path).toEqual({
      max_execution_time: "15",
      max_rows_to_read: "200000000",
      read_overflow_mode: "throw",
      timeout_overflow_mode: "throw",
    });
  }
});

test("with the rows-read limit below the fixture's rows, a search answers 422 too_many_rows with no row", async () => {
  const { token } = await session(config, "analyst", ORG);
  const searches: Record<string, string>[] = [
    { from: FROM, to: TO },
    { from: FROM, to: TO, image: "p" },
  ];
  for (const params of searches) {
    const res = await get(lowered.app, token, "/v1/events", params);
    expect(res.statusCode).toBe(422);
    expect(res.json()).toEqual({ error: "too_many_rows" });
    expect(res.headers["cache-control"]).toBe("no-store");
  }
  const timeline = await get(lowered.app, token, "/v1/events/timeline", {
    from: FROM,
    to: TO,
    agent_id: AGENT,
  });
  expect(timeline.statusCode).toBe(422);
  expect(timeline.json()).toEqual({ error: "too_many_rows" });
});

test.each([
  ["in its response's error", () => inError],
  ["after the first rows", () => afterRows],
])("a query stopped at the time limit %s answers 422 timeout with no row", async (_n, app) => {
  const { token } = await session(config, "analyst", ORG);
  for (const [path, params] of [
    ["/v1/events", { from: FROM, to: TO }],
    ["/v1/events/timeline", { from: FROM, to: TO, agent_id: AGENT }],
  ] as const) {
    const res = await get(app().app, token, path, params);
    expect(res.statusCode, path).toBe(422);
    expect(res.json()).toEqual({ error: "timeout" });
  }
});
