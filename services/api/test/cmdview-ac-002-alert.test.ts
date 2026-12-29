import type { ClickHouseClient } from "@clickhouse/client";
import { pino } from "pino";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { createClickHouseReader } from "../src/services.js";
import {
  type LineRow,
  alertCiting,
  alertLines,
  insertLines,
  read,
  readingsOf,
  uncitingAlert,
} from "./helpers/command-lines.js";
import { deleteEvent } from "./helpers/detection.js";
import { bootstrapIngestClickHouse } from "./helpers/events-schema.js";
import {
  DAY,
  type ExplorerApp,
  chClient,
  chTime,
  explorerApp,
  isoAt,
  session,
} from "./helpers/explorer.js";

// cmdview_ac_002 — SPEC-041 §Data contracts §2: what the alert's route answers of each cited event:
// a line, whole, hidden in part or cut; one the agent did not know; one empty at the source, and one
// whose 365 days passed. No other event has an item, and an event stored twice comes once.

const RUN = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `cmdview-002-${RUN}`;
const AT = "2026-12-20T10:00:00.000Z";
const AGENT = globalThis.crypto.randomUUID();
const OTHER_AGENT = globalThis.crypto.randomUUID();
/** Every period of the class ten years: the row stays when its line's 365 days have passed. */
const YEARS = { processDays: 3650, networkDays: 3650, logonDays: 3650, heartbeatDays: 3650 };
const YEARS_DB = `cmdview_002_${RUN}`;

let config: Config;
let admin: ClickHouseClient;
let h: ExplorerApp;
let token: string;
let userId: string;

const at = (seconds: number) => chTime(isoAt(AT, seconds * 1000), "123456");
const row = (seconds: number, r: Partial<LineRow> = {}): LineRow => ({
  eventId: globalThis.crypto.randomUUID(),
  agentId: AGENT,
  orgId: ORG,
  time: at(seconds),
  ...r,
});

beforeAll(async () => {
  config = inject("apiConfig");
  admin = chClient(config);
  h = await explorerApp(config);
  ({ token, userId } = await session(config, "analyst", ORG));
});

afterAll(async () => {
  await h?.close();
  await admin?.command({ query: `DROP DATABASE IF EXISTS ${YEARS_DB}` });
  await admin?.close();
});

/** The answer to an alert of AGENT that cites `rows`. */
async function linesOf(rows: Pick<LineRow, "eventId">[], app = h) {
  const alertId = await alertCiting(config, {
    orgId: ORG,
    agentId: AGENT,
    sourceEvents: rows.map((r) => r.eventId),
    time: at(0),
  });
  const res = await read(app.app, token, alertLines(alertId));
  expect(res.statusCode, res.body).toBe(200);
  return res.json();
}

const item = (r: LineRow, over: Record<string, unknown>) => ({
  agent_id: r.agentId,
  event_id: r.eventId,
  event_time: r.time,
  state: "line",
  command_line: r.line ?? null,
  redacted: r.redacted ?? false,
  possibly_truncated: r.truncated ?? false,
  ...over,
});

test("cmdview_ac_002: each start's state, line and markers, in time order", async () => {
  const whole = row(1, { line: "probe.exe --whole" });
  const hidden = row(2, { line: "probe.exe --key <redacted>", redacted: true });
  const cut = row(3, { line: `probe.exe ${"x".repeat(1014)}`, truncated: true });
  const both = row(4, { line: "probe.exe <redacted> --cut", redacted: true, truncated: true });
  const unknown = row(5, { unknown: true });
  const empty = row(6);
  // A line whose agent typed the mark itself: the marker says that nothing was hidden.
  const typed = row(7, { line: "probe.exe <redacted>" });
  // A line that its agent sent as unknown is shown, so that the marker cannot hide it.
  const denied = row(8, { line: "probe.exe --denied", unknown: true });
  const rows = [whole, hidden, cut, both, unknown, empty, typed, denied];
  await insertLines(config, rows);
  expect(await linesOf(rows.toReversed())).toEqual({
    items: [
      item(whole, {}),
      item(hidden, {}),
      item(cut, {}),
      item(both, {}),
      item(unknown, { state: "unknown" }),
      item(empty, { state: "empty" }),
      item(typed, {}),
      item(denied, {}),
    ],
    more: false,
  });
});

test("cmdview_ac_002: a line emptied by its 365 days reads empty, and its markers stay", async () => {
  await admin.command({ query: `CREATE DATABASE ${YEARS_DB}` });
  const yearsConfig = { ...config, API_CH_DB: YEARS_DB };
  await bootstrapIngestClickHouse(yearsConfig, YEARS);
  const arrived = (days: number) => ({
    arrived_at: chTime(new Date(Date.now() - days * DAY).toISOString()).slice(0, 23),
  });
  const old = row(1, { line: "probe.exe --old", redacted: true, columns: arrived(366) });
  const young = row(2, { line: "probe.exe --young", redacted: true, columns: arrived(364) });
  await insertLines(yearsConfig, [old, young]);
  await admin.command({ query: `OPTIMIZE TABLE ${YEARS_DB}.cges_events FINAL` });
  const years = await explorerApp(config, {
    over: { ch: createClickHouseReader(yearsConfig, pino({ level: "silent" })) },
  });
  try {
    expect(await linesOf([old, young], years)).toEqual({
      items: [item(old, { state: "empty", command_line: null }), item(young, {})],
      more: false,
    });
  } finally {
    await years.close();
  }
});

test("cmdview_ac_002: a connection, a logon, a process's end and an event no longer kept have no item", async () => {
  const start = row(1, { line: "probe.exe --start" });
  const connection = row(2, { classUid: 4001, line: "probe.exe --connection" });
  const logon = row(3, { classUid: 3002, line: "probe.exe --logon" });
  const end = row(4, { activityId: 2, line: "probe.exe --end" });
  const deleted = row(5, { line: "probe.exe --deleted" });
  const rows = [start, connection, logon, end, deleted];
  await insertLines(config, rows);
  await deleteEvent(config, deleted.eventId);
  const never = { eventId: globalThis.crypto.randomUUID() };
  expect(await linesOf([...rows, never])).toEqual({ items: [item(start, {})], more: false });
});

test("cmdview_ac_002: an event stored twice comes once, as it arrived last", async () => {
  const table = `${config.API_CH_DB}.cges_events`;
  // No merge joins the copies while the test reads them.
  await admin.command({ query: `SYSTEM STOP MERGES ${table}` });
  try {
    const later = row(1, {
      line: "probe.exe --later",
      columns: { arrived_at: "2026-12-20 10:00:09.000" },
    });
    const earlier = {
      ...later,
      line: "probe.exe --earlier",
      columns: { arrived_at: "2026-12-20 10:00:08.000" },
    };
    await insertLines(config, [later]);
    await insertLines(config, [earlier]);
    const copies = await admin.query({
      query: `SELECT toUInt8(count()) AS n FROM ${table} WHERE event_id = {id:UUID}`,
      query_params: { id: later.eventId },
      format: "JSONEachRow",
    });
    expect(await copies.json()).toEqual([{ n: 2 }]);
    expect(await linesOf([later])).toEqual({ items: [item(later, {})], more: false });
  } finally {
    await admin.command({ query: `SYSTEM START MERGES ${table}` });
  }
});

test("cmdview_ac_002: another agent's event with a cited id does not come", async () => {
  const mine = row(1, { line: "probe.exe --mine" });
  const theirs = { ...mine, agentId: OTHER_AGENT, time: at(2), line: "probe.exe --theirs" };
  const onlyTheirs = row(3, { agentId: OTHER_AGENT, line: "probe.exe --theirs-alone" });
  await insertLines(config, [mine, theirs, onlyTheirs]);
  expect(await linesOf([mine, onlyTheirs])).toEqual({ items: [item(mine, {})], more: false });
});

test("cmdview_ac_002: an alert that cites no event answers an empty list; another org's alert, one that is not there and a malformed id, 404", async () => {
  const none = await uncitingAlert(config, { orgId: ORG, agentId: AGENT, time: at(0) });
  const empty = await read(h.app, token, alertLines(none));
  expect(empty.statusCode).toBe(200);
  expect(empty.json()).toEqual({ items: [], more: false });
  const start = row(1, { line: "probe.exe --theirs" });
  await insertLines(config, [start]);
  const alertId = await alertCiting(config, {
    orgId: ORG,
    agentId: AGENT,
    sourceEvents: [start.eventId],
    time: at(1),
  });
  const other = await session(config, "admin", `${ORG}-other`);
  for (const [as, id] of [
    [other.token, alertId],
    [token, globalThis.crypto.randomUUID()],
    [token, "not-an-id"],
  ] as const) {
    const res = await read(h.app, as, alertLines(id));
    expect(res.statusCode, id).toBe(404);
    expect(res.json(), id).toEqual({ error: "not_found" });
  }
  // The id in capitals is the alert's.
  expect((await read(h.app, token, alertLines(alertId.toUpperCase()))).statusCode).toBe(200);
  expect(await readingsOf(config, other.userId)).toEqual([]);
  expect((await readingsOf(config, userId)).at(-1)?.target_id).toBe(alertId);
});
