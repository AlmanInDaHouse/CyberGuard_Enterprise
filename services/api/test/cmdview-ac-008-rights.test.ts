import type { ClickHouseClient } from "@clickhouse/client";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import {
  ACCESS_DENIED,
  type BundleApi,
  CONDITION_SETTINGS,
  PLACES,
  UNKNOWN_IDENTIFIER,
  answer,
  bundleApi,
  telling,
  textSettings,
} from "./helpers/bundle-clickhouse.js";
import {
  type CommandLine,
  type LineRow,
  alertCiting,
  alertLines,
  eventLine,
  incidentLines,
  incidentOf,
  insertLines,
  read,
} from "./helpers/command-lines.js";
import {
  type ExplorerApp,
  chClient,
  chTime,
  explorerApp,
  isoAt,
  session,
} from "./helpers/explorer.js";

// cmdview_ac_008 — SPEC-041 §Data contracts §1: with the bundle's own statements, the api's user
// reads the command lines through a second view, and the first one stays without them. The three
// routes answer as that user; the second view has the starts of processes alone, and neither view
// has the SID of a process's user, nor lets a setting tell it. Nobody signs in as the view's user.
// (That no setting tells what the first view leaves out is explore-ac-010's.)

const ORG = `cmdview-008-${globalThis.crypto.randomUUID().slice(0, 8)}`;
const AT = "2026-12-20T10:00:00.000Z";
const AGENT = globalThis.crypto.randomUUID();
/** §1's columns, in its order. Written here: no workflow runs on a change to a SPEC alone. */
const COLUMNS = [
  "org_id",
  "agent_id",
  "event_id",
  "time",
  "process_command_line",
  "process_cmd_line_redacted",
  "process_cmd_line_possibly_truncated",
  "process_kernel_record_unavailable",
];
const AUTHENTICATION_FAILED = "516";

let config: Config;
let bundle: BundleApi;
let admin: ClickHouseClient;
let user: ClickHouseClient;
let asUser: ExplorerApp;

const row = (seconds: number, r: Partial<LineRow> = {}): LineRow => ({
  eventId: globalThis.crypto.randomUUID(),
  agentId: AGENT,
  orgId: ORG,
  time: chTime(isoAt(AT, seconds * 1000)),
  line: "probe.exe",
  ...r,
});
const start = row(0, { line: "probe.exe --as-the-user", redacted: true });
const others = [
  row(1, { classUid: 4001 }),
  row(2, { classUid: 3002 }),
  row(3, { classUid: 5001 }),
  row(4, { activityId: 2 }),
];

beforeAll(async () => {
  config = inject("apiConfig");
  admin = chClient(config);
  bundle = await bundleApi(config);
  user = bundle.clientOf(bundle.user, bundle.db);
  await insertLines(config, [start, ...others]);
  asUser = await explorerApp(config, { over: { ch: bundle.reader() } });
});

afterAll(async () => {
  await asUser?.close();
  await user?.close();
  await bundle?.drop();
  await admin?.close();
});

test("cmdview_ac_008: as the bundle's user the three routes answer, an event stored twice once", async () => {
  const table = `${config.API_CH_DB}.cges_events`;
  // No merge joins the copies while the test reads them.
  await admin.command({ query: `SYSTEM STOP MERGES ${table}` });
  try {
    await insertLines(config, [start]);
    const copies = `SELECT toUInt8(count()) AS n FROM ${table} WHERE event_id = '${start.eventId}'`;
    expect(await answer(admin, copies)).toBe('[{"n":2}]');
    const cited = { orgId: ORG, agentId: AGENT };
    const alertId = await alertCiting(config, {
      ...cited,
      sourceEvents: [start, ...others].map((r) => r.eventId),
      time: start.time,
    });
    const incidentId = await incidentOf(config, { ...cited, alertIds: [alertId] });
    const line: CommandLine = {
      agent_id: AGENT,
      event_id: start.eventId,
      event_time: start.time,
      state: "line",
      command_line: "probe.exe --as-the-user",
      redacted: true,
      possibly_truncated: false,
    };
    const { token } = await session(config, "analyst", ORG);
    for (const [url, body] of [
      [alertLines(alertId), { items: [line], more: false }],
      [incidentLines(incidentId), { items: [line], more: false }],
      [eventLine(start.eventId, { agent_id: AGENT, event_time: start.time }), line],
    ] as const) {
      const res = await read(asUser.app, token, url);
      expect(res.statusCode, `${url}: ${res.body}`).toBe(200);
      expect(res.json(), url).toEqual(body);
    }
  } finally {
    await admin.command({ query: `SYSTEM START MERGES ${table}` });
  }
});

test("cmdview_ac_008: the second view has the starts of processes alone", async () => {
  const ids = `SELECT DISTINCT toString(event_id) AS id FROM process_command_lines WHERE org_id = '${ORG}'`;
  expect(await answer(user, ids)).toBe(JSON.stringify([{ id: start.eventId }]));
  for (const column of ["class_uid", "activity_id", "image_file_name", "arrived_at"]) {
    expect(await answer(user, `SELECT ${column} FROM process_command_lines`), column).toBe(
      UNKNOWN_IDENTIFIER,
    );
  }
});

test("cmdview_ac_008: neither view has a process's user, the first has no line and no marker, and the table is refused", async () => {
  const lines = COLUMNS.slice(4);
  for (const [view, columns] of [
    ["process_command_lines", ["process_user_uid", "subject_user_sid"]],
    ["cges_events", ["process_user_uid", "subject_user_sid", ...lines]],
  ] as const) {
    for (const column of columns) {
      for (const query of [
        `SELECT ${column} FROM ${view}`,
        `SELECT event_id FROM ${view} WHERE toString(${column}) != ''`,
      ]) {
        expect(await answer(user, query), query).toBe(UNKNOWN_IDENTIFIER);
      }
    }
  }
  const table = `${config.API_CH_DB}.cges_events`;
  for (const what of [...lines, "process_user_uid", "event_id", "count()"]) {
    expect(await answer(user, `SELECT ${what} FROM ${table}`), what).toBe(ACCESS_DENIED);
  }
});

test("cmdview_ac_008: the second view's columns are §1's, each of the table's type, and the dev stack's view has the same", async () => {
  const typesIn = async (database: string, table: string) => {
    const rs = await admin.query({
      query: `SELECT name, type FROM system.columns
               WHERE database = {database:String} AND table = {table:String} ORDER BY position`,
      query_params: { database, table },
      format: "JSONEachRow",
    });
    return (await rs.json<{ name: string; type: string }>()).map((c) => [c.name, c.type] as const);
  };
  const table = new Map(await typesIn(config.API_CH_DB, "cges_events"));
  const expected = COLUMNS.map((name) => [name, table.get(name)]);
  // A type of its own would be a cast, which no index is read through.
  expect(await typesIn(bundle.db, "process_command_lines")).toEqual(expected);
  expect(await typesIn(config.API_CH_DB, "process_command_lines")).toEqual(expected);
  // Its user reads the two columns the view filters by besides.
  expect(bundle.columnsOf("cg_api_line_view").sort()).toEqual(
    [...COLUMNS, "class_uid", "activity_id"].sort(),
  );
});

test("cmdview_ac_008: no setting the user may send, wherever in the query, tells what a column outside the second view holds", async () => {
  const settings = await textSettings(admin);
  const known = settings.filter(({ name }) => CONDITION_SETTINGS.includes(name));
  expect(known).toHaveLength(2);
  const about = {
    column: "process_user_uid",
    orgId: ORG,
    tables: [
      `${config.API_CH_DB}.cges_events`,
      `${bundle.db}.process_command_lines`,
      "process_command_lines",
    ],
  };

  // The questions do ask: a user with rights on the table, on the same columns, is told.
  const onTable = bundle.clientOf(bundle.onTable.cg_api_line_view, config.API_CH_DB);
  try {
    const tells = await telling(onTable, known, { ...about, from: "cges_events" });
    for (const { name } of known) {
      const places = new Set(tells.filter((t) => t.name === name).map((t) => t.place));
      expect([...places].sort(), name).toEqual(Object.keys(PLACES).sort());
    }
  } finally {
    await onTable.close();
  }

  expect(await telling(user, settings, { ...about, from: "process_command_lines" })).toEqual([]);
}, 120_000);

test("cmdview_ac_008: nobody signs in as the view's user", async () => {
  const viewUser = bundle.named("cg_api_line_view");
  const rs = await admin.query({
    query: `SHOW CREATE USER ${viewUser}`,
    format: "TabSeparatedRaw",
  });
  expect((await rs.text()).trim()).toMatch(/ HOST NONE$/);
  const as = bundle.clientOf(viewUser, bundle.db);
  try {
    expect(await answer(as, "SELECT 1")).toBe(AUTHENTICATION_FAILED);
  } finally {
    await as.close();
  }
});
