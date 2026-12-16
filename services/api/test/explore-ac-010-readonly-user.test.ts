import { type ClickHouseClient, createClient } from "@clickhouse/client";
import { pino } from "pino";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { createClickHouseReader } from "../src/services.js";
import {
  type ExplorerApp,
  HOUR,
  MINUTE,
  chClient,
  chTime,
  eventRowsOf,
  explorerApp,
  get,
  idsOf,
  insertEvents,
  isoAt,
  queryLogOf,
  session,
} from "./helpers/explorer.js";

// explore_ac_010 — SPEC-032 §Data contracts §7, as the suite creates it: a ClickHouse user with
// `readonly = 2`, `SELECT` on `cges_events` alone, a row policy that admits classes 1007, 4001 and
// 3002, and a settings profile that sets `max_execution_time` to 300 with a maximum of 300. As that
// user both routes answer 200 with the settings they send; a row of a fourth class is never
// returned; a query that sends `max_execution_time` above 300 is refused by ClickHouse. The
// user's names carry the run's suffix, and are dropped after.

const SUFFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `explore-010-${SUFFIX}`;
const USER = `t_cg_api_${SUFFIX}`;
const PASSWORD = `pw-${globalThis.crypto.randomUUID()}`;
const PROFILE = `t_cg_api_limits_${SUFFIX}`;
const POLICY = `t_cg_api_event_classes_${SUFFIX}`;
const EVERY_ROW = `t_every_row_${SUFFIX}`;
const FROM = "2026-11-03T10:00:00.000Z";
const TO = isoAt(FROM, HOUR);
const AGENT = globalThis.crypto.randomUUID();
const BY_CLASS = {
  1007: globalThis.crypto.randomUUID(),
  4001: globalThis.crypto.randomUUID(),
  3002: globalThis.crypto.randomUUID(),
  5001: globalThis.crypto.randomUUID(),
};

let config: Config;
let admin: ClickHouseClient;
let asUser: ExplorerApp;

beforeAll(async () => {
  config = inject("apiConfig");
  admin = chClient(config);
  for (const query of [
    `CREATE SETTINGS PROFILE ${PROFILE} SETTINGS max_execution_time = 300 MAX 300`,
    `CREATE USER ${USER} IDENTIFIED WITH plaintext_password BY '${PASSWORD}'
       DEFAULT DATABASE ${config.API_CH_DB} SETTINGS readonly = 2, PROFILE '${PROFILE}'`,
    `GRANT SELECT ON ${config.API_CH_DB}.cges_events TO ${USER}`,
    `CREATE ROW POLICY ${POLICY} ON ${config.API_CH_DB}.cges_events FOR SELECT
       USING class_uid IN (1007, 4001, 3002) TO ${USER}`,
    // The suite's own user keeps every row while the policy exists, as the bundle's do.
    `CREATE ROW POLICY ${EVERY_ROW} ON ${config.API_CH_DB}.cges_events FOR SELECT USING 1
       TO ${config.API_CH_USER}`,
  ]) {
    await admin.command({ query });
  }
  await insertEvents(
    config,
    Object.entries(BY_CLASS).map(([classUid, eventId], i) => ({
      eventId,
      agentId: AGENT,
      orgId: ORG,
      time: chTime(isoAt(FROM, (i + 1) * MINUTE)),
      classUid: Number(classUid),
      processUid: "uid-all",
      userUid: "S-1-5-21-9-9-9-1001",
    })),
  );
  asUser = await explorerApp(config, {
    over: {
      ch: createClickHouseReader(
        { ...config, API_CH_USER: USER, API_CH_PASSWORD: PASSWORD },
        pino({ level: "silent" }),
      ),
    },
  });
});

afterAll(async () => {
  await asUser?.close();
  for (const query of [
    `DROP ROW POLICY IF EXISTS ${POLICY} ON ${config.API_CH_DB}.cges_events`,
    `DROP ROW POLICY IF EXISTS ${EVERY_ROW} ON ${config.API_CH_DB}.cges_events`,
    `DROP USER IF EXISTS ${USER}`,
    `DROP SETTINGS PROFILE IF EXISTS ${PROFILE}`,
  ]) {
    await admin?.command({ query });
  }
  await admin?.close();
});

test("as the readonly user, both routes answer 200 with the settings they send, and no fourth class", async () => {
  for (const [path, params] of [
    ["/v1/events", { from: FROM, to: TO }],
    ["/v1/events", { from: FROM, to: TO, parent_image: "x", user_uid: "s-1-5-21-9-9-9-1001" }],
    ["/v1/events/timeline", { from: FROM, to: TO, agent_id: AGENT }],
  ] as const) {
    const { token, userId } = await session(config, "admin", ORG);
    const res = await get(asUser.app, token, path, params);
    expect(res.statusCode, path).toBe(200);
    expect(idsOf(res.json())).not.toContain(BY_CLASS[5001]);
    const [row] = await eventRowsOf(config, userId);
    const finished = (await queryLogOf(config, String(row?.correlation_id))).filter(
      (r) => r.type === "QueryFinish",
    );
    expect(finished, path).toHaveLength(1);
    expect(finished[0]?.settings).toMatchObject({
      max_execution_time: "15",
      max_rows_to_read: "200000000",
    });
  }
  const { token } = await session(config, "analyst", ORG);
  const all = await get(asUser.app, token, "/v1/events", { from: FROM, to: TO });
  expect(idsOf(all.json()).sort()).toEqual([BY_CLASS[1007], BY_CLASS[4001], BY_CLASS[3002]].sort());
});

test("the user's row policy admits the three classes alone, and its profile caps the time at 300", async () => {
  const user = createClient({
    url: config.API_CH_URL,
    username: USER,
    password: PASSWORD,
    database: config.API_CH_DB,
  });
  try {
    const rs = await user.query({
      query: "SELECT class_uid FROM cges_events WHERE org_id = {org:String} ORDER BY class_uid",
      query_params: { org: ORG },
      format: "JSONEachRow",
    });
    expect((await rs.json<{ class_uid: number }>()).map((r) => r.class_uid)).toEqual([
      1007, 3002, 4001,
    ]);
    const setting = await user.query({
      query: "SELECT getSetting('max_execution_time') AS v",
      format: "JSONEachRow",
    });
    expect((await setting.json<{ v: unknown }>()).map((r) => Number(r.v))).toEqual([300]);
    const over = await user
      .query({
        query: "SELECT 1",
        format: "JSONEachRow",
        clickhouse_settings: { max_execution_time: 301 },
      })
      .then(
        () => null,
        (e: unknown) => e,
      );
    expect(over).toMatchObject({ code: "452" });
  } finally {
    await user.close();
  }
});
