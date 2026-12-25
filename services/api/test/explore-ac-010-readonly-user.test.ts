import { readFileSync, readdirSync } from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { type ClickHouseClient, ClickHouseLogLevel, createClient } from "@clickhouse/client";
import pg from "pg";
import { pino } from "pino";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { createClickHouseReader } from "../src/services.js";
import { ensureCatalogRule, insertDetectionAlert } from "./helpers/detection.js";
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
import { fullRow, seedMixedIncident } from "./helpers/mixed-classes.js";
import { ensureAgent } from "./helpers/read-schema.js";
import {
  KERNEL_TIME,
  type OrderObject,
  ordersOf,
  seedAgent,
  seedLaunch,
  signedIn,
  submit,
} from "./helpers/response.js";

// explore_ac_010 — SPEC-032 §Data contracts §7, as the suite creates it: a ClickHouse user with
// `readonly = 2`, `SELECT` on `cges_events` alone, a row policy that admits classes 1007, 4001 and
// 3002, and a settings profile that sets `max_execution_time` to 300 with a maximum of 300. As that
// user both routes answer 200 with the settings they send; a row of a fourth class is never
// returned; a query that sends `max_execution_time` above 300 is refused by ClickHouse. The
// user's names carry the run's suffix, and are dropped after.
//
// cmdline_ac_013 — SPEC-021 §Data contracts §7: the `SELECT` is the bundle's own, taken from its
// `10-users.sh`, on the columns the api's queries read, named one by one. As that user every query
// of the api succeeds, and a `SELECT` of a process's command line, of its user or of a marker is
// refused. The profile is the bundle's too, and no setting the user may send tells what one of
// those columns holds.

const SUFFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `explore-010-${SUFFIX}`;
const USER = `t_cg_api_${SUFFIX}`;
const PASSWORD = `pw-${globalThis.crypto.randomUUID()}`;
const PROFILE = `t_cg_api_limits_${SUFFIX}`;
const POLICY = `t_cg_api_event_classes_${SUFFIX}`;
const EVERY_ROW = `t_every_row_${SUFFIX}`;

const HERE = path.dirname(fileURLToPath(import.meta.url));

/** What `statement` finds in the bundle's 10-users.sh, its first group. */
function inBundle(statement: RegExp): string {
  const file = path.join(HERE, "../../../deploy/docker/clickhouse/initdb/10-users.sh");
  const found = statement.exec(readFileSync(file, "utf8"))?.[1];
  if (found === undefined) throw new Error(`not in the bundle's 10-users.sh: ${statement.source}`);
  return found;
}

/** What the bundle's grant to the api's user names after `SELECT`: its columns, in brackets. */
const bundleGrant = () => inBundle(/^GRANT SELECT([^;]*) ON cyberguard\.cges_events TO cg_api;$/m);

/** The settings of the bundle's profile for the api's user, with their limits. */
const bundleProfile = () =>
  inBundle(/^CREATE SETTINGS PROFILE IF NOT EXISTS cg_api_limits SETTINGS ([^;]*) TO cg_api;$/m);

/** SPEC-021 §Data contracts §7: the columns the api's user does not read. */
const EXCLUDED = [
  "process_command_line",
  "process_user_uid",
  "subject_user_sid",
  "process_cmd_line_redacted",
  "process_cmd_line_possibly_truncated",
  "process_kernel_record_unavailable",
];

/** The api's sources that read `cges_events`; the tests below run each one's queries. */
const READERS = [
  "detection/service.ts",
  "explore/query.ts",
  "read/queries.ts",
  "response/launch.ts",
];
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
    `CREATE SETTINGS PROFILE ${PROFILE} SETTINGS ${bundleProfile()}`,
    `CREATE USER ${USER} IDENTIFIED WITH plaintext_password BY '${PASSWORD}'
       DEFAULT DATABASE ${config.API_CH_DB} SETTINGS readonly = 2, PROFILE '${PROFILE}'`,
    `GRANT SELECT${bundleGrant()} ON ${config.API_CH_DB}.cges_events TO ${USER}`,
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

test("cmdline_ac_013: a SELECT of each excluded column is refused, in the answer or in a filter", async () => {
  const user = createClient({
    url: config.API_CH_URL,
    username: USER,
    password: PASSWORD,
    database: config.API_CH_DB,
  });
  try {
    for (const column of EXCLUDED) {
      for (const query of [
        `SELECT ${column} FROM cges_events`,
        `SELECT event_id FROM cges_events FINAL WHERE toString(${column}) != ''`,
      ]) {
        const refused = await user.query({ query, format: "JSONEachRow" }).then(
          () => null,
          (e: unknown) => e,
        );
        // ACCESS_DENIED, and not UNKNOWN_IDENTIFIER: the column exists.
        expect(refused, query).toMatchObject({ code: "497" });
      }
    }
  } finally {
    await user.close();
  }
});

// Some settings carry an expression that ClickHouse adds to a query after it has checked the
// query's own columns against the grant. One that names an excluded column makes the count depend on
// what the column holds, so each setting that takes a text is given such an expression, true and then
// false of the column: the two answers must be the same.
test("cmdline_ac_013: no setting the user may send tells what an excluded column holds", async () => {
  const user = createClient({
    url: config.API_CH_URL,
    username: USER,
    password: PASSWORD,
    database: config.API_CH_DB,
    // Most of these statements are refused: a line for each would say nothing.
    log: { level: ClickHouseLogLevel.OFF },
  });
  const answer = async (setting: string, mode: string): Promise<string> => {
    const query = `SELECT count() AS n FROM cges_events WHERE org_id = '${ORG}' SETTINGS ${mode}, ${setting}`;
    try {
      const rs = await user.query({ query, format: "JSONEachRow" });
      return JSON.stringify(await rs.json());
    } catch (e) {
      return String((e as { code?: unknown }).code);
    }
  };
  // As one server, and as each of two that share a query's rows out between them.
  const shared = "parallel_replicas_count = 2, max_parallel_replicas = 2";
  const modes = [0, 1].flatMap((analyzer) => [
    `allow_experimental_analyzer = ${analyzer}`,
    `allow_experimental_analyzer = ${analyzer}, ${shared}, parallel_replica_offset = 0`,
    `allow_experimental_analyzer = ${analyzer}, ${shared}, parallel_replica_offset = 1`,
  ]);
  try {
    const rs = await admin.query({
      query: "SELECT name, type FROM system.settings WHERE type = 'String' OR type LIKE '%Map%'",
      format: "JSONEachRow",
    });
    const settings = await rs.json<{ name: string; type: string }>();
    expect(settings.map((s) => s.name)).toContain("additional_table_filters");
    const tells: string[] = [];
    const probe = async ({ name, type }: { name: string; type: string }) => {
      for (const mode of modes) {
        const [held, other] = await Promise.all(
          ["", "x"].map((value) => {
            const expression = `process_command_line = \\'${value}\\'`;
            const text =
              type === "String"
                ? `'${expression}'`
                : `{'${config.API_CH_DB}.cges_events': '${expression}'}`;
            return answer(`${name} = ${text}`, mode);
          }),
        );
        if (held !== other) tells.push(`${name}, ${mode}: ${held} and ${other}`);
      }
    };
    for (let i = 0; i < settings.length; i += 8) {
      await Promise.all(settings.slice(i, i + 8).map(probe));
    }
    expect(tells).toEqual([]);
  } finally {
    await user.close();
  }
}, 60_000);

test("cmdline_ac_013: the explorer's query under each filter, in both orders, with a logon's user and without", async () => {
  const parent = globalThis.crypto.randomUUID();
  const child = globalThis.crypto.randomUUID();
  const org = `${ORG}-filters`;
  const at = (minutes: number) => chTime(isoAt(FROM, minutes * MINUTE));
  await insertEvents(config, [
    {
      eventId: parent,
      agentId: AGENT,
      orgId: org,
      time: at(1),
      classUid: 1007,
      processPid: 700,
      processUid: "uid-parent",
      imageFileName: "C:\\Probe\\parent.exe",
    },
    {
      eventId: child,
      agentId: AGENT,
      orgId: org,
      time: at(2),
      classUid: 1007,
      processPid: 701,
      processUid: "uid-child",
      imageFileName: "C:\\Probe\\child.exe",
      processParentPid: 700,
    },
    {
      eventId: globalThis.crypto.randomUUID(),
      agentId: AGENT,
      orgId: org,
      time: at(3),
      classUid: 4001,
      processPid: 700,
      processUid: "uid-parent",
      srcIp: "192.0.2.10",
      srcPort: 50000,
      dstIp: "198.51.100.7",
      dstPort: 443,
    },
    {
      eventId: globalThis.crypto.randomUUID(),
      agentId: AGENT,
      orgId: org,
      time: at(4),
      classUid: 3002,
      userUid: "S-1-5-21-9-9-9-1002",
      userName: "p.robe",
      userDomain: "LAB",
      logonTypeId: 3,
    },
  ]);
  const range = { from: FROM, to: TO };
  const { token: admin } = await session(config, "admin", org);
  const { token: viewer } = await session(config, "viewer", org);
  const filters: [filter: Record<string, string>, rows: number, admins: boolean][] = [
    [{ agent_id: AGENT }, 4, false],
    [{ class_uid: "1007" }, 2, false],
    [{ image: "child.exe" }, 1, false],
    [{ parent_image: "parent.exe" }, 1, false],
    [{ ip: "192.0.2.0/24" }, 1, false],
    [{ port: "443" }, 1, false],
    [{ process_uid: "uid-parent" }, 2, false],
    [{ logon_type_id: "3" }, 1, false],
    [{ user_uid: "s-1-5-21-9-9-9-1002" }, 1, false],
    // A viewer may not search by them (SPEC-032).
    [{ user_name: "P.ROBE" }, 1, true],
    [{ user_domain: "lab" }, 1, true],
  ];
  for (const [filter, rows, admins] of filters) {
    for (const token of admins ? [admin] : [admin, viewer]) {
      const res = await get(asUser.app, token, "/v1/events", { ...range, ...filter });
      expect(res.statusCode, `${JSON.stringify(filter)}: ${res.body}`).toBe(200);
      expect(idsOf(res.json()), JSON.stringify(filter)).toHaveLength(rows);
    }
  }
  // The timeline's order is the other one; its second page carries the cursor's filter.
  for (const token of [admin, viewer]) {
    const timeline = { ...range, agent_id: AGENT, limit: "2" };
    const first = await get(asUser.app, token, "/v1/events/timeline", timeline);
    expect(first.statusCode, first.body).toBe(200);
    expect(idsOf(first.json())).toEqual([parent, child]);
    const cursor = String((first.json() as { next_cursor: unknown }).next_cursor);
    const second = await get(asUser.app, token, "/v1/events/timeline", { ...timeline, cursor });
    expect(second.statusCode, second.body).toBe(200);
    expect(idsOf(second.json())).toHaveLength(2);
  }
});

test("cmdline_ac_013: the drill, an alert's logon name and a kill's read of the kernel's creation time", async () => {
  const org = `${ORG}-reads`;
  const incident = await seedMixedIncident(config, org);
  for (const role of ["admin", "viewer"] as const) {
    const { token } = await session(config, role, org);
    const drill = await asUser.app.inject({
      method: "GET",
      url: `/v1/incidents/${incident.incidentId}/events`,
      cookies: { cgsess: token },
    });
    expect(drill.statusCode, drill.body).toBe(200);
    const names = role === "viewer" ? { user_name: null, user_domain: null } : {};
    expect((drill.json() as { events: unknown[] }).events).toEqual(
      incident.expected.map((row) => fullRow(row.class_uid === 3002 ? { ...row, ...names } : row)),
    );
  }

  const agentId = globalThis.crypto.randomUUID();
  await ensureAgent(config, agentId, org);
  const ruleId = `rule.cmdline_013_${SUFFIX}`;
  await ensureCatalogRule(config, { ruleId, classUid: 3002 });
  const alertId = await insertDetectionAlert(config, {
    agentId,
    orgId: org,
    ruleId,
    sourceEvents: [incident.logonEventId],
  });
  const { token: analyst } = await session(config, "analyst", org);
  const alert = await asUser.app.inject({
    method: "GET",
    url: `/v1/alerts/${alertId}`,
    cookies: { cgsess: analyst },
  });
  expect(alert.statusCode, alert.body).toBe(200);
  expect(alert.json()).toMatchObject({ user_name: incident.userName });

  const pool = new pg.Pool({ connectionString: config.API_PG_URL });
  try {
    const target = await seedAgent(pool, { orgId: org, keyId: asUser.services.commandKey.id });
    const eventId = await seedLaunch(config, { orgId: org, agentId: target });
    const orderer = await signedIn(config, org);
    const kill = await submit(config, asUser.app, orderer, "kill", { event_id: eventId });
    expect(kill.statusCode, kill.body).toBe(201);
    expect((kill.json() as OrderObject).target).toMatchObject({ event_id: eventId });
    const [order] = await ordersOf(pool, target);
    expect(order?.command.params).toMatchObject({ created_time: KERNEL_TIME });
  } finally {
    await pool.end();
  }
});

// A reader the tests above do not run would fail in an installation alone, where the api's user
// has the bundle's grant: the dev stack's user reads every column.
test("cmdline_ac_013: the api's sources that read cges_events are those whose queries run here", () => {
  const src = path.join(HERE, "../src");
  const readers = readdirSync(src, { recursive: true, encoding: "utf8" })
    .filter((file) => file.endsWith(".ts"))
    .filter((file) => /\bFROM\s+cges_events\b/.test(readFileSync(path.join(src, file), "utf8")))
    .map((file) => file.replaceAll("\\", "/"));
  expect(readers.sort()).toEqual(READERS);
});
