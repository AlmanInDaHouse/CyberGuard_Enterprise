import { createHash } from "node:crypto";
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
import { insertCgesEvent } from "./helpers/events-schema.js";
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
import { ensureAgent, insertIncidentRow } from "./helpers/read-schema.js";
import {
  KERNEL_TIME,
  type OrderObject,
  ordersOf,
  seedAgent,
  seedLaunch,
  signedIn,
  submit,
} from "./helpers/response.js";

// explore_ac_010 — SPEC-032 §Data contracts §7, as SPEC-021's Amendment 2026-12-25 amends it: the
// api's ClickHouse user, with `readonly = 2` and a settings profile that sets `max_execution_time`
// to 300 with a maximum of 300, reads a view of `cges_events` alone, whose rows are of classes
// 1007, 4001 and 3002. As that user both routes answer 200 with the settings they send; a row of a
// fourth class is never returned; a query that sends `max_execution_time` above 300 is refused by
// ClickHouse.
//
// cmdline_ac_013 — SPEC-021 §Data contracts §7: the statements are the bundle's own, taken from its
// `10-users.sh` with names of this run's, and the database is the one its compose gives the api. As
// that user every query of the api succeeds, an event delivered twice comes back once, a `SELECT`
// of a process's command line, of its user or of a marker is refused, as is any of the table, and no
// setting the user may send, wherever in the query, tells what one of those columns holds. All of it
// is dropped after.

const SUFFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `explore-010-${SUFFIX}`;
const PASSWORD = `pw-${globalThis.crypto.randomUUID()}`;

const HERE = path.dirname(fileURLToPath(import.meta.url));

/** What `pattern` finds in the bundle's `file`, its first group. */
function inBundle(file: string, pattern: RegExp): string {
  const text = readFileSync(path.join(HERE, "../../../deploy/docker", file), "utf8");
  const found = pattern.exec(text.replaceAll("\r", ""))?.[1];
  if (found === undefined) throw new Error(`not in the bundle's ${file}: ${pattern.source}`);
  return found;
}

/** `text` with this run's name for each user, profile, policy and database of the bundle's, but
 *  the database of the suite's own table. */
const named = (text: string) =>
  text.replace(/\b(?:cg_[a-z_]+|cyberguard_api)\b/g, (name) => `t_${name}_${SUFFIX}`);

const USER = named("cg_api");
/** A user with the api's columns on the table itself, and no profile. */
const ON_TABLE = named("cg_api_on_table");

/** The columns the bundle names, in brackets. */
const bundleColumns = () =>
  inBundle(
    "clickhouse/initdb/10-users.sh",
    /^GRANT SELECT(\([^)]*\)) ON cyberguard\.cges_events TO cg_api_view;$/m,
  );

/** The statements of the bundle's `10-users.sh` but those of ingest's user, as this run's. */
function bundleStatements(config: Config): string[] {
  const hash = createHash("sha256").update(PASSWORD).digest("hex");
  return inBundle("clickhouse/initdb/10-users.sh", /<<SQL\n([\s\S]*?;)\nSQL\n/)
    .split(/;(?:\n|$)/)
    .filter((s) => s !== "" && !/^CREATE USER IF NOT EXISTS cg_ingest |\bTO cg_ingest$/.test(s))
    .map((s) =>
      named(
        s
          .replace(/\bcyberguard\b/g, config.API_CH_DB)
          .replace("TO cg_ingest, cg_admin", `TO ${config.API_CH_USER}`),
      ).replace("$api_hash", hash),
    );
}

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
/** The database the bundle's compose gives the api, as this run's. */
let apiDb: string;
let admin: ClickHouseClient;
let user: ClickHouseClient;
let asUser: ExplorerApp;

/** A client of `username`, with this run's password, on `database`. */
const clientOf = (username: string, database: string) =>
  createClient({
    url: config.API_CH_URL,
    username,
    password: PASSWORD,
    database,
    max_open_connections: 16,
    // Most of what the tests send is refused: a line for each would say nothing.
    log: { level: ClickHouseLogLevel.OFF },
  });

/** What ClickHouse answers `query`: its rows, or its error's code. */
async function answer(ch: ClickHouseClient, query: string): Promise<string> {
  try {
    const rs = await ch.query({ query, format: "JSONEachRow" });
    return JSON.stringify(await rs.json());
  } catch (e) {
    const { code } = e as { code?: unknown };
    // A connection's failure is no answer.
    if (typeof code !== "string" || !/^\d+$/.test(code)) throw e;
    return code;
  }
}
const ACCESS_DENIED = "497";
const UNKNOWN_IDENTIFIER = "47";

beforeAll(async () => {
  config = inject("apiConfig");
  apiDb = named(inBundle("docker-compose.yml", /^ +API_CH_DB: (\S+)$/m));
  admin = chClient(config);
  for (const query of [
    ...bundleStatements(config),
    `CREATE USER ${ON_TABLE} IDENTIFIED WITH plaintext_password BY '${PASSWORD}' SETTINGS readonly = 2`,
    `GRANT SELECT${bundleColumns()} ON ${config.API_CH_DB}.cges_events TO ${ON_TABLE}`,
  ]) {
    await admin.command({ query });
  }
  user = clientOf(USER, apiDb);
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
  asUser = await explorerApp(config, { over: { ch: reader() } });
});

/** The api's own reader, as the bundle's user. */
const reader = () =>
  createClickHouseReader(
    { ...config, API_CH_USER: USER, API_CH_PASSWORD: PASSWORD, API_CH_DB: apiDb },
    pino({ level: "silent" }),
  );

afterAll(async () => {
  await asUser?.close();
  await user?.close();
  const table = `${config.API_CH_DB}.cges_events`;
  for (const query of [
    `DROP DATABASE IF EXISTS ${named("cyberguard_api")}`,
    `DROP ROW POLICY IF EXISTS ${named("cg_api_event_classes")}, ${named("cg_every_row")} ON ${table}`,
    `DROP USER IF EXISTS ${USER}, ${named("cg_api_view")}, ${ON_TABLE}`,
    `DROP SETTINGS PROFILE IF EXISTS ${named("cg_api_limits")}, ${named("cg_api_view_limits")}`,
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

test("as the readonly user, the explorer's bound on the rows read reaches the table", async () => {
  const lowered = await explorerApp(config, {
    over: { ch: reader() },
    limits: { maxRowsToRead: 1 },
  });
  try {
    const { token } = await session(config, "analyst", ORG);
    const res = await get(lowered.app, token, "/v1/events", { from: FROM, to: TO });
    expect(res.statusCode, res.body).toBe(422);
    expect(res.json()).toEqual({ error: "too_many_rows" });
  } finally {
    await lowered.close();
  }
});

test("the user reads the three classes alone, and its profile caps the time at 300", async () => {
  const classes = "SELECT class_uid FROM cges_events WHERE org_id =";
  expect(await answer(user, `${classes} '${ORG}' ORDER BY class_uid`)).toBe(
    JSON.stringify([1007, 3002, 4001].map((class_uid) => ({ class_uid }))),
  );
  const rs = await user.query({
    query: "SELECT getSetting('max_execution_time') AS v",
    format: "JSONEachRow",
  });
  expect((await rs.json<{ v: unknown }>()).map((r) => Number(r.v))).toEqual([300]);
  expect(await answer(user, "SELECT 1 SETTINGS max_execution_time = 301")).toBe("452");
});

test("cmdline_ac_013: no excluded column is in what the user reads, and it reads nothing of the table", async () => {
  const text = async (query: string) =>
    (await (await admin.query({ query, format: "TabSeparatedRaw" })).text()).trim();
  expect(await text(`SHOW GRANTS FOR ${USER}`)).toBe(
    `GRANT SELECT ON ${apiDb}.cges_events TO ${USER}`,
  );
  expect(await text(`SHOW CREATE USER ${named("cg_api_view")}`)).toMatch(/ HOST NONE$/);
  for (const column of EXCLUDED) {
    for (const query of [
      `SELECT ${column} FROM cges_events`,
      `SELECT event_id FROM cges_events FINAL WHERE toString(${column}) != ''`,
    ]) {
      expect([ACCESS_DENIED, UNKNOWN_IDENTIFIER], query).toContain(await answer(user, query));
    }
  }
  const table = `${config.API_CH_DB}.cges_events`;
  for (const query of [
    ...[...EXCLUDED, "event_id", "count()", "1"].map((what) => `SELECT ${what} FROM ${table}`),
    `SELECT event_id FROM ${apiDb}.cges_events WHERE event_id IN (SELECT event_id FROM ${table})`,
    `SELECT event_id FROM merge('${config.API_CH_DB}', '^cges_events$')`,
  ]) {
    expect(await answer(user, query), query).toBe(ACCESS_DENIED);
  }
});

test("cmdline_ac_013: what the user reads is a view with the columns named, each of the table's type", async () => {
  const typesIn = async (database: string) => {
    const rs = await admin.query({
      query: `SELECT name, type FROM system.columns
               WHERE database = {database:String} AND table = 'cges_events'`,
      query_params: { database },
      format: "JSONEachRow",
    });
    return new Map(
      (await rs.json<{ name: string; type: string }>()).map(({ name, type }) => [name, type]),
    );
  };
  const table = await typesIn(config.API_CH_DB);
  for (const column of EXCLUDED) expect(table.has(column), column).toBe(true);
  const columns = bundleColumns()
    .slice(1, -1)
    .split(",")
    .map((column) => column.trim());
  // A type of its own would be a cast, which no index is read through.
  expect([...(await typesIn(apiDb))]).toEqual(columns.map((name) => [name, table.get(name)]));
});

// Some settings carry an expression that ClickHouse adds to a query after it has checked the
// query's own columns against the grant, and one written in a subquery is not checked against the
// user's profile either. One that names an excluded column makes the count depend on what the column
// holds, so each setting that takes a text is given such an expression, true and then false of the
// column, in every place a query takes settings: the two answers must be the same.
const COUNT = `SELECT count() AS n FROM cges_events WHERE org_id = '${ORG}'`;
const PLACES: Record<string, (settings: string) => string> = {
  "the query": (s) => `${COUNT} SETTINGS ${s}`,
  "a FROM": (s) => `SELECT * FROM (${COUNT} SETTINGS ${s})`,
  "a scalar": (s) => `SELECT (${COUNT} SETTINGS ${s})`,
  "a WITH": (s) => `WITH x AS (${COUNT} SETTINGS ${s}) SELECT * FROM x`,
  "a UNION's first": (s) => `SELECT sum(n) FROM (${COUNT} SETTINGS ${s} UNION ALL ${COUNT})`,
  "an IN": (s) => `SELECT 0 IN (${COUNT} SETTINGS ${s})`,
  "a view()": (s) => `SELECT * FROM view(${COUNT} SETTINGS ${s})`,
  "an EXISTS": (s) =>
    `SELECT EXISTS(SELECT 1 FROM cges_events WHERE org_id = '${ORG}' SETTINGS ${s})`,
  "a JOIN": (s) =>
    `SELECT a.n FROM (SELECT 1 AS one) AS o CROSS JOIN (${COUNT} SETTINGS ${s}) AS a`,
  "a FROM, the analyzer's default above": (s) =>
    `SELECT * FROM (${COUNT} SETTINGS ${s}) SETTINGS allow_experimental_analyzer = DEFAULT`,
  "a FROM, the old analyzer above": (s) =>
    `SELECT * FROM (${COUNT} SETTINGS ${s}) SETTINGS allow_experimental_analyzer = 0`,
  "a FROM, with the filters' default": (s) =>
    `SELECT * FROM (${COUNT} SETTINGS ${s}, additional_table_filters = DEFAULT)`,
};
/** With each analyzer, as one server and as one of two that share a query's rows between them. */
const MODES = [1, 0].flatMap((analyzer) => [
  `allow_experimental_analyzer = ${analyzer}`,
  `allow_experimental_analyzer = ${analyzer}, parallel_replicas_count = 2, max_parallel_replicas = 2, parallel_replica_offset = 1`,
]);

interface TextSetting {
  name: string;
  type: string;
}

/** Every place in which one of `settings` tells `ch`'s user what `process_command_line` holds. */
async function telling(ch: ClickHouseClient, settings: TextSetting[]) {
  const questions = settings.flatMap(({ name, type }) =>
    MODES.flatMap((mode) =>
      Object.entries(PLACES).flatMap(([place, query]) =>
        (type === "String"
          ? [""]
          : [`${config.API_CH_DB}.cges_events`, `${apiDb}.cges_events`, "cges_events"]
        ).map((table) => ({ name, place, mode, table, query })),
      ),
    ),
  );
  const tells: { name: string; place: string; how: string }[] = [];
  const ask = async ({ name, place, mode, table, query }: (typeof questions)[number]) => {
    const [held, other] = await Promise.all(
      ["", "x"].map((value) => {
        const expression = `'process_command_line = \\'${value}\\''`;
        const text = table === "" ? expression : `{'${table}': ${expression}}`;
        return answer(ch, query(`${mode}, ${name} = ${text}`));
      }),
    );
    if (held !== other) tells.push({ name, place, how: `${mode} ${table}: ${held} and ${other}` });
  };
  for (let i = 0; i < questions.length; i += 64) {
    await Promise.all(questions.slice(i, i + 64).map(ask));
  }
  return tells;
}

test("cmdline_ac_013: no setting the user may send, wherever in the query, tells what an excluded column holds", async () => {
  const rs = await admin.query({
    query: "SELECT name, type FROM system.settings WHERE type = 'String' OR type LIKE '%Map%'",
    format: "JSONEachRow",
  });
  const settings = await rs.json<TextSetting>();
  const known = settings.filter(({ name }) =>
    ["additional_table_filters", "parallel_replicas_custom_key"].includes(name),
  );
  expect(known).toHaveLength(2);

  // The questions do ask: a user with rights on the table, on the same columns, is told.
  const onTable = clientOf(ON_TABLE, config.API_CH_DB);
  try {
    const tells = await telling(onTable, known);
    for (const { name } of known) {
      const places = new Set(tells.filter((t) => t.name === name).map((t) => t.place));
      expect([...places].sort(), name).toEqual(Object.keys(PLACES).sort());
    }
  } finally {
    await onTable.close();
  }

  expect(await telling(user, settings)).toEqual([]);
}, 120_000);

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

// ClickHouse ignores the keyword `FINAL` on a view, without an error: the api's reads by id would
// answer an event that was delivered twice as two, and refuse to kill its process.
test("cmdline_ac_013: an event delivered twice comes back once from the drill, the alert's logon name and the kill's read", async () => {
  const org = `${ORG}-twice`;
  const table = `${config.API_CH_DB}.cges_events`;
  const pool = new pg.Pool({ connectionString: config.API_PG_URL });
  // No merge joins the copies while the test reads them.
  await admin.command({ query: `SYSTEM STOP MERGES ${table}` });
  try {
    const agentId = await seedAgent(pool, { orgId: org, keyId: asUser.services.commandKey.id });
    const launch = await seedLaunch(config, { orgId: org, agentId });
    await seedLaunch(config, { orgId: org, agentId, eventId: launch });
    // The copy that arrived last is the event, whichever of the two was inserted first.
    const logons = [globalThis.crypto.randomUUID(), globalThis.crypto.randomUUID()];
    const copies = [
      { user_name: "earlier", arrived_at: "2026-12-25 10:00:01.000" },
      { user_name: "later", arrived_at: "2026-12-25 10:00:02.000" },
    ];
    for (const [i, eventId] of logons.entries()) {
      for (const columns of i === 0 ? copies : copies.toReversed()) {
        await insertCgesEvent(config, {
          agentId,
          orgId: org,
          eventId,
          time: `2026-12-25 10:00:0${i + 1}.000000000`,
          classUid: 3002,
          columns,
        });
      }
    }
    expect(
      await answer(admin, `SELECT toUInt8(count()) AS n FROM ${table} WHERE org_id = '${org}'`),
    ).toBe('[{"n":6}]');

    const ruleId = `rule.cmdline_013_twice_${SUFFIX}`;
    await ensureCatalogRule(config, { ruleId, classUid: 3002 });
    const alerts: string[] = [];
    for (const logon of logons) {
      alerts.push(
        await insertDetectionAlert(config, {
          agentId,
          orgId: org,
          ruleId,
          sourceEvents: [logon, launch],
        }),
      );
    }
    const incidentId = globalThis.crypto.randomUUID();
    await insertIncidentRow(config, { incidentId, agentId, orgId: org, alertIds: alerts });

    const { token } = await session(config, "analyst", org);
    const read = async (url: string) => {
      const res = await asUser.app.inject({ method: "GET", url, cookies: { cgsess: token } });
      expect(res.statusCode, `${url}: ${res.body}`).toBe(200);
      return res.json();
    };
    const drill = (await read(`/v1/incidents/${incidentId}/events`)) as {
      events: { event_id: string; user_name: string | null }[];
    };
    expect(drill.events.map((e) => [e.event_id, e.user_name])).toEqual([
      [launch, null],
      [logons[0], "later"],
      [logons[1], "later"],
    ]);
    for (const id of alerts) {
      expect(await read(`/v1/alerts/${id}`)).toMatchObject({ user_name: "later" });
    }
    const orderer = await signedIn(config, org);
    const kill = await submit(config, asUser.app, orderer, "kill", { event_id: launch });
    expect(kill.statusCode, kill.body).toBe(201);
  } finally {
    await admin.command({ query: `SYSTEM START MERGES ${table}` });
    await pool.end();
  }
});

/** The api's sources and their text. */
const sources = () => {
  const src = path.join(HERE, "../src");
  return readdirSync(src, { recursive: true, encoding: "utf8" })
    .filter((file) => file.endsWith(".ts"))
    .map((file) => ({
      file: file.replaceAll("\\", "/"),
      text: readFileSync(path.join(src, file), "utf8"),
    }));
};

// A reader the tests above do not run would fail in an installation alone, where the api's user
// reads the bundle's view: the dev stack's user reads the table.
test("cmdline_ac_013: the api's sources that read cges_events are those whose queries run here", () => {
  const readers = sources().filter(({ text }) => /\bFROM\s+cges_events\b/.test(text));
  expect(readers.map(({ file }) => file).sort()).toEqual(READERS);
  for (const { file, text } of readers) {
    const finals = text.match(/\bFROM\s+cges_events\s+FINAL\b/g)?.length ?? 0;
    const settings = text.match(/clickhouse_settings: FINAL_EXCEPTION_AS_ROW\b/g)?.length ?? 0;
    expect(settings, `${file}: each FINAL read sends the setting too`).toBe(finals);
  }
});
