import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { type ClickHouseClient, ClickHouseLogLevel, createClient } from "@clickhouse/client";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { MINUTE, chClient, chTime, insertEvents, isoAt } from "./helpers/explorer.js";

// triage_ac_004's ClickHouse part — SPEC-039 §Data contracts §3, ADR-0015's Amendment 2026-12-26:
// `cg_ai`, with `readonly = 2` and 60 seconds for a query, reads the view's columns and its three
// classes, and is refused the table, an INSERT and a query that asks for 61 seconds.
//
// The statements are the bundle's own, taken from its `10-users.sh` with names of this run's, as
// explore-ac-010-readonly-user.test.ts takes the api's. All of it is dropped after.

const SUFFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `triage-004-${SUFFIX}`;
const PASSWORD = `pw-${globalThis.crypto.randomUUID()}`;
const REPO = join(dirname(fileURLToPath(import.meta.url)), "../../..");
const FROM = "2026-12-27T10:00:00.000Z";
const CLASSES = [1007, 4001, 3002, 5001];

const ACCESS_DENIED = "497";
const READONLY = "164";
const UNKNOWN_IDENTIFIER = "47";
const SETTING_CONSTRAINT_VIOLATION = "452";

const read = (file: string) => readFileSync(join(REPO, file), "utf8").replaceAll("\r", "");

/** `text` with this run's name for each user, profile, policy and database of the AI's. */
const named = (text: string) =>
  text.replace(/\b(?:cg_ai[a-z_]*|cyberguard_ai)\b/g, (name) => `t_${name}_${SUFFIX}`);
const AI_DB = named("cyberguard_ai");

/** The columns §Data contracts §3 lists, and SPEC-042's `platform` (its §Data contracts §6). Written here:
 *  no workflow runs on a change to a SPEC alone. */
const COLUMNS = [
  "org_id",
  "agent_id",
  "event_id",
  "class_uid",
  "activity_id",
  "time",
  "arrived_at",
  "process_pid",
  "process_uid",
  "process_name",
  "image_file_name",
  "process_parent_pid",
  "process_command_line",
  "process_user_uid",
  "process_cmd_line_redacted",
  "process_cmd_line_possibly_truncated",
  "process_kernel_record_unavailable",
  "src_ip",
  "src_port",
  "dst_ip",
  "dst_port",
  "net_protocol",
  "net_direction",
  "user_uid",
  "user_name",
  "user_domain",
  "logon_type_id",
  "status_id",
  "status_code",
  "status_detail",
  "auth_protocol",
  "src_hostname",
  "platform",
];

/** The statements of the bundle's `10-users.sh` for the AI, as this run's. */
function bundleStatements(config: Config): string[] {
  const hash = createHash("sha256").update(PASSWORD).digest("hex");
  const blocks = [
    ...read("deploy/docker/clickhouse/initdb/10-users.sh").matchAll(/<<SQL\n([\s\S]*?;)\nSQL\n/g),
  ].map((m) => String(m[1]));
  const statements = blocks
    .flatMap((block) => block.split(/;(?:\n|$)/))
    .filter((s) => /\bcg_ai|\bcyberguard_ai\b/.test(s));
  if (statements.length === 0) throw new Error("the bundle makes no account for the AI");
  return statements.map((s) =>
    named(s.replace(/\bcyberguard\b/g, config.API_CH_DB)).replace("$ai_hash", hash),
  );
}

let config: Config;
let table: string;
let admin: ClickHouseClient;
let user: ClickHouseClient;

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

beforeAll(async () => {
  config = inject("apiConfig");
  table = `${config.API_CH_DB}.cges_events`;
  admin = chClient(config);
  for (const query of [
    // The suite's own user reads the table by a policy, as the bundle's administrator does: a
    // table with one shows no row to a user that has none. First, so that no other test meets that.
    `CREATE ROW POLICY ${named("cg_ai_test_rows")} ON ${table} FOR SELECT USING 1 TO ${config.API_CH_USER}`,
    ...bundleStatements(config),
  ]) {
    await admin.command({ query });
  }
  user = createClient({
    url: config.API_CH_URL,
    username: named("cg_ai"),
    password: PASSWORD,
    database: AI_DB,
    log: { level: ClickHouseLogLevel.OFF },
  });
  await insertEvents(
    config,
    CLASSES.map((classUid, i) => ({
      eventId: globalThis.crypto.randomUUID(),
      agentId: globalThis.crypto.randomUUID(),
      orgId: ORG,
      time: chTime(isoAt(FROM, i * MINUTE)),
      classUid,
      processUid: "uid-all",
      userUid: "S-1-5-21-9-9-9-1001",
    })),
  );
});

afterAll(async () => {
  await user?.close();
  for (const query of [
    `DROP DATABASE IF EXISTS ${AI_DB}`,
    `DROP ROW POLICY IF EXISTS ${named("cg_ai_event_classes")}, ${named("cg_ai_test_rows")} ON ${table}`,
    `DROP USER IF EXISTS ${named("cg_ai")}, ${named("cg_ai_view")}`,
    `DROP SETTINGS PROFILE IF EXISTS ${named("cg_ai_limits")}, ${named("cg_ai_view_limits")}`,
  ]) {
    await admin?.command({ query });
  }
  await admin?.close();
});

test("triage_ac_004: cg_ai reads every column of its view, and the three classes alone", async () => {
  expect(COLUMNS).toHaveLength(33);
  expect(
    await answer(
      user,
      `SELECT class_uid FROM cges_events WHERE org_id = '${ORG}' ORDER BY class_uid`,
    ),
  ).toBe(JSON.stringify([1007, 3002, 4001].map((class_uid) => ({ class_uid }))));
  const rs = await user.query({
    query: `SELECT ${COLUMNS.join(", ")} FROM cges_events WHERE org_id = '${ORG}' SETTINGS final = 1`,
    format: "JSONEachRow",
  });
  const rows = await rs.json<Record<string, unknown>>();
  expect(rows).toHaveLength(3);
  for (const row of rows) expect(Object.keys(row)).toEqual(COLUMNS);
});

test("triage_ac_004: the view has §3's columns and no other, each of the table's type", async () => {
  const typesIn = async (database: string) => {
    const rs = await admin.query({
      query: `SELECT name, type FROM system.columns
               WHERE database = {database:String} AND table = 'cges_events'`,
      query_params: { database },
      format: "JSONEachRow",
    });
    return (await rs.json<{ name: string; type: string }>()).map((c) => [c.name, c.type] as const);
  };
  const types = new Map(await typesIn(config.API_CH_DB));
  // A type of its own would be a cast, which no index is read through.
  expect(await typesIn(AI_DB)).toEqual(COLUMNS.map((name) => [name, types.get(name)]));
  // One that the table has and the view leaves out.
  expect(types.has("elevated_token")).toBe(true);
  expect(await answer(user, "SELECT elevated_token FROM cges_events")).toBe(UNKNOWN_IDENTIFIER);
});

test("triage_ac_004: cg_ai is refused the table, any other, and an INSERT", async () => {
  const text = async (query: string) =>
    (await (await admin.query({ query, format: "TabSeparatedRaw" })).text()).trim();
  expect(await text(`SHOW GRANTS FOR ${named("cg_ai")}`)).toBe(
    `GRANT SELECT ON ${AI_DB}.cges_events TO ${named("cg_ai")}`,
  );
  expect(await text(`SHOW CREATE USER ${named("cg_ai_view")}`)).toMatch(/ HOST NONE$/);
  for (const from of [
    table,
    `${config.API_CH_DB}.heartbeats`,
    "system.query_log",
    `merge('${config.API_CH_DB}', '^cges_events$')`,
  ]) {
    expect(await answer(user, `SELECT count() FROM ${from}`), from).toBe(ACCESS_DENIED);
  }
  for (const into of ["cges_events", table]) {
    const refused = await user
      .command({ query: `INSERT INTO ${into} (org_id) VALUES ('${ORG}')` })
      .then(
        () => "inserted",
        (e: unknown) => (e as { code?: string }).code,
      );
    expect([ACCESS_DENIED, READONLY], into).toContain(refused);
  }
});

test("triage_ac_004: a query has 60 seconds, and one that asks for 61 is refused", async () => {
  expect(await answer(user, "SELECT toUInt8(getSetting('max_execution_time')) AS s")).toBe(
    '[{"s":60}]',
  );
  expect(await answer(user, "SELECT 1 AS one SETTINGS max_execution_time = 60")).toBe(
    '[{"one":1}]',
  );
  expect(await answer(user, "SELECT 1 AS one SETTINGS max_execution_time = 61")).toBe(
    SETTING_CONSTRAINT_VIOLATION,
  );
});

// ClickHouse adds these two settings' text to a query as a condition, without checking its columns
// against the grant (explore-ac-010 asks with every such setting, in every place, of the api's
// view, which is made by the same statements).
test("triage_ac_004: no condition that a setting adds tells what a column outside the view holds", async () => {
  const count = `SELECT toUInt8(count()) AS n FROM cges_events WHERE org_id = '${ORG}'`;
  const settings: Record<string, (condition: string) => string> = {
    additional_table_filters: (c) => `additional_table_filters = {'${table}': ${c}}`,
    parallel_replicas_custom_key: (c) =>
      `parallel_replicas_custom_key = ${c}, parallel_replicas_count = 2, parallel_replica_offset = 1, max_parallel_replicas = 2`,
  };
  for (const [name, setting] of Object.entries(settings)) {
    for (const place of [
      (s: string) => `${count} SETTINGS ${s}`,
      (s: string) => `SELECT * FROM (${count} SETTINGS ${s})`,
    ]) {
      const [held, other] = await Promise.all(
        ["", "x"].map((value) =>
          answer(user, place(setting(`'subject_user_sid = \\'${value}\\''`))),
        ),
      );
      expect(held, name).toBe(other);
    }
  }
});
