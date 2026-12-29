import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { type ClickHouseClient, ClickHouseLogLevel, createClient } from "@clickhouse/client";
import { pino } from "pino";
import type { Config } from "../../src/config.js";
import { createClickHouseReader } from "../../src/services.js";
import { chClient } from "./explorer.js";

/**
 * The api's ClickHouse user as the bundle makes it (SPEC-021 §Data contracts §7, SPEC-032 §Data
 * contracts §7, SPEC-041 §Data contracts §1): the statements are those of its `10-users.sh`, run in
 * the suite's ClickHouse with names of the run's own, and the database is the one its compose gives
 * the api. What a test asks of that user it asks of what an installation has.
 */

const HERE = path.dirname(fileURLToPath(import.meta.url));

/** What `pattern` finds in the bundle's `file`, its first group. */
export function inBundle(file: string, pattern: RegExp): string {
  const text = readFileSync(path.join(HERE, "../../../../deploy/docker", file), "utf8");
  const found = pattern.exec(text.replaceAll("\r", ""))?.[1];
  if (found === undefined) throw new Error(`not in the bundle's ${file}: ${pattern.source}`);
  return found;
}

/** The columns, in brackets, that the bundle grants on the table to `viewUser`, a view's user. */
const grantedTo = (viewUser: string) =>
  inBundle(
    "clickhouse/initdb/10-users.sh",
    new RegExp(`^GRANT SELECT(\\([^)]*\\)) ON cyberguard\\.cges_events TO ${viewUser};$`, "m"),
  );

/** The names of a column list in brackets. */
export const columnNames = (list: string): string[] =>
  list
    .slice(1, -1)
    .split(",")
    .map((column) => column.trim());

export interface BundleApi {
  /** `text` with this run's name for each user, profile, policy and database of the bundle's. */
  named(text: string): string;
  /** The api's user, and the database its compose gives it, as this run's. */
  user: string;
  db: string;
  /** A user with a view's columns on the table itself, and no profile: what asks of the view asks
   *  of it too, to show that the question does ask. */
  onTable: Record<"cg_api_view" | "cg_api_line_view", string>;
  /** The columns the bundle grants a view's user. */
  columnsOf(viewUser: "cg_api_view" | "cg_api_line_view"): string[];
  /** A client of `username`, with this run's password, on `database`. */
  clientOf(username: string, database: string): ClickHouseClient;
  /** The api's own reader, as the bundle's user. */
  reader(): ClickHouseClient;
  drop(): Promise<void>;
}

/** Make them, as `admin`, which reads every row of the table from then on by the bundle's policy. */
export async function bundleApi(config: Config): Promise<BundleApi> {
  const suffix = globalThis.crypto.randomUUID().slice(0, 8);
  const password = `pw-${globalThis.crypto.randomUUID()}`;
  const named = (text: string) =>
    text.replace(/\b(?:cg_[a-z_]+|cyberguard_api)\b/g, (name) => `t_${name}_${suffix}`);
  const table = `${config.API_CH_DB}.cges_events`;
  const db = named(inBundle("docker-compose.yml", /^ +API_CH_DB: (\S+)$/m));
  const user = named("cg_api");
  const onTable = {
    cg_api_view: named("cg_api_on_table"),
    cg_api_line_view: named("cg_api_line_on_table"),
  };

  const statements = apiStatements().map((s) =>
    named(
      s
        .replace(/\bcyberguard\b/g, config.API_CH_DB)
        .replace("TO cg_ingest, cg_admin", `TO ${config.API_CH_USER}`),
    ).replace("$api_hash", createHash("sha256").update(password).digest("hex")),
  );
  const admin = chClient(config);
  const command = async (queries: string[]) => {
    for (const query of queries) await admin.command({ query });
  };
  const drop = async () => {
    try {
      // What the statements made, by their names: a kind the list below lacks would be left behind.
      const made = (kind: string) =>
        statements.flatMap(
          (s) => new RegExp(`^CREATE ${kind} IF NOT EXISTS (\\w+)`).exec(s)?.[1] ?? [],
        );
      await command([
        ...made("DATABASE").map((name) => `DROP DATABASE IF EXISTS ${name}`),
        ...made("ROW POLICY").map((name) => `DROP ROW POLICY IF EXISTS ${name} ON ${table}`),
        ...[...made("USER"), ...Object.values(onTable)].map((n) => `DROP USER IF EXISTS ${n}`),
        ...made("SETTINGS PROFILE").map((name) => `DROP SETTINGS PROFILE IF EXISTS ${name}`),
      ]);
    } finally {
      await admin.close();
    }
  };
  try {
    await command(statements);
    for (const [viewUser, name] of Object.entries(onTable)) {
      await command([
        `CREATE USER ${name} IDENTIFIED WITH plaintext_password BY '${password}' SETTINGS readonly = 2`,
        `GRANT SELECT${grantedTo(viewUser)} ON ${table} TO ${name}`,
      ]);
    }
  } catch (err) {
    await drop();
    throw err;
  }

  return {
    named,
    user,
    db,
    onTable,
    columnsOf: (viewUser) => columnNames(grantedTo(viewUser)),
    clientOf: (username, database) =>
      createClient({
        url: config.API_CH_URL,
        username,
        password,
        database,
        max_open_connections: 16,
        // Most of what the tests send is refused: a line for each would say nothing.
        log: { level: ClickHouseLogLevel.OFF },
      }),
    reader: () =>
      createClickHouseReader(
        { ...config, API_CH_USER: user, API_CH_PASSWORD: password, API_CH_DB: db },
        pino({ level: "silent" }),
      ),
    drop,
  };
}

/** The statements of the bundle's `10-users.sh` but those of ingest's user and of the AI's. */
function apiStatements(): string[] {
  const text = readFileSync(
    path.join(HERE, "../../../../deploy/docker/clickhouse/initdb/10-users.sh"),
    "utf8",
  ).replaceAll("\r", "");
  return [...text.matchAll(/<<SQL\n([\s\S]*?;)\nSQL\n/g)]
    .flatMap((block) => String(block[1]).split(/;(?:\n|$)/))
    .filter(
      (s) =>
        s !== "" &&
        !/^CREATE USER IF NOT EXISTS cg_ingest |\bTO cg_ingest$/.test(s) &&
        !/\bcg_ai|\bcyberguard_ai\b/.test(s),
    );
}

/** What ClickHouse answers `query`: its rows, or its error's code. */
export async function answer(ch: ClickHouseClient, query: string): Promise<string> {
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
export const ACCESS_DENIED = "497";
export const UNKNOWN_IDENTIFIER = "47";

// Some settings carry an expression that ClickHouse adds to a query after it has checked the
// query's own columns against the grant, and one written in a subquery is not checked against the
// user's profile either. One that names an excluded column makes the count depend on what the column
// holds, so each setting that takes a text is given such an expression, true and then false of the
// column, in every place a query takes settings: the two answers must be the same.
export const PLACES: Record<string, (count: string, settings: string) => string> = {
  "the query": (count, s) => `${count} SETTINGS ${s}`,
  "a FROM": (count, s) => `SELECT * FROM (${count} SETTINGS ${s})`,
  "a scalar": (count, s) => `SELECT (${count} SETTINGS ${s})`,
  "a WITH": (count, s) => `WITH x AS (${count} SETTINGS ${s}) SELECT * FROM x`,
  "a UNION's first": (count, s) => `SELECT sum(n) FROM (${count} SETTINGS ${s} UNION ALL ${count})`,
  "an IN": (count, s) => `SELECT 0 IN (${count} SETTINGS ${s})`,
  "a view()": (count, s) => `SELECT * FROM view(${count} SETTINGS ${s})`,
  "an EXISTS": (count, s) => `SELECT EXISTS(${count.replace("count() AS n", "1")} SETTINGS ${s})`,
  "a JOIN": (count, s) =>
    `SELECT a.n FROM (SELECT 1 AS one) AS o CROSS JOIN (${count} SETTINGS ${s}) AS a`,
  "a FROM, the analyzer's default above": (count, s) =>
    `SELECT * FROM (${count} SETTINGS ${s}) SETTINGS allow_experimental_analyzer = DEFAULT`,
  "a FROM, the old analyzer above": (count, s) =>
    `SELECT * FROM (${count} SETTINGS ${s}) SETTINGS allow_experimental_analyzer = 0`,
  "a FROM, with the filters' default": (count, s) =>
    `SELECT * FROM (${count} SETTINGS ${s}, additional_table_filters = DEFAULT)`,
};
/** With each analyzer, as one server and as one of two that share a query's rows between them. */
const MODES = [1, 0].flatMap((analyzer) => [
  `allow_experimental_analyzer = ${analyzer}`,
  `allow_experimental_analyzer = ${analyzer}, parallel_replicas_count = 2, max_parallel_replicas = 2, parallel_replica_offset = 1`,
]);

export interface TextSetting {
  name: string;
  type: string;
}

/** Every setting that takes a text. */
export async function textSettings(admin: ClickHouseClient): Promise<TextSetting[]> {
  const rs = await admin.query({
    query: "SELECT name, type FROM system.settings WHERE type = 'String' OR type LIKE '%Map%'",
    format: "JSONEachRow",
  });
  return rs.json<TextSetting>();
}

/** The two whose text ClickHouse adds to a query as a condition. */
export const CONDITION_SETTINGS = ["additional_table_filters", "parallel_replicas_custom_key"];

/**
 * Every place in which one of `settings` tells `ch`'s user what `column`, a String empty in every
 * row of `orgId`'s, holds, to a query of `from`. `tables` are the names a filter may give the table.
 */
export async function telling(
  ch: ClickHouseClient,
  settings: TextSetting[],
  about: { column: string; from: string; orgId: string; tables: string[] },
) {
  const count = `SELECT count() AS n FROM ${about.from} WHERE org_id = '${about.orgId}'`;
  const questions = settings.flatMap(({ name, type }) =>
    MODES.flatMap((mode) =>
      Object.entries(PLACES).flatMap(([place, query]) =>
        (type === "String" ? [""] : about.tables).map((table) => ({
          name,
          place,
          mode,
          table,
          query,
        })),
      ),
    ),
  );
  const tells: { name: string; place: string; how: string }[] = [];
  const ask = async ({ name, place, mode, table, query }: (typeof questions)[number]) => {
    const [held, other] = await Promise.all(
      ["", "x"].map((value) => {
        const expression = `'${about.column} = \\'${value}\\''`;
        const text = table === "" ? expression : `{'${table}': ${expression}}`;
        return answer(ch, query(count, `${mode}, ${name} = ${text}`));
      }),
    );
    if (held !== other) tells.push({ name, place, how: `${mode} ${table}: ${held} and ${other}` });
  };
  for (let i = 0; i < questions.length; i += 64) {
    await Promise.all(questions.slice(i, i + 64).map(ask));
  }
  return tells;
}
