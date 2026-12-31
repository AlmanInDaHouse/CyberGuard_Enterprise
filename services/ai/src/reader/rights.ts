/**
 * What the reader's two accounts must be able to do (SPEC-039 §Data contracts §3), looked at when it
 * starts. An upgrade whose step was left out, or run after the migrations, leaves one out for good
 * (triage_ac_019), so the reader ends and names it and does not try again.
 */
import type { ClickHouseClient } from "@clickhouse/client";
import type pg from "pg";

/** A right that no later try will find. Its message is the program's last line. */
export class MissingRightError extends Error {
  constructor(what: string) {
    super(what);
    this.name = "MissingRightError";
  }
}

const READS = ["switches", "prices", "copy_requests", "installation"];
const WRITES = [
  "functions",
  "cursors",
  "texts",
  "maps",
  "event_marks",
  "acts",
  "usage",
  "notices",
  "copies",
  "daily_checks",
];
const AGENTS_COLUMNS = ["agent_id", "hostname"];

/** The account itself is refused, or the database is not there: a later try gets the same. */
const PG_REFUSED: Record<string, string> = {
  "28P01": "PostgreSQL refused the account of AI_PG_URL",
  "28000": "PostgreSQL refused the account of AI_PG_URL",
  "42501": "PostgreSQL refused the account of AI_PG_URL a right it needs to connect",
  "3D000": "the database of AI_PG_URL does not exist",
};

const codeOf = (err: unknown): string => String((err as { code?: unknown } | null)?.code ?? "");

/** Throws a MissingRightError that names the first right `cg_ai` lacks; any other error is
 *  PostgreSQL's not answering. */
export async function checkPostgres(pool: pg.Pool): Promise<void> {
  const wanted = [
    ...READS.map((table) => ({ table, rights: ["SELECT"] })),
    ...WRITES.map((table) => ({ table, rights: ["SELECT", "INSERT", "UPDATE"] })),
  ].flatMap(({ table, rights }) => rights.map((right) => ({ table, right })));
  try {
    const schemas = await pool.query<{ name: string; usable: boolean }>(
      `SELECT n.name, coalesce(has_schema_privilege(s.oid, 'USAGE'), false) AS usable
       FROM unnest(ARRAY['ai', 'ingest']) AS n (name)
       LEFT JOIN pg_namespace s ON s.nspname = n.name`,
    );
    const shut = schemas.rows.find((s) => !s.usable);
    if (shut) throw new MissingRightError(lacks("USAGE", `the schema ${shut.name}`));
    const tables = await pool.query<{ name: string; privilege: string }>(
      `SELECT w.name, w.privilege
       FROM unnest($1::text[], $2::text[]) WITH ORDINALITY AS w (name, privilege, place)
       LEFT JOIN pg_class c ON c.relname = w.name AND c.relnamespace = 'ai'::regnamespace
       WHERE NOT coalesce(has_table_privilege(c.oid, w.privilege), false)
       ORDER BY w.place LIMIT 1`,
      [wanted.map((w) => w.table), wanted.map((w) => w.right)],
    );
    const table = tables.rows[0];
    if (table) throw new MissingRightError(lacks(table.privilege, `ai.${table.name}`));
    const columns = await pool.query<{ name: string }>(
      `SELECT w.name FROM unnest($1::text[]) WITH ORDINALITY AS w (name, place)
       LEFT JOIN pg_attribute a
         ON a.attname = w.name
        AND a.attrelid = (SELECT c.oid FROM pg_class c
                          WHERE c.relname = 'agents' AND c.relnamespace = 'ingest'::regnamespace)
       WHERE NOT coalesce(has_column_privilege(a.attrelid, a.attnum, 'SELECT'), false)
       ORDER BY w.place LIMIT 1`,
      [AGENTS_COLUMNS],
    );
    const column = columns.rows[0];
    if (column) throw new MissingRightError(lacks(`SELECT (${column.name})`, "ingest.agents"));
  } catch (err) {
    const refused = PG_REFUSED[codeOf(err)];
    if (refused) throw new MissingRightError(`${refused} (${codeOf(err)})`);
    throw err;
  }
}

const lacks = (right: string, on: string): string =>
  `the account of AI_PG_URL lacks ${right} on ${on}`;

/** ClickHouse's codes for a refusal: no such user or password, no right, no such view or database. */
const CH_REFUSED = new Set(["516", "497", "60", "81"]);
/** And for a name that the view does not have. */
const CH_NO_COLUMN = "47";

/** Asks for every column that the view has, and by its name for the one that a view of before
 *  SPEC-042 lacks: without it the reader would not know a Linux event from one of Windows. */
export async function checkClickHouse(ch: ClickHouseClient): Promise<void> {
  try {
    const result = await ch.query({ query: "SELECT *, platform FROM cges_events LIMIT 0" });
    await result.text();
  } catch (err) {
    const code = codeOf(err);
    if (code === CH_NO_COLUMN) {
      throw new MissingRightError(
        `the view cges_events of AI_CH_DB lacks the column platform (${code}): the upgrade's step that adds it was not run`,
      );
    }
    if (!CH_REFUSED.has(code)) throw err;
    throw new MissingRightError(
      `the account of AI_CH_USER lacks SELECT on the view cges_events of AI_CH_DB (${code})`,
    );
  }
}
