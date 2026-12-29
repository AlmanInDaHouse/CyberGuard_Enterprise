import pg from "pg";
import { expect } from "vitest";
import type { Config } from "../../src/config.js";

/**
 * The tables of the shared Postgres one of whose rows holds `text`: every column, whatever its
 * type, is read as the row's text, where a `bytea` prints as hexadecimal.
 */
export async function tablesHolding(config: Config, text: string): Promise<string[]> {
  const pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
  try {
    const tables = await pool.query<{ name: string }>(
      `SELECT format('%I.%I', schemaname, tablename) AS name FROM pg_tables
        WHERE schemaname NOT IN ('pg_catalog', 'information_schema') ORDER BY 1`,
    );
    expect(tables.rows.length).toBeGreaterThan(10);
    const found: string[] = [];
    for (const { name } of tables.rows) {
      const r = await pool.query<{ n: string }>(
        `SELECT count(*) AS n FROM ${name} AS t
          WHERE strpos(t::text, $1) > 0 OR strpos(t::text, $2) > 0`,
        [text, Buffer.from(text, "utf8").toString("hex")],
      );
      if (Number(r.rows[0]?.n) > 0) found.push(name);
    }
    return found;
  } finally {
    await pool.end();
  }
}
