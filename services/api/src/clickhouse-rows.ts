import type { ResultSet } from "@clickhouse/client";

// Debt #193. ClickHouse 24.8 answers an exception raised after a response's first rows (a
// query cancelled, a limit, memory) inside the body of its 200, after those rows, and
// @clickhouse/client 1.19.0 detects such an exception only by the tag ClickHouse 25.11 writes,
// so a JSONEachRow read gets it as its last row. ingest's src/clickhouse-rows.ts is this
// module's twin, for detection's reads.

/**
 * The setting each JSONEachRow read sends, so that ClickHouse writes that exception as the
 * row `{"exception": "<its text>"}` whatever the server's profile sets.
 */
export const EXCEPTION_AS_ROW = { http_write_exception_in_output_format: 1 } as const;

/**
 * What a read that names `FINAL` sends. In the bundle the api reads a view of `cges_events`
 * (SPEC-021 §Data contracts §7), and ClickHouse ignores the keyword on a view without an error, so
 * that an event delivered twice would come back twice; the setting reaches the table under it.
 */
export const FINAL_EXCEPTION_AS_ROW = { ...EXCEPTION_AS_ROW, final: 1 } as const;

/** A read ClickHouse ended with an exception after its first rows: its code and name, never its text. */
export class ClickHouseResultError extends Error {
  readonly code: string | null;
  readonly type: string | null;

  constructor(code: string | null, type: string | null) {
    super(
      `ClickHouse ended the result with an exception after its first rows (code ${code ?? "unknown"}, ${type ?? "unknown"})`,
    );
    this.name = "ClickHouseResultError";
    this.code = code;
    this.type = type;
  }
}

/** The exception's text, when `row` is ClickHouse's: an object whose one member is `exception`. */
function exceptionText(row: unknown): string | null {
  if (typeof row !== "object" || row === null) return null;
  const keys = Object.keys(row);
  if (keys.length !== 1 || keys[0] !== "exception") return null;
  const text = (row as { exception: unknown }).exception;
  return typeof text === "string" ? text : null;
}

/**
 * The rows of a JSONEachRow result. A result that holds ClickHouse's exception fails, with
 * its code and name, and none of its rows is returned. No read selects a column named
 * `exception`, so no stored row has that shape.
 */
export async function clickHouseRows<T>(rs: ResultSet<"JSONEachRow">): Promise<T[]> {
  const rows = await rs.json<T>();
  for (const row of rows) {
    const text = exceptionText(row);
    if (text === null) continue;
    throw new ClickHouseResultError(
      /^Code: (\d+)\./.exec(text)?.[1] ?? null,
      /\(([A-Z][A-Z0-9_]*)\) \(version /.exec(text)?.[1] ?? null,
    );
  }
  return rows;
}
