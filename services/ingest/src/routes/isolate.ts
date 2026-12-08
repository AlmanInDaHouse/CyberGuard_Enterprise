/**
 * SPEC-017 Amendment 2026-12-08 (second): the elements ClickHouse refuses, isolated by halves
 * and kept apart, so that one element cannot stop its agent's delivery.
 */

/** ClickHouse's errors about its own state (item 1): retried, never isolated. */
export const STATE_CODES: ReadonlySet<string> = new Set(["159", "202", "241", "242", "243", "252"]);

/** ClickHouse's errors about the data it was given (item 3). */
export const DATA_CODES: ReadonlySet<string> = new Set([
  "6",
  "25",
  "26",
  "27",
  "38",
  "41",
  "53",
  "70",
  "72",
  "117",
  "131",
  "321",
  "376",
  "469",
]);

/** The inserts into `cges_events` one POST may make (item 2). */
export const MAX_INSERTS = 128;

/** A ClickHouse error's number, as `@clickhouse/client` gives it: a string of digits. */
function codeOf(e: unknown): string | null {
  const code = (e as { code?: unknown } | null | undefined)?.code;
  if (typeof code === "string") return code;
  if (typeof code === "number") return String(code);
  return null;
}

export function isStateError(e: unknown): boolean {
  const code = codeOf(e);
  return code !== null && STATE_CODES.has(code);
}

export function isDataError(e: unknown): boolean {
  const code = codeOf(e);
  return code !== null && DATA_CODES.has(code);
}

/** A row whose insert alone failed, with that failure. */
export interface Refused<T> {
  row: T;
  error: unknown;
}

/**
 * How a POST's inserts end: every row stored or to be kept apart; ClickHouse unavailable
 * (a lost connection or its own state: `503`); or failed (`500`).
 */
export type Isolation<T> =
  | { kind: "settled"; keptApart: Refused<T>[] }
  | { kind: "unavailable"; error: unknown }
  | { kind: "failed"; error: unknown };

class Stop {
  constructor(readonly end: Isolation<never>) {}
}

/**
 * Insert `blocks` in order. A block whose insert fails, other than as `isUnavailable` or with
 * a state error, is inserted again as two halves, its first ⌈n/2⌉ rows then the rest, and a
 * half that fails is split the same way down to one row (item 2). The isolation fails when
 * both halves of a split fail with errors outside `DATA_CODES`, or when the POST would make
 * more than `MAX_INSERTS` inserts. A row whose insert alone failed is kept apart when its
 * error is a data error or when an insert of the POST stored rows by the end (item 3).
 */
export async function insertIsolating<T>(
  blocks: T[][],
  insert: (rows: T[]) => Promise<void>,
  isUnavailable: (e: unknown) => boolean,
): Promise<Isolation<T>> {
  let made = 0;
  let stored = false;
  let last: unknown = null;
  const alone: Refused<T>[] = [];

  /** One insert: `undefined` when stored, else its error. */
  const attempt = async (rows: T[]): Promise<unknown> => {
    if (made >= MAX_INSERTS) {
      throw new Stop({ kind: "failed", error: last });
    }
    made += 1;
    try {
      await insert(rows);
      stored = true;
      return undefined;
    } catch (e) {
      const error = e ?? new Error("insert failed");
      if (isUnavailable(error) || isStateError(error)) {
        throw new Stop({ kind: "unavailable", error });
      }
      last = error;
      return error;
    }
  };

  const settle = async (rows: T[], error: unknown): Promise<void> => {
    if (rows.length === 1) {
      alone.push({ row: rows[0] as T, error });
      return;
    }
    const half = Math.ceil(rows.length / 2);
    const first = rows.slice(0, half);
    const second = rows.slice(half);
    const a = await attempt(first);
    const b = await attempt(second);
    if (a !== undefined && b !== undefined && !isDataError(a) && !isDataError(b)) {
      throw new Stop({ kind: "failed", error: b });
    }
    if (a !== undefined) await settle(first, a);
    if (b !== undefined) await settle(second, b);
  };

  try {
    for (const block of blocks) {
      const error = await attempt(block);
      if (error !== undefined) await settle(block, error);
    }
  } catch (e) {
    if (e instanceof Stop) return e.end;
    throw e;
  }
  const unexplained = alone.find((r) => !isDataError(r.error));
  if (unexplained !== undefined && !stored) {
    return { kind: "failed", error: unexplained.error };
  }
  return { kind: "settled", keptApart: alone };
}
