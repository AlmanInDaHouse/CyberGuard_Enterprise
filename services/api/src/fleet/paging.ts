import type { RequestContext } from "../auth/service.js";
import { BadRequestError } from "../errors.js";

/**
 * SPEC-026 §Data contracts §3 — the agents' and the tokens' lists: a page of `limit` (default
 * 50, at most 200) after an opaque `cursor`, keyset over the order the route names, answered as
 * `{ items, next_cursor }` (SPEC-009 NFR-009-001). The cursor holds the last row's time as a
 * count of microseconds since 1970, which Postgres's time keeps exactly, and its id. A cursor the
 * api did not issue, or a filter or cursor given twice, is a 400 before any store is read; a
 * `limit` that is not a positive number, or is given twice, reads as the default, as the other
 * lists read it.
 */

const MAX_LIMIT = 200;
const DEFAULT_LIMIT = 50;
export const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MICROS = /^[0-9]{1,17}$/;

/** The page's size: `limit` when it is a positive number, at most 200; else 50. */
export function clampLimit(raw: unknown): number {
  const n = Number(raw);
  return Number.isFinite(n) && n > 0 ? Math.min(Math.floor(n), MAX_LIMIT) : DEFAULT_LIMIT;
}

export function encodeCursor(t: string, id: string): string {
  return Buffer.from(JSON.stringify({ t, id })).toString("base64url");
}

/** A list's cursor, `{ t, id }`: a count of microseconds since 1970 and a UUID, else 400. */
export function decodeCursor(raw: unknown): { t: string; id: string } {
  if (typeof raw !== "string") throw new BadRequestError("malformed cursor");
  let value: unknown;
  try {
    value = JSON.parse(Buffer.from(raw, "base64url").toString());
  } catch {
    throw new BadRequestError("cursor does not decode");
  }
  const { t, id } = (value ?? {}) as { t?: unknown; id?: unknown };
  if (typeof t !== "string" || !MICROS.test(t) || typeof id !== "string" || !UUID.test(id)) {
    throw new BadRequestError("malformed cursor");
  }
  return { t, id: id.toLowerCase() };
}

/** A query parameter given once, or undefined; one given twice is a 400. */
export function single(raw: unknown): string | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw !== "string") throw new BadRequestError("malformed query");
  return raw;
}

/** The keyset condition of a page after `cur`, in descending order of `(timeColumn, idColumn)`,
 *  its two parameters numbered `$n` and `$n+1`. */
export function before(timeColumn: string, idColumn: string, n: number): string {
  return `(${timeColumn}, ${idColumn}) <
            (timestamptz 'epoch' + $${n}::bigint * interval '1 microsecond', $${n + 1}::uuid)`;
}

export function sessionOf(ctx: RequestContext) {
  if (!ctx.session) throw new Error("unreachable: requireSession populates the session");
  return ctx.session;
}

export const iso = (d: Date | null): string | null => (d === null ? null : d.toISOString());
