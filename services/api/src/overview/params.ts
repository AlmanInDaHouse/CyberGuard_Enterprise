import { BadRequestError } from "../errors.js";
import { clampLimit, decodeCursor } from "../fleet/paging.js";

/**
 * SPEC-033 §Data contracts §3 — the overview routes' parameters, checked before any store is
 * read: a malformed one is a BadRequestError (400), a repeated one malformed too. The bounds are
 * constants of the code (§Operational §5).
 */

/** The longest period, both days included. */
export const MAX_PERIOD_DAYS = 366;
/** The period without dates: the days that end on the current UTC date of the api's clock. */
export const DEFAULT_PERIOD_DAYS = 30;
/** The silence threshold's bounds and default: thirty heartbeats at the agent's default interval
 *  of 30 seconds. */
export const MIN_STALE_MINUTES = 2;
export const MAX_STALE_MINUTES = 10_080;
export const DEFAULT_STALE_MINUTES = 15;

const DAY_MS = 86_400_000;
const DATE = /^([0-9]{4})-([0-9]{2})-([0-9]{2})$/;
/** The first and last dates of a period: the day after the last is a date of four digits. */
const FIRST_DAY = Date.UTC(1970, 0, 1);
const LAST_DAY = Date.UTC(9999, 11, 30);
/** A timestamp as `toISOString()` writes it for a year from 1 to 9999. */
const TIME = /^(?!0000)[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}[.][0-9]{3}Z$/;
const STALE = /^[0-9]{1,5}$/;

/** The statuses of an execution (SPEC-022 §Data contracts §2). */
export const EXECUTION_STATUSES = ["running", "completed", "failed"] as const;
/** A playbook's id (SPEC-022 §Data contracts §1). */
export const PLAYBOOK_ID = /^pb_[a-z0-9_]{1,60}$/;

/** A period of UTC days: from `from` at 00:00 UTC to the day after `to` at 00:00 UTC, that
 *  instant excluded. */
export interface Period {
  from: string;
  to: string;
  days: number;
  /** The period's first instant and the instant after it, as `timestamptz` text. */
  start: string;
  end: string;
}

/** A parameter given once, or undefined; one given twice is a 400. */
function once(query: Record<string, unknown>, name: string): string | undefined {
  const raw = query[name];
  if (raw === undefined) return undefined;
  if (typeof raw !== "string") throw new BadRequestError(`repeated ${name}`);
  return raw;
}

/** A calendar date `YYYY-MM-DD` from 1970-01-01 to 9999-12-30, as its UTC midnight in ms. */
function calendarDate(raw: string, name: string): number {
  const m = DATE.exec(raw);
  if (!m) throw new BadRequestError(`malformed ${name}`);
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  const ms = Date.UTC(y, mo - 1, d);
  const back = new Date(ms);
  if (
    back.getUTCFullYear() !== y ||
    back.getUTCMonth() !== mo - 1 ||
    back.getUTCDate() !== d ||
    ms < FIRST_DAY ||
    ms > LAST_DAY
  ) {
    throw new BadRequestError(`malformed ${name}`);
  }
  return ms;
}

const dateOf = (ms: number): string => new Date(ms).toISOString().slice(0, 10);

function periodOf(fromMs: number, toMs: number): Period {
  return {
    from: dateOf(fromMs),
    to: dateOf(toMs),
    days: (toMs - fromMs) / DAY_MS + 1,
    start: new Date(fromMs).toISOString(),
    end: new Date(toMs + DAY_MS).toISOString(),
  };
}

/** `from` and `to`: both or neither, `from` not after `to`, at most 366 days. Neither: the 30
 *  days that end on the current UTC date of `now`. */
export function parsePeriod(query: Record<string, unknown>, now: Date = new Date()): Period {
  const from = once(query, "from");
  const to = once(query, "to");
  if (from === undefined && to === undefined) {
    const today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
    return periodOf(today - (DEFAULT_PERIOD_DAYS - 1) * DAY_MS, today);
  }
  if (from === undefined || to === undefined) throw new BadRequestError("from and to go together");
  const fromMs = calendarDate(from, "from");
  const toMs = calendarDate(to, "to");
  if (fromMs > toMs) throw new BadRequestError("from after to");
  if ((toMs - fromMs) / DAY_MS + 1 > MAX_PERIOD_DAYS) throw new BadRequestError("period too long");
  return periodOf(fromMs, toMs);
}

/** `stale_minutes`: an integer from 2 to 10080, 15 when absent. */
export function parseStaleMinutes(query: Record<string, unknown>): number {
  const raw = once(query, "stale_minutes");
  if (raw === undefined) return DEFAULT_STALE_MINUTES;
  const n = Number(raw);
  if (!STALE.test(raw) || n < MIN_STALE_MINUTES || n > MAX_STALE_MINUTES) {
    throw new BadRequestError("malformed stale_minutes");
  }
  return n;
}

/** A timestamp as `toISOString()` writes it, of a real instant. */
function instant(raw: string | undefined, name: string): string | undefined {
  if (raw === undefined) return undefined;
  const time = new Date(raw);
  if (!TIME.test(raw) || Number.isNaN(time.getTime()) || time.toISOString() !== raw) {
    throw new BadRequestError(`malformed ${name}`);
  }
  return raw;
}

/** The executions list's filters and page (§Data contracts §3). */
export interface ExecutionsQuery {
  status?: (typeof EXECUTION_STATUSES)[number];
  playbookId?: string;
  since?: string;
  until?: string;
  limit: number;
  cursor: { t: string; id: string } | null;
}

export function parseExecutionsQuery(query: Record<string, unknown>): ExecutionsQuery {
  const status = once(query, "status");
  if (status !== undefined && !(EXECUTION_STATUSES as readonly string[]).includes(status)) {
    throw new BadRequestError("malformed status");
  }
  const playbookId = once(query, "playbook_id");
  if (playbookId !== undefined && !PLAYBOOK_ID.test(playbookId)) {
    throw new BadRequestError("malformed playbook_id");
  }
  const since = instant(once(query, "since"), "since");
  const until = instant(once(query, "until"), "until");
  const limit = clampLimit(once(query, "limit"));
  const rawCursor = once(query, "cursor");
  return {
    status: status as ExecutionsQuery["status"],
    playbookId,
    since,
    until,
    limit,
    cursor: rawCursor === undefined ? null : decodeCursor(rawCursor),
  };
}
