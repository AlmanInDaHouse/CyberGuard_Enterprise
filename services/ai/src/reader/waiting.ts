import type pg from "pg";

/**
 * The ways a text stops waiting that ask nobody (SPEC-039 §Operational §2 and §6). Until when it is
 * kept then is the database's to write (`db/migrations/0002_retention.ts`).
 */

/** A pool or a client in a transaction. */
export type Queryable = Pick<pg.PoolClient, "query">;

/** The most texts that wait, over the whole installation (§Operational §2). */
export const MAX_WAITING = 20_000;

/**
 * How long ago the event of a text may have arrived for it to be asked (§Operational §1.7 and §2). By
 * its arrival and not by when the text was made: the first arrival, as far as it is known, which is by
 * the first copy of the batch or by the mark that the event has already.
 */
export const LONGEST_WAIT_HOURS = 24;

/** The reasons that end a text with no answer of anybody's. */
export type EndedReason = "waited_too_long" | "no_room" | "turned_off";

/** A text that stops waiting leaves its act free: the next event of the act is asked. */
const END = `UPDATE ai.texts
  SET state = 'not_rated', reason = $1, ended_at = $2, in_use = false
  WHERE state = 'waiting'`;

/**
 * The texts of every org that `which` tells, but for those that another transaction holds: their
 * answer is being written, or another look ends them. The next look takes what is left. A batch, and a
 * look that turns an org off, hold texts of their org until they end: one that waited here for them
 * while it held others would wait for a transaction that waits for it.
 */
const thatNobodyHolds = (which: string): string => `text_id = ANY (ARRAY(
    SELECT text_id FROM ai.texts WHERE state = 'waiting' AND ${which}
    FOR NO KEY UPDATE SKIP LOCKED))`;

/** What waited in an org when the function went off for it. The caller holds the org's cursor.
 *  Returns how many texts. */
export async function endTurnedOff(db: Queryable, orgId: string, now: Date): Promise<number> {
  const r = await db.query(`${END} AND org_id = $3`, ["turned_off", now, orgId]);
  return r.rowCount ?? 0;
}

/** The texts that have waited too long: those of every org, or of the one whose cursor the caller
 *  holds. */
export async function endOverdue(db: Queryable, now: Date, orgId?: string): Promise<number> {
  const overdue = "arrived_at <= $2::timestamptz - make_interval(hours => $3)";
  const values = ["waited_too_long", now, LONGEST_WAIT_HOURS];
  const r =
    orgId === undefined
      ? await db.query(`${END} AND ${thatNobodyHolds(overdue)}`, values)
      : await db.query(`${END} AND ${overdue} AND org_id = $4`, [...values, orgId]);
  return r.rowCount ?? 0;
}

/** The oldest of those that wait, past `max`. */
export async function endNoRoom(db: Queryable, now: Date, max = MAX_WAITING): Promise<number> {
  const past = `text_id IN (
      SELECT text_id FROM ai.texts WHERE state = 'waiting'
      ORDER BY arrived_at DESC, text_id DESC OFFSET $3)`;
  const r = await db.query(`${END} AND ${thatNobodyHolds(past)}`, ["no_room", now, max]);
  return r.rowCount ?? 0;
}
