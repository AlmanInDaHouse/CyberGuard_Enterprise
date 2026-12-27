import type pg from "pg";
import type { SenderConfig } from "../link/index.js";
import { inTransaction } from "./pool.js";
import { type Queryable, endTurnedOff } from "./waiting.js";

/**
 * Whether the function is on for each org, and from where its events are read (SPEC-039
 * §Operational §1.2, §6 and §13).
 */

/** What an admin confirms and the sender must report: a change of any of the three turns it off until
 *  an admin confirms again, though they come back (ADR-0024 §3). */
export interface Recipient {
  address: string;
  model: string;
  data_version: number;
}

/** Whose the sender said that it is, and when it last said so. */
export interface Reported {
  to: Recipient;
  at: Date;
}

/** What the reader knows of the function that the switches do not say. */
export interface FunctionNow {
  /** `GET /config`'s last answer, or `null` while the sender has not answered since this start. */
  sender: Pick<SenderConfig, "address" | "model" | "data_version"> | null;
  /** All that it has said since the last look that was written: PostgreSQL can be away while the
   *  sender is another's and then the confirmed one again. */
  reported?: readonly Reported[];
  /** Whether this version's AI has passed its evaluation (§Operational §13). */
  passed: boolean;
}

/** The last event read of an org, as ClickHouse prints the two: it alone orders event ids. */
export interface Cursor {
  /** `YYYY-MM-DD HH:MM:SS.mmm`, UTC. */
  arrivedAt: string;
  eventId: string;
}

/** An org for which the function is on. */
export interface OrgOn {
  orgId: string;
  switchId: string;
  recipient: Recipient;
  timeZone: string;
  cursor: Cursor;
}

export interface Look {
  on: OrgOn[];
  /** The orgs whose reading starts at a new moment. */
  started: number;
  /** The orgs that went off since the last look. */
  stopped: number;
  /** The texts that became `turned_off`. */
  turnedOff: number;
}

/** Before any event id: the first event read is the first that arrived at or after the moment. */
const NO_EVENT = "00000000-0000-0000-0000-000000000000";

/** PostgreSQL's form of an arrival as ClickHouse prints it. */
export const AS_CLICKHOUSE = "'YYYY-MM-DD HH24:MI:SS.MS'";

interface Row {
  org_id: string;
  switch_id: string;
  /** When the last switch was made. */
  created_at: Date;
  turned_on: boolean;
  address: string | null;
  model: string | null;
  data_version: number | null;
  time_zone: string | null;
  /** The first of the last switches in a row that say on for the same three, and when it was. */
  run_id: string | null;
  run_at: string | null;
  cursor_switch: string | null;
  /** The last switch that a change has ended: it says on no more. */
  ended_switch: string | null;
  active: boolean | null;
  arrived_at: string | null;
  event_id: string | null;
}

/**
 * Each org's last switch, with the run it belongs to and the cursor. An admin who confirms again
 * the same three, for another time zone, turns nothing off: the run is one, and the reading goes on. A
 * run begins after the last switch that a change has ended, so that a confirmation after it starts at
 * its own moment. A switch is told to the millisecond above, since an event says the millisecond it
 * arrived in.
 */
async function lastSwitches(db: Queryable, orgId: string | null): Promise<Row[]> {
  const { rows } = await db.query<Row>(
    `WITH last AS (
       SELECT DISTINCT ON (org_id) * FROM ai.switches
       WHERE function = 'triage' AND ($1::text IS NULL OR org_id = $1)
       ORDER BY org_id, switch_id DESC)
     SELECT l.org_id, l.switch_id::text, l.created_at, l.turned_on, l.address, l.model,
            l.data_version, l.time_zone,
            run.switch_id::text AS run_id,
            to_char(date_trunc('milliseconds', run.created_at + interval '999 microseconds')
                      AT TIME ZONE 'UTC', ${AS_CLICKHOUSE}) AS run_at,
            c.switch_id::text AS cursor_switch, c.active, c.ended_switch::text,
            to_char(c.arrived_at AT TIME ZONE 'UTC', ${AS_CLICKHOUSE}) AS arrived_at,
            c.event_id::text
     FROM last l
     LEFT JOIN ai.cursors c ON c.org_id = l.org_id
     LEFT JOIN LATERAL (
       SELECT s.switch_id, s.created_at FROM ai.switches s
       WHERE s.org_id = l.org_id AND s.function = l.function
         AND s.switch_id > coalesce(c.ended_switch, 0) AND s.switch_id > coalesce((
           SELECT max(o.switch_id) FROM ai.switches o
           WHERE o.org_id = l.org_id AND o.function = l.function
             AND (NOT o.turned_on OR (o.address, o.model, o.data_version)
                                     IS DISTINCT FROM (l.address, l.model, l.data_version))), 0)
       ORDER BY s.switch_id LIMIT 1) run ON l.turned_on
     ORDER BY l.org_id`,
    [orgId],
  );
  return rows;
}

/**
 * - `goes_on`: on, as it was at the last look;
 * - `starts`: on, and it was not: at the switch's moment when the switch is new, else at this look;
 * - `ends`: off, and the admin's confirmation with it: the sender reports another than the one they
 *   confirmed, and only a later switch says on again;
 * - `off`;
 * - `unknown`: it would start, and the sender has not said yet whose it is.
 */
type Verdict = "goes_on" | "starts_at_switch" | "starts_now" | "ends" | "off" | "unknown";

const confirms = (row: Row, to: Recipient): boolean =>
  row.address === to.address && row.model === to.model && row.data_version === to.data_version;

/** Whether the sender says another than the last switch confirms, or has said one since that switch was
 *  made. What it said before is what the admin saw changed. */
const isAnothers = (row: Row, fn: FunctionNow): boolean =>
  (fn.sender !== null && !confirms(row, fn.sender)) ||
  (fn.reported ?? []).some(({ to, at }) => at > row.created_at && !confirms(row, to));

function judge(row: Row, fn: FunctionNow): Verdict {
  if (!row.turned_on) return "off";
  if (row.ended_switch !== null && BigInt(row.switch_id) <= BigInt(row.ended_switch)) return "off";
  // Before what this version is: one that has not passed keeps the confirmation (§Operational §13), and
  // another recipient ends it all the same.
  if (isAnothers(row, fn)) return "ends";
  if (!fn.passed) return "off";
  const sameRun =
    row.cursor_switch !== null && BigInt(row.cursor_switch) >= BigInt(row.run_id ?? 0);
  // A sender that says nothing has not said that it is another's: what was on goes on, and its texts
  // wait (§Operational §5).
  if (fn.sender === null) return sameRun && row.active === true ? "goes_on" : "unknown";
  if (!sameRun) return "starts_at_switch";
  return row.active === true ? "goes_on" : "starts_now";
}

const orgOn = (row: Row, cursor: Cursor): OrgOn => ({
  orgId: row.org_id,
  switchId: row.switch_id,
  // `switches_on_is_whole`: a row that says on has the four.
  recipient: {
    address: row.address as string,
    model: row.model as string,
    data_version: row.data_version as number,
  },
  timeZone: row.time_zone as string,
  cursor,
});

const cursorOf = (row: Row): Cursor => ({
  arrivedAt: row.arrived_at as string,
  eventId: row.event_id as string,
});

const asClickHouse = (at: Date): string => at.toISOString().replace("T", " ").replace("Z", "");

/**
 * The look at the switches, every 5 seconds. What it finds is written in `cursors` with the same
 * transaction that ends what waited, so that a function turned off and on again starts at the new
 * moment, also when the reader was stopped in between; and one that comes back by the same switch,
 * because a version passes, at the moment it is first seen on. `now` is that moment. A recipient that
 * comes back finds its confirmation ended.
 */
export async function lookAtSwitches(pool: pg.Pool, fn: FunctionNow, now: Date): Promise<Look> {
  return inTransaction(pool, async (db) => {
    // A batch that is being marked holds its org's row (marks.ts): one waits for the other.
    await db.query("SELECT 1 FROM ai.cursors ORDER BY org_id FOR UPDATE");
    const look: Look = { on: [], started: 0, stopped: 0, turnedOff: 0 };
    for (const row of await lastSwitches(db, null)) {
      const verdict = judge(row, fn);
      if (verdict === "unknown") continue;
      if (verdict === "goes_on") {
        look.on.push(orgOn(row, cursorOf(row)));
        if (row.cursor_switch !== row.switch_id) {
          await db.query(
            "UPDATE ai.cursors SET switch_id = $2, updated_at = $3 WHERE org_id = $1",
            [row.org_id, row.switch_id, now],
          );
        }
        continue;
      }
      const active = verdict !== "off" && verdict !== "ends";
      if (!active) {
        // Off, and written so already; or off and never on.
        const written = row.active === false && row.cursor_switch === row.switch_id;
        if (verdict === "off" && written) continue;
        if (row.active === null && !row.turned_on) continue;
        if (row.active === true) look.stopped += 1;
      } else {
        look.started += 1;
      }
      const cursor: Cursor =
        verdict === "starts_at_switch"
          ? { arrivedAt: row.run_at as string, eventId: NO_EVENT }
          : { arrivedAt: asClickHouse(now), eventId: NO_EVENT };
      look.turnedOff += await endTurnedOff(db, row.org_id, now);
      await db.query(
        `INSERT INTO ai.cursors AS c
           (org_id, switch_id, active, arrived_at, event_id, updated_at, ended_switch)
         VALUES ($1, $2, $3, ($4::text || '+00')::timestamptz, $5, $6, $7)
         ON CONFLICT (org_id) DO UPDATE
           SET switch_id = EXCLUDED.switch_id, active = EXCLUDED.active,
               arrived_at = EXCLUDED.arrived_at, event_id = EXCLUDED.event_id,
               updated_at = EXCLUDED.updated_at,
               ended_switch = coalesce(EXCLUDED.ended_switch, c.ended_switch)`,
        [
          row.org_id,
          row.switch_id,
          active,
          cursor.arrivedAt,
          cursor.eventId,
          now,
          verdict === "ends" ? row.switch_id : null,
        ],
      );
      if (active) look.on.push(orgOn(row, cursor));
    }
    return look;
  });
}

/**
 * The sender said `changed` to a text of the org: it is another's than the recipient that the text
 * named. The function goes off for the org, what waits ends (§Data contracts §6), and so does the
 * confirmation, though the sender is the confirmed one again by the next look. When an admin has
 * confirmed another recipient since, the text was of before: the look ends it, and the function stays
 * on for the new one. Returns how many texts ended.
 */
export async function turnOff(
  db: Queryable,
  orgId: string,
  named: Recipient,
  now: Date,
): Promise<number> {
  // The org's cursor before its texts, as the look and a batch take them.
  await db.query("SELECT 1 FROM ai.cursors WHERE org_id = $1 FOR UPDATE", [orgId]);
  const row = (await lastSwitches(db, orgId))[0];
  if (row === undefined || !confirms(row, named)) return 0;
  await db.query(
    "UPDATE ai.cursors SET active = false, ended_switch = $3, updated_at = $2 WHERE org_id = $1",
    [orgId, now, row.switch_id],
  );
  return endTurnedOff(db, orgId, now);
}

/**
 * Whether the function is on for the org at this moment, as the last look left it: `null` when it is
 * off, and also when it went off and on since, for what waits then is of before (it reads
 * `turned_off` at the next look). Asked before each text (§Operational §6).
 */
export async function onNow(db: Queryable, orgId: string, fn: FunctionNow): Promise<OrgOn | null> {
  const row = (await lastSwitches(db, orgId))[0];
  if (row === undefined || judge(row, fn) !== "goes_on") return null;
  return orgOn(row, cursorOf(row));
}
