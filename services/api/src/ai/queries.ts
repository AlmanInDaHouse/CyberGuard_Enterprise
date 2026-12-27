import type { PoolClient } from "pg";
import { iso } from "../fleet/paging.js";
import type { Pair } from "./params.js";

/**
 * SPEC-039 §Data contracts §4 and §Operational §6, §7 and §10 — what the api reads of the schema
 * `ai`: the marks, the function's state, the counts and the spending. Every read is the session's
 * org's, but what the sender says of itself, which is the installation's.
 *
 * Each statement names its columns: `cg_api` may not read a text, an act's key or a map
 * (§Data contracts §3), so a `*` would be refused. The clock is the database's.
 */

type Db = PoolClient;

/** What was kept when the key was removed ends this long after (§Data contracts §5). */
const AFTER_REMOVAL = "interval '720 hours'";
/** The counts' window: the last 7 days. */
export const COUNT_DAYS = 7;
const COUNT_WINDOW = "interval '168 hours'";

/** True until everything that was kept has ended by the key's removal. A row past its end is in no
 *  answer, deleted or not. */
const STILL_KEPT = `NOT EXISTS (
        SELECT 1 FROM ai.installation i WHERE i.key_removed_at <= now() - ${AFTER_REMOVAL})`;

/** The reader's last round is more than two minutes old. */
const STOPPED = "coalesce(f.read_at < now() - interval '2 minutes', false)";

/**
 * The AI's containers are not there, and the reader's row only says what it said last, of a sender
 * that nobody has now. The reader has stopped, and either the key was removed or it has made no
 * round since the server's last start: that start writes the removal's date only when something is
 * kept. A reader that is there and cannot read makes no round either, and writes `stores_silent`.
 */
const GONE = `(${STOPPED} AND coalesce((
                SELECT i.key_removed_at IS NOT NULL
                       OR (f.state <> 'stores_silent' AND f.read_at < i.started_at)
                  FROM ai.installation i), false))`;

/**
 * A change of the address, the model or the data version has ended what the org's last switch, `l`,
 * confirmed. The reader writes it when it sees the change, and only a new switch goes past it: what
 * was confirmed can come back, and an admin confirms again all the same (ADR-0024 §3).
 */
const confirmationEnded = (org: string): string => `EXISTS (
            SELECT 1 FROM ai.cursors c WHERE c.org_id = ${org} AND l.switch_id <= c.ended_switch)`;

/**
 * Whether the function is on for an org, as §Operational §6 defines it: this version's AI has
 * passed, the org's last switch says on, no change has ended it, and its address, model and data
 * version are those that the sender reports. `org` is the statement's parameter that holds the org.
 */
export const functionIsOn = (org: string): string => `EXISTS (
        SELECT 1 FROM ai.functions f
         CROSS JOIN LATERAL (
           SELECT s.switch_id, s.turned_on, s.address, s.model, s.data_version
             FROM ai.switches s
            WHERE s.org_id = ${org} AND s.function = f.function
            ORDER BY s.switch_id DESC LIMIT 1) l
         WHERE f.function = 'triage' AND f.passed AND l.turned_on AND NOT ${GONE}
           AND NOT ${confirmationEnded(org)}
           AND (l.address, l.model, l.data_version) = (f.address, f.model, f.data_version))`;

/** §Data contracts §4's mark. */
export interface Mark {
  agent_id: string;
  event_id: string;
  state: "rated" | "waiting" | "not_rated";
  rating: "low" | "medium" | "high" | null;
  probability: number | null;
  leading: string | null;
  model: string | null;
  generated_by: "ai" | null;
  rated_at: string | null;
  reason: string | null;
  kept_until: string;
}

interface MarkRow {
  agent_id: string;
  event_id: string;
  state: Mark["state"];
  rating: Mark["rating"];
  probability: number | null;
  leading: string | null;
  answered_by: string | null;
  answered_at: Date | null;
  reason: string | null;
  kept_until: Date;
}

/** The marks of `pairs`, in their order. An event with no row, or past its end, has none. The model
 *  is the one that answered, which is what made the rating. */
export async function readMarks(db: Db, orgId: string, pairs: Pair[]): Promise<Mark[]> {
  const r = await db.query<MarkRow>(
    `SELECT m.agent_id, m.event_id, coalesce(t.state, 'not_rated') AS state, t.rating,
            round(t.probability::numeric, 2)::float8 AS probability, t.leading_question AS leading, t.answered_by,
            t.answered_at, coalesce(m.reason, t.reason) AS reason,
            coalesce(t.kept_until, m.kept_until) AS kept_until
       FROM unnest($2::uuid[], $3::uuid[]) WITH ORDINALITY AS p (agent_id, event_id, n)
       JOIN ai.event_marks m
         ON m.org_id = $1 AND m.agent_id = p.agent_id AND m.event_id = p.event_id
       LEFT JOIN ai.texts t ON t.text_id = m.text_id AND t.org_id = m.org_id
      WHERE coalesce(t.kept_until, m.kept_until) > now() AND ${STILL_KEPT}
      ORDER BY p.n`,
    [orgId, pairs.map((p) => p.agentId), pairs.map((p) => p.eventId)],
  );
  return r.rows.map((row) => {
    // The schema gives a rating to no other text; a refused one can have an answer.
    const rated = row.state === "rated";
    return {
      agent_id: row.agent_id,
      event_id: row.event_id,
      state: row.state,
      rating: row.rating,
      probability: row.probability,
      leading: row.leading,
      model: rated ? row.answered_by : null,
      generated_by: rated ? "ai" : null,
      rated_at: rated ? iso(row.answered_at) : null,
      reason: row.reason,
      kept_until: row.kept_until.toISOString(),
    };
  });
}

/** What the reader wrote of the function: one row, or none before the first start of a reader. */
export interface FunctionRow {
  address: string | null;
  model: string | null;
  data_version: number | null;
  state: string;
  state_since: Date;
  last_answer_at: Date | null;
  read_at: Date | null;
  /** The reader's last round is more than two minutes old. */
  stopped: boolean;
  /** It has made none since the server's last start either: it is not there. */
  gone: boolean;
  evaluation: Record<string, unknown> | null;
  passed: boolean;
}

export async function readFunction(db: Db): Promise<FunctionRow | undefined> {
  const r = await db.query<FunctionRow>(
    `SELECT f.address, f.model, f.data_version, f.state, f.state_since, f.last_answer_at, f.read_at,
            ${STOPPED} AS stopped, ${GONE} AS gone, f.evaluation, f.passed
       FROM ai.functions f WHERE f.function = 'triage'`,
  );
  return r.rows[0];
}

/** An org's last switch, and whether the function is on for it now. */
export interface SwitchNow {
  on: boolean;
  /** The last switch says on, for another address, model or data version than the sender's or with
   *  its confirmation ended by a change of them. */
  confirm_again: boolean;
  switched: { on: boolean; at: string; by: string | null } | null;
}

export async function readSwitch(db: Db, orgId: string): Promise<SwitchNow> {
  const r = await db.query<{
    is_on: boolean;
    confirm_again: boolean;
    turned_on: boolean | null;
    created_at: Date;
    email: string | null;
  }>(
    `SELECT ${functionIsOn("$1")} AS is_on, l.turned_on, l.created_at, u.email,
            coalesce(l.turned_on
                       AND (${confirmationEnded("$1")}
                            OR f.address IS NOT NULL
                               AND (l.address, l.model, l.data_version)
                                   IS DISTINCT FROM (f.address, f.model, f.data_version)), false)
              AS confirm_again
       FROM (SELECT 1) one
       LEFT JOIN LATERAL (
         SELECT s.switch_id, s.turned_on, s.address, s.model, s.data_version, s.user_id, s.created_at
           FROM ai.switches s WHERE s.org_id = $1 AND s.function = 'triage'
          ORDER BY s.switch_id DESC LIMIT 1) l ON true
       LEFT JOIN ai.functions f ON f.function = 'triage'
       LEFT JOIN users u ON u.user_id = l.user_id AND u.org_id = $1`,
    [orgId],
  );
  const row = r.rows[0];
  return {
    on: row?.is_on ?? false,
    confirm_again: row?.confirm_again ?? false,
    switched:
      row === undefined || row.turned_on === null
        ? null
        : { on: row.turned_on, at: row.created_at.toISOString(), by: row.email },
  };
}

/** So many of the 12 invented events with another rating are another model (§Operational §8). The
 *  reader has the same number (`services/ai/src/reader/daily.ts`). */
const CHANGED_RATINGS = 2;

/**
 * Since when the model answers otherwise than its reference (§Operational §8): the first of the
 * last checks in a row that differ from it, by the name it answers with or by 2 ratings or more.
 * The run after an admin's key is a new reference, and the reader compares it with the one before:
 * when it is the first to differ, the change begins there and lasts until the next key. `null` when
 * the model answers as it did.
 */
export async function readModelChange(
  db: Db,
  address: string,
  model: string,
): Promise<string | null> {
  // From the reference before the last one on: what was before is not compared any more.
  const r = await db.query<{
    answered_by: string;
    is_reference: boolean;
    changed: number;
    created_at: Date;
  }>(
    `WITH checks AS (
       SELECT day, answered_by, is_reference, changed, created_at FROM ai.daily_checks
        WHERE function = 'triage' AND address = $1 AND model = $2)
     SELECT answered_by, is_reference, changed, created_at FROM checks
      WHERE day >= coalesce(
        (SELECT day FROM checks WHERE is_reference ORDER BY day DESC OFFSET 1 LIMIT 1),
        '-infinity')
      ORDER BY day`,
    [address, model],
  );
  let reference: string | null = null;
  let since: Date | null = null;
  // Whether a check since the reference has differed from it, and whether the reference itself did
  // from the one before.
  let seen = false;
  let began = false;
  for (const run of r.rows) {
    const differs =
      reference !== null && (run.changed >= CHANGED_RATINGS || run.answered_by !== reference);
    if (run.is_reference) {
      since = differs && !seen ? run.created_at : null;
      began = since !== null;
      seen = false;
      reference = run.answered_by;
    } else if (differs) {
      since ??= run.created_at;
      seen = true;
    } else if (!began) {
      since = null;
    }
  }
  return iso(since);
}

/** The org's events that wait for a rating. Events and not texts, as the counts beside it. */
export async function readWaiting(db: Db, orgId: string): Promise<number> {
  const r = await db.query<{ n: number }>(
    `SELECT count(*)::int AS n
       FROM ai.texts t JOIN ai.event_marks m ON m.text_id = t.text_id AND m.org_id = t.org_id
      WHERE t.org_id = $1 AND t.state = 'waiting' AND t.kept_until > now() AND ${STILL_KEPT}`,
    [orgId],
  );
  return r.rows[0]?.n ?? 0;
}

/** The org's events of the last 7 days that were not rated, by reason; of one computer when
 *  `agentId` is given. A reason with none is absent. */
export async function readNotRated(
  db: Db,
  orgId: string,
  agentId: string | null,
): Promise<Record<string, number>> {
  const r = await db.query<{ reason: string; n: number }>(
    `SELECT reason, count(*)::int AS n FROM (
       SELECT m.reason FROM ai.event_marks m
        WHERE m.org_id = $1 AND m.reason IS NOT NULL AND m.kept_until > now()
          AND m.arrived_at > now() - ${COUNT_WINDOW}
          AND ($2::uuid IS NULL OR m.agent_id = $2)
       UNION ALL
       SELECT t.reason
         FROM ai.texts t JOIN ai.event_marks m ON m.text_id = t.text_id AND m.org_id = t.org_id
        WHERE t.org_id = $1 AND t.state = 'not_rated' AND t.kept_until > now()
          AND m.arrived_at > now() - ${COUNT_WINDOW}
          AND ($2::uuid IS NULL OR m.agent_id = $2)) x
      WHERE ${STILL_KEPT}
      GROUP BY reason ORDER BY reason`,
    [orgId, agentId],
  );
  return Object.fromEntries(r.rows.map((row) => [row.reason, row.n]));
}

/** The day the key was removed and the day of the deletion, while they run. */
export async function readRemoval(
  db: Db,
): Promise<{ removed_at: string; deleted_on: string } | null> {
  const r = await db.query<{ removed_at: Date; deleted_on: string }>(
    `SELECT key_removed_at AS removed_at,
            to_char((key_removed_at + ${AFTER_REMOVAL}) AT TIME ZONE 'UTC', 'YYYY-MM-DD')
              AS deleted_on
       FROM ai.installation WHERE key_removed_at > now() - ${AFTER_REMOVAL}`,
  );
  const row = r.rows[0];
  return row === undefined
    ? null
    : { removed_at: row.removed_at.toISOString(), deleted_on: row.deleted_on };
}

/** A price as an admin wrote it, its amounts as decimal text. */
export interface Price {
  input_per_million: string;
  output_per_million: string;
  currency: "EUR" | "USD";
  notice_amount: string | null;
  at: string;
}

/** The columns of a price's answer. */
export const PRICE_COLUMNS = `input_per_million::text, output_per_million::text, currency,
            notice_amount::text, created_at`;

export type PriceRow = Omit<Price, "at"> & { created_at: Date };

export const priceOf = ({ created_at, ...price }: PriceRow): Price => ({
  ...price,
  at: created_at.toISOString(),
});

export async function readPrice(db: Db, orgId: string): Promise<Price | null> {
  const r = await db.query<PriceRow>(
    `SELECT ${PRICE_COLUMNS} FROM ai.prices
      WHERE org_id = $1 AND function = 'triage' ORDER BY price_id DESC LIMIT 1`,
    [orgId],
  );
  const row = r.rows[0];
  return row === undefined ? null : priceOf(row);
}

export interface Spent {
  texts: number;
  input_tokens: number;
  output_tokens: number;
  /** Of the texts, those whose tokens were estimated. */
  estimated: number;
  /** In the price's currency, to the cent; `null` with no price. */
  cost: string | null;
}

export interface Spending {
  today: Spent;
  month: Spent;
  /** The month's cost is over the price's amount; `null` with no price or no amount. */
  amount_passed: boolean | null;
}

/** What the org spent today and this month, UTC, at the last price: `numeric` throughout, rounded
 *  once, at the end. The amount is compared before that, as the reader does for its notice
 *  (`services/ai/src/reader/spending.ts`), so that the page and the email say the same. */
export async function readSpending(db: Db, orgId: string): Promise<Spending> {
  const r = await db.query<Spent & { span: "today" | "month"; passed: boolean | null }>(
    `WITH t AS (
       SELECT (now() AT TIME ZONE 'UTC')::date AS today
     ), spans AS (
       SELECT 'today' AS span, today AS first, today AS last FROM t
       UNION ALL
       SELECT 'month', date_trunc('month', today::timestamp)::date, today FROM t
     ), sums AS (
       SELECT s.span, coalesce(sum(u.texts), 0) AS texts,
              coalesce(sum(u.input_tokens), 0) AS input_tokens,
              coalesce(sum(u.output_tokens), 0) AS output_tokens,
              coalesce(sum(u.estimated), 0) AS estimated
         FROM spans s LEFT JOIN ai.usage u
           ON u.org_id = $1 AND u.function = 'triage' AND u.day BETWEEN s.first AND s.last
        GROUP BY s.span
     ), price AS (
       SELECT input_per_million, output_per_million, notice_amount FROM ai.prices
        WHERE org_id = $1 AND function = 'triage' ORDER BY price_id DESC LIMIT 1
     ), costs AS (
       SELECT s.*, p.notice_amount,
              (s.input_tokens * p.input_per_million
               + s.output_tokens * p.output_per_million) / 1000000 AS cost
         FROM sums s LEFT JOIN price p ON true
     )
     SELECT span, texts::float8 AS texts, input_tokens::float8 AS input_tokens,
            output_tokens::float8 AS output_tokens, estimated::float8 AS estimated,
            round(cost, 2)::text AS cost, cost > notice_amount AS passed
       FROM costs`,
    [orgId],
  );
  const of = (name: "today" | "month") => {
    const row = r.rows.find((x) => x.span === name);
    if (!row) throw new Error("unreachable: each span has its row");
    const { span: _span, passed, ...spent } = row;
    return { spent, passed };
  };
  const month = of("month");
  return { today: of("today").spent, month: month.spent, amount_passed: month.passed };
}

/** Whether the org has the computer. */
export async function hasAgent(db: Db, orgId: string, agentId: string): Promise<boolean> {
  const r = await db.query("SELECT 1 FROM ingest.agents WHERE agent_id = $1 AND org_id = $2", [
    agentId,
    orgId,
  ]);
  return r.rows.length > 0;
}

/** A request for a copy, with its answer when the reader gave one. */
export interface CopyRow {
  agent_id: string;
  event_id: string;
  /** The request is less than an hour old. */
  fresh: boolean;
  answered: boolean;
  /** The answer's hour has not passed. */
  alive: boolean;
  reason: "no_text" | "too_many" | null;
  text: string | null;
  named_text: string | null;
  from_agent: string | null;
  from_event: string | null;
  computer: string | null;
  event_time: Date | null;
  address: string | null;
  model: string | null;
  sent_at: Date | null;
  kept_until: Date | null;
}

/** The request, when it is this user's, with its answer. The copy's own row says where its text
 *  went, with which model and when: the text can end, or the event take another, within the copy's
 *  hour. */
export async function readCopy(
  db: Db,
  orgId: string,
  userId: string,
  requestId: string,
): Promise<CopyRow | undefined> {
  const r = await db.query<CopyRow>(
    `SELECT r.agent_id, r.event_id, r.created_at > now() - interval '1 hour' AS fresh,
            c.request_id IS NOT NULL AS answered,
            coalesce(c.kept_until > now() AND ${STILL_KEPT}, false) AS alive,
            c.reason, c.text, c.named_text, c.agent_id AS from_agent, c.event_id AS from_event,
            c.computer, c.event_time, c.address, c.model, c.sent_at, c.kept_until
       FROM ai.copy_requests r
       LEFT JOIN ai.copies c ON c.request_id = r.request_id AND c.org_id = r.org_id
      WHERE r.request_id = $1 AND r.org_id = $2 AND r.user_id = $3`,
    [requestId, orgId, userId],
  );
  return r.rows[0];
}
