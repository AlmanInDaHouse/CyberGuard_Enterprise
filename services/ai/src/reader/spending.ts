/**
 * What the triage spends (SPEC-039 §Operational §7): the tokens of each org and day, and the one
 * notice when the month passes the amount an admin set. Nothing stops for it.
 */
import type { Tokens } from "./line.js";
import type { Queryable } from "./waiting.js";

/** One text sent, on the day (UTC) of its answer. */
export async function addUsage(
  db: Queryable,
  orgId: string,
  at: Date,
  tokens: Tokens | null,
): Promise<void> {
  await db.query(
    `INSERT INTO ai.usage AS u (org_id, function, day, texts, input_tokens, output_tokens, estimated)
     VALUES ($1, 'triage', $2, 1, $3, $4, $5)
     ON CONFLICT (org_id, function, day) DO UPDATE
       SET texts = u.texts + 1,
           input_tokens = u.input_tokens + EXCLUDED.input_tokens,
           output_tokens = u.output_tokens + EXCLUDED.output_tokens,
           estimated = u.estimated + EXCLUDED.estimated`,
    [orgId, utcDay(at), tokens?.input ?? 0, tokens?.output ?? 0, tokens?.estimated ? 1 : 0],
  );
}

export const utcDay = (at: Date): string => at.toISOString().slice(0, 10);

/**
 * The orgs whose month (UTC) costs more than their amount, by the last price an admin wrote, each
 * with one notice for that month and amount. Looked at apart from the answers, since a new price or a
 * lower amount can pass it with nothing more sent. The amount is told as text, as the price has it:
 * a number would lose its cents on the way to the email. Returns how many notices are new.
 */
export async function noticeAmounts(db: Queryable, at: Date): Promise<number> {
  const month = utcDay(at).slice(0, 7);
  const r = await db.query(
    `WITH last AS (
       SELECT DISTINCT ON (org_id) * FROM ai.prices WHERE function = 'triage'
       ORDER BY org_id, price_id DESC),
     spent AS (
       SELECT l.org_id, l.currency, l.notice_amount,
              (sum(u.input_tokens) * l.input_per_million
               + sum(u.output_tokens) * l.output_per_million) / 1000000 AS cost
       FROM last l JOIN ai.usage u ON u.org_id = l.org_id AND u.function = l.function
       WHERE l.notice_amount IS NOT NULL
         AND u.day >= $1::date AND u.day < ($1::date + interval '1 month')::date
       GROUP BY l.org_id, l.currency, l.notice_amount, l.input_per_million, l.output_per_million),
     passed AS (
       SELECT *, $2::text || ':' || notice_amount || ':' || currency AS once_key
       FROM spent WHERE cost > notice_amount)
     INSERT INTO ai.notices (kind, org_id, function, once_key, numbers, created_at, send_from)
     SELECT 'amount_passed', p.org_id, 'triage', p.once_key,
            jsonb_build_object('month', $2::text, 'amount', p.notice_amount::text,
                               'currency', p.currency),
            $3, $3
     FROM passed p
     WHERE NOT EXISTS (
       SELECT 1 FROM ai.notices n
       WHERE n.kind = 'amount_passed' AND n.org_id = p.org_id AND n.function = 'triage'
         AND n.once_key = p.once_key)
     ON CONFLICT DO NOTHING`,
    [`${month}-01`, month, at],
  );
  return r.rowCount ?? 0;
}
