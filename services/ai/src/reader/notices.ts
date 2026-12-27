/**
 * What an email must say once, for the whole installation (SPEC-039 §Operational §5, §8 and §9).
 * Ingest sends a row of one form alone, so `numbers` holds nothing here: neither the address, the
 * model nor a figure. `once_key` is the time or the day that it is about, and what tells one from the
 * next is looked up, so that a reader that starts again does not say it twice.
 */
import type { Recipient } from "./switches.js";
import type { Queryable } from "./waiting.js";

/**
 * One until the key works again. `lastAnswerAt` is the last good answer that the row of `functions`
 * holds: a notice made after it, or any when there was none, is of this refusal, whatever the reader
 * forgot when it started again.
 */
export async function noticeKeyRefused(
  db: Queryable,
  since: Date,
  lastAnswerAt: Date | null,
  at: Date,
): Promise<boolean> {
  const r = await db.query(
    `INSERT INTO ai.notices (kind, org_id, function, once_key, created_at, send_from)
     SELECT 'key_refused', NULL, 'triage', $1, $2, $3
     WHERE NOT EXISTS (
       SELECT 1 FROM ai.notices
       WHERE kind = 'key_refused' AND org_id IS NULL AND function = 'triage'
         AND ($4::timestamptz IS NULL OR created_at > $4))
     ON CONFLICT DO NOTHING`,
    [since.toISOString(), at, since, lastAnswerAt],
  );
  return r.rowCount === 1;
}

/**
 * One for each reference of the daily check. A reference is of one address and model, and so is a
 * notice: the check written with it, at the same moment, says of which, since the row itself names
 * neither. `day` is the check's, `YYYY-MM-DD`; its key has a number behind it when another recipient's
 * notice is of that day already.
 */
export async function noticeModelChanged(
  db: Queryable,
  to: Pick<Recipient, "address" | "model">,
  referenceAt: Date,
  day: string,
  at: Date,
): Promise<boolean> {
  const r = await db.query(
    `WITH told AS (
       SELECT n.once_key, n.created_at > $5 AND EXISTS (
                SELECT 1 FROM ai.daily_checks d
                WHERE d.function = n.function AND d.created_at = n.created_at
                  AND d.address = $3 AND d.model = $4) AS already
       FROM ai.notices n
       WHERE n.kind = 'model_changed' AND n.org_id IS NULL AND n.function = 'triage')
     INSERT INTO ai.notices (kind, org_id, function, once_key, created_at, send_from)
     SELECT 'model_changed', NULL, 'triage',
            $1::text || CASE WHEN of_the_day = 0 THEN '' ELSE ' ' || (of_the_day + 1) END, $2, $2
     FROM (SELECT count(*) FILTER (WHERE left(once_key, 10) = $1) AS of_the_day,
                  count(*) FILTER (WHERE already) AS of_the_reference FROM told) n
     WHERE of_the_reference = 0
     ON CONFLICT DO NOTHING`,
    [day, at, to.address, to.model, referenceAt],
  );
  return r.rowCount === 1;
}
