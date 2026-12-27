import type pg from "pg";
import { type NoticeRow, aiNoticeText, sendAiNotice } from "../notify/ai-notice.js";
import { NOTIFY_SEND_LIMIT_MS, type NotifyConfig, type NotifyEmail } from "../notify/index.js";
import { type MinuteTask, type TaskLog, startMinuteTask } from "./minute-task.js";

// SPEC-039 §Operational §9 — the emails about the AI. The reader and `ai-migrate` write what an email
// must say once in `ai.notices`, which ingest reads and never changes; what became of each is in
// ingest's own `ai_notice_sends`. The times are the database's.

/** The notices a round tries at most, each within the send's limit. */
const MAX_IN_A_ROUND = 10;

interface DueNotice extends NoticeRow {
  notice_id: string;
  /** The code of its last try, when that failed. */
  last_error: string | null;
}

/**
 * The next notice to send, but for those of `except`: past its time, neither withdrawn nor ended.
 * Read again before each send, so that one withdrawn in the meantime is not sent. The ones never
 * tried come first and then those tried longest ago, so that a refused one holds back no other and
 * each has its turn when there are more than a round takes. One a week past its time is old news, as
 * when a relay is configured months later: it is not sent.
 */
async function nextDue(pool: pg.Pool, except: string[]): Promise<DueNotice | undefined> {
  const due = await pool.query<DueNotice>(
    `SELECT n.notice_id::text AS notice_id, n.kind, n.function, n.numbers, s.last_error,
            to_char(n.send_from AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') AS at
       FROM ai.notices n LEFT JOIN ai_notice_sends s ON s.notice_id = n.notice_id
      WHERE n.withdrawn_at IS NULL
        AND n.send_from <= now() AND n.send_from > now() - make_interval(hours => 7 * 24)
        AND s.sent_at IS NULL AND s.given_up_at IS NULL
        AND n.notice_id <> ALL($1::bigint[])
      ORDER BY s.last_tried_at NULLS FIRST, n.send_from, n.notice_id
      LIMIT 1`,
    [except],
  );
  return due.rows[0];
}

/** Those whose first try is a day old and never left: not tried again. One that was withdrawn
 *  meanwhile is not given up: nobody wants it sent. */
async function giveUp(pool: pg.Pool): Promise<{ notice_id: string; code: string | null }[]> {
  const gone = await pool.query<{ notice_id: string; code: string | null }>(
    `UPDATE ai_notice_sends s SET given_up_at = now()
      WHERE s.sent_at IS NULL AND s.given_up_at IS NULL
        AND s.first_tried_at <= now() - make_interval(hours => 24)
        AND NOT EXISTS (SELECT FROM ai.notices n
                         WHERE n.notice_id = s.notice_id AND n.withdrawn_at IS NOT NULL)
      RETURNING notice_id::text AS notice_id, last_error AS code`,
  );
  return gone.rows;
}

/**
 * A round of the notices, one after another. The try's row is written before the send and its
 * outcome after it. When ingest dies in between, nobody knows whether the relay took the email: the
 * next start sends it again. Two of a kind are a smaller harm than none, since one of them says on
 * which day what was kept is deleted. While ingest runs, a send that could not be recorded is
 * recorded later and not sent twice.
 */
export function createNoticeRound(pool: pg.Pool, notify: NotifyConfig, email: NotifyEmail) {
  const unrecorded = new Set<string>();
  const recordSent = async (id: string): Promise<void> => {
    unrecorded.add(id);
    await pool.query(
      "UPDATE ai_notice_sends SET sent_at = now(), last_error = NULL WHERE notice_id = $1",
      [id],
    );
    unrecorded.delete(id);
  };

  return async (stopped: () => boolean): Promise<void> => {
    for (const id of [...unrecorded]) await recordSent(id);
    for (const row of await giveUp(pool)) {
      notify.log.warn({ channel: "email", ...row }, "AI notice given up after a day");
    }
    const tried: string[] = [];
    while (!stopped() && tried.length < MAX_IN_A_ROUND) {
      const due = await nextDue(pool, tried);
      if (due === undefined) return;
      const id = due.notice_id;
      tried.push(id);
      await pool.query(
        `INSERT INTO ai_notice_sends (notice_id, first_tried_at, last_tried_at)
         VALUES ($1, now(), now())
         ON CONFLICT (notice_id) DO UPDATE SET last_tried_at = EXCLUDED.last_tried_at`,
        [id],
      );
      const message = aiNoticeText(due);
      if (message === null) {
        await pool.query(
          `UPDATE ai_notice_sends SET given_up_at = now(), last_error = 'unreadable'
            WHERE notice_id = $1`,
          [id],
        );
        notify.log.warn({ notice_id: id }, "AI notice cannot be read, not sent");
        continue;
      }
      const code = await sendAiNotice(email, message, notify.sendLimitMs ?? NOTIFY_SEND_LIMIT_MS);
      if (code === null) {
        await recordSent(id);
        continue;
      }
      // One line for each cause, not one for each of a day's tries.
      if (code !== due.last_error) {
        notify.log.warn({ channel: "email", code, notice_id: id }, "AI notice send failed");
      }
      await pool.query("UPDATE ai_notice_sends SET last_error = $2 WHERE notice_id = $1", [
        id,
        code,
      ]);
    }
  };
}

/**
 * The emails, every minute, on a timer of their own: a relay that is down delays neither detection
 * nor the deletion. With no relay configured none is sent, nothing is read and nothing fails; the
 * dashboard's page still says what they would.
 */
export function startAiNotices(
  pool: pg.Pool,
  notify: NotifyConfig | null,
  log: TaskLog,
  intervalMs?: number,
): MinuteTask {
  if (notify?.email === undefined) return { stop: () => Promise.resolve() };
  return startMinuteTask({
    run: createNoticeRound(pool, notify, notify.email),
    log,
    failed: "ai_notices_failed",
    worksAgain: "ai_notices_work_again",
    ...(intervalMs === undefined ? {} : { intervalMs }),
  });
}
