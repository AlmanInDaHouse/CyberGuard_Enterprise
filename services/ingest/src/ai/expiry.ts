import type pg from "pg";
import { type MinuteTask, type TaskLog, startMinuteTask } from "./minute-task.js";

// SPEC-039 §Data contracts §5 — what the AI kept past its end is deleted by the one function of its
// schema that deletes, which ingest calls because ingest always runs, with the AI on or off. The
// function takes nothing and decides by the database's clock and `ai-migrate`'s row: ingest can ask
// for nothing that has not reached its end.

/** One call: how many rows went. The function gives counts alone, a column for each kind. */
async function deleteExpired(pool: pg.Pool): Promise<number> {
  const counts = await pool.query<Record<string, unknown>>("SELECT * FROM ai.delete_expired()");
  return Object.values(counts.rows[0] ?? {}).reduce((sum: number, n) => sum + Number(n), 0);
}

/**
 * The call, at ingest's start and every minute. Each call deletes a bounded piece in a transaction
 * of its own, so a round calls until nothing goes, and a stop ends it after the call it is at.
 * The schema or its function missing, as on a server whose `ai-migrate` failed, is a failure like
 * any other.
 */
export function startAiExpiry(pool: pg.Pool, log: TaskLog, intervalMs?: number): MinuteTask {
  return startMinuteTask({
    run: async (stopped) => {
      while (!stopped()) {
        if (!((await deleteExpired(pool)) > 0)) return;
      }
    },
    log,
    failed: "ai_expiry_failed",
    worksAgain: "ai_expiry_works_again",
    ...(intervalMs === undefined ? {} : { intervalMs }),
  });
}
