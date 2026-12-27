import type pg from "pg";
import type { MigrateConfig } from "./config.js";

/**
 * SPEC-039 §Data contracts §5 — what the one-shot writes at each start, after the migrations: the
 * operator's periods in `installation`, the end of each row under the new ones when one changed, and
 * the date of a removed key, written by a start with none and cleared by one with a key (below). A
 * longer period moves an end forward as a shorter one moves it back.
 *
 * The tables that carry an end are locked while the periods change. A reader that is running wrote
 * under the old ones and its transaction ends first, or it waits and writes under the new; no row
 * keeps an end of the old. The database works each end out (`migrations/0002_retention.ts`), so a
 * reader that never asks for the periods is right too.
 */
export async function writeInstallation(
  client: pg.ClientBase,
  config: Omit<MigrateConfig, "AI_PG_URL">,
): Promise<void> {
  const days = [
    config.AI_RETENTION_PROCESS_DAYS,
    config.AI_RETENTION_NETWORK_DAYS,
    config.AI_RETENTION_LOGON_DAYS,
  ] as const;
  await client.query("BEGIN");
  try {
    const same = await client.query(
      `UPDATE installation SET started_at = now()
        WHERE (process_days, network_days, logon_days) = ($1::integer, $2::integer, $3::integer)`,
      [...days],
    );
    if (same.rowCount === 0) {
      await client.query("LOCK TABLE texts, event_marks IN SHARE ROW EXCLUSIVE MODE");
      await client.query(
        `INSERT INTO installation (process_days, network_days, logon_days) VALUES ($1, $2, $3)
         ON CONFLICT (only_row) DO UPDATE
           SET process_days = EXCLUDED.process_days, network_days = EXCLUDED.network_days,
               logon_days = EXCLUDED.logon_days, started_at = now()`,
        [...days],
      );
      await rewriteEnds(client, days);
    }
    if (config.AI_TRIAGE_HAS_KEY === false) await writeRemoval(client);
    if (config.AI_TRIAGE_HAS_KEY === true) await clearRemoval(client, "in time");
    await client.query("COMMIT");
  } catch (err) {
    // The first error is the one to report, whatever a lost connection makes of the rollback.
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  }
}

/**
 * A start with no key writes the date of the removal, once, and only when a text, a mark or an act is
 * kept: one past its own end is not, as `delete_expired()` works the ends out, and a copy, which goes
 * within its hour, does not count. With the date go the two notices that ingest sends (§Operational
 * §9): one for this moment, and one for 7 days before the deletion, which that function makes 30 days
 * after the date. The date tells the notices of one removal from those of another.
 */
async function writeRemoval(client: pg.ClientBase): Promise<void> {
  await client.query(
    `WITH removal AS (
       UPDATE installation i SET key_removed_at = now()
        WHERE i.key_removed_at IS NULL
          AND (EXISTS (SELECT FROM texts WHERE kept_until > now())
            OR EXISTS (SELECT FROM event_marks WHERE kept_until > now())
            OR EXISTS (
              SELECT FROM (VALUES (1007, i.process_days), (4001, i.network_days),
                                  (3002, i.logon_days)) AS c (class_uid, days)
                JOIN acts a ON a.class_uid = c.class_uid
                 AND a.last_seen > now() - make_interval(hours => 24 * LEAST(c.days, 365))))
       RETURNING i.key_removed_at AS at, i.key_removed_at + interval '720 hours' AS deletion)
     INSERT INTO notices (kind, function, once_key, numbers, created_at, send_from)
     SELECT n.kind, 'triage', removal.at::text,
            jsonb_build_object('deletion_day', (removal.deletion AT TIME ZONE 'UTC')::date),
            removal.at, n.send_from
       FROM removal, LATERAL (VALUES
              ('key_removed', removal.at),
              ('deletion_near', removal.deletion - interval '168 hours')) AS n (kind, send_from)
      ORDER BY n.send_from`,
  );
}

/**
 * A start with a key clears the date, and of its notices the one not yet sent is not sent. Which one
 * that is, only ingest knows, so both are withdrawn: it changes nothing for one it sent.
 *
 * - `in time`: a date younger than 30 days, with the periods and in their transaction. The key is back
 *   before the deletion, so nothing that a failure does to `deleteAllExpired()` after it may leave the
 *   date standing, and everything to go on its day.
 * - `late`: whatever date is left once `deleteAllExpired()` has gone by it. A key that is back later
 *   than 30 days, on a server that was down on that day or was restored from an old backup, brings back
 *   nothing of what was kept.
 */
export async function clearRemoval(client: pg.ClientBase, back: "in time" | "late"): Promise<void> {
  const which =
    back === "in time"
      ? "key_removed_at > now() - interval '720 hours'"
      : "key_removed_at IS NOT NULL";
  await client.query(
    `WITH cleared AS (
       UPDATE installation SET key_removed_at = NULL WHERE ${which} RETURNING true)
     UPDATE notices SET withdrawn_at = now()
      WHERE kind IN ('key_removed', 'deletion_near') AND withdrawn_at IS NULL
        AND EXISTS (SELECT FROM cleared)`,
  );
}

/** The rows whose end is another under the new periods. Each table's trigger writes the end; the
 *  statements only choose the rows. */
async function rewriteEnds(client: pg.ClientBase, days: readonly number[]): Promise<void> {
  for (const [i, classUid] of [1007, 4001, 3002].entries()) {
    await client.query(
      `UPDATE texts SET kept_until = kept_until
        WHERE class_uid = $1
          AND kept_until <> arrived_at + make_interval(hours => 24 * LEAST($2::integer,
                CASE WHEN state = 'rated' AND rating IN ('medium', 'high') THEN 365 ELSE 30 END))`,
      [classUid, days[i]],
    );
    await client.query(
      `UPDATE event_marks SET kept_until = kept_until
        WHERE class_uid = $1 AND text_id IS NULL
          AND kept_until <> arrived_at + make_interval(hours => 24 * LEAST($2::integer, 30))`,
      [classUid, days[i]],
    );
  }
}

/** Calls `delete_expired()` until a call deletes nothing: each is a transaction of its own and
 *  bounded, and a server restored from an old backup has more than one call's (triage_ac_015). */
export async function deleteAllExpired(client: pg.ClientBase): Promise<void> {
  for (;;) {
    const r = await client.query<{ gone: string }>(
      `SELECT texts_gone + maps_gone + marks_gone + acts_gone + copies_gone AS gone
         FROM delete_expired()`,
    );
    if (Number(r.rows[0]?.gone ?? 0) === 0) return;
  }
}
