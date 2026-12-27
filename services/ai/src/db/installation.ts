import type pg from "pg";
import type { MigrateConfig } from "./config.js";

/**
 * SPEC-039 §Data contracts §5 — what the one-shot writes at each start, after the migrations: the
 * operator's periods in `installation`, and, when one changed, the end of each row under the new
 * ones. A longer period moves an end forward as a shorter one moves it back.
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
    // The date of a removed key and its two notices are written here, in this transaction, with
    // the image and the compose (SPEC-039's pull request 5): `key_removed_at` stays as it is.
    await client.query("COMMIT");
  } catch (err) {
    // The first error is the one to report, whatever a lost connection makes of the rollback.
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  }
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
