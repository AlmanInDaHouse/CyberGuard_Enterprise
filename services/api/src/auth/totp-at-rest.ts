import type { Pool } from "pg";
import {
  LEGACY_FIRST_BYTE,
  SEALED_CONTEXTS,
  type SealedLog,
  type SealingKey,
  deriveSealingKey,
  openLegacyValue,
  openValue,
  sealValue,
} from "../sealed.js";

// SPEC-028 — the TOTP secrets at rest: a user's `users.totp_secret` and an open invitation's
// `invitations.pending_totp_secret`, each sealed in the api's process under the key derived
// from API_DB_ENC_PASSPHRASE and bound to its user (§Data contracts §2), and the conversion,
// at the api's start, of the values pgcrypto wrote (§Operational §2).

/** The TOTP secrets' key (§Data contracts §1), derived once a process. */
export function totpSealingKey(passphrase: string): Promise<SealingKey> {
  return deriveSealingKey(passphrase, SEALED_CONTEXTS.totpSecret);
}

/** The two columns that hold a TOTP secret, each with its row's key. */
const COLUMNS = [
  { table: "users", column: "totp_secret", key: "user_id" },
  { table: "invitations", column: "pending_totp_secret", key: "invitation_id" },
] as const;

/**
 * Convert every TOTP secret pgcrypto wrote (§Operational §2, items 2 and 3): each is opened in
 * this process, sealed for its user, and written over the value read; then the row is read
 * again and opened as a sealed value, whether this instance or another converted it. A value
 * the reader refuses is left as stored, and a line names the table and the user (§3). One line
 * per table counts the values converted.
 */
export async function convertTotpSecrets(
  pool: Pool,
  passphrase: string,
  log: SealedLog,
): Promise<void> {
  const key = await totpSealingKey(passphrase);
  const legacy = Buffer.from([LEGACY_FIRST_BYTE]);
  for (const c of COLUMNS) {
    const found = await pool.query<{ id: string; user_id: string; value: Buffer }>(
      `SELECT ${c.key} AS id, user_id, ${c.column} AS value FROM ${c.table}
        WHERE substring(${c.column} FROM 1 FOR 1) = $1`,
      [legacy],
    );
    let converted = 0;
    for (const row of found.rows) {
      const plaintext = openLegacyValue(row.value, passphrase);
      if (!plaintext) {
        log.warn(
          { event: "sealed_conversion_refused", table: c.table, user_id: row.user_id },
          `${c.table}: a TOTP secret pgcrypto wrote is refused and left as stored`,
        );
        continue;
      }
      const changed = await pool.query(
        `UPDATE ${c.table} SET ${c.column} = $1 WHERE ${c.key} = $2 AND ${c.column} = $3`,
        [sealValue(key, plaintext, row.user_id), row.id, row.value],
      );
      converted += changed.rowCount ?? 0;
      const again = await pool.query<{ value: Buffer | null }>(
        `SELECT ${c.column} AS value FROM ${c.table} WHERE ${c.key} = $1`,
        [row.id],
      );
      const now = again.rows[0]?.value;
      if (now) {
        const opened = openValue(key, now, row.user_id);
        if (!opened.ok) {
          log.warn(
            {
              event: "sealed_conversion_refused",
              table: c.table,
              user_id: row.user_id,
              reason: opened.reason,
            },
            `${c.table}: a converted TOTP secret does not open`,
          );
        }
      }
    }
    log.info(
      { event: "sealed_conversion", table: c.table, converted },
      `${c.table}: ${converted} value(s) converted from pgcrypto's format`,
    );
  }
}
