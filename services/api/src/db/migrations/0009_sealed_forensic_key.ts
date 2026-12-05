import { type Kysely, sql } from "kysely";

/**
 * SPEC-028 §Operational §6 (ADR-0022 Amendment 2026-12-05 (SPEC-028)) — the forensic key
 * sealed in the api's process: the api converts, at its start and as its runtime role, a key
 * pgcrypto wrote into a sealed value. Run as `cg_api_owner`, in the transaction Kysely runs
 * every pending migration in, after 0008_dashboard. Run again, it changes nothing: the
 * function is replaced, the trigger made again and the grant given again.
 *
 * - `forensic_key_private_key_conversion`, a `BEFORE UPDATE` trigger created in every
 *   database: it refuses an update of `forensic_key` unless the old `private_key` begins with
 *   0xc3, the first byte of every value pgcrypto wrote, the new one begins with 0x01, a sealed
 *   value's version, and every other column of the row is unchanged. Its function, which this
 *   role owns, resolves nothing through the search path. So a sealed key is never replaced by
 *   an update, the owner's own included, while the trigger stands.
 * - `cg_api` gains `UPDATE (private_key)` on `forensic_key`, when the role exists
 *   (0007_runtime_grants): with the trigger, it can convert the key once and never replace it,
 *   and still has no `DELETE`. The TOTP secrets need no new grant: `cg_api` already updates
 *   `users` and `invitations.pending_totp_secret`.
 */
export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    CREATE OR REPLACE FUNCTION forensic_key_private_key_conversion() RETURNS trigger
      LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
    BEGIN
      IF substring(OLD.private_key FROM 1 FOR 1) = '\\xc3'::bytea
         AND substring(NEW.private_key FROM 1 FOR 1) = '\\x01'::bytea
         AND (to_jsonb(NEW) - 'private_key') = (to_jsonb(OLD) - 'private_key') THEN
        RETURN NEW;
      END IF;
      RAISE EXCEPTION 'forensic_key: only the conversion of a key pgcrypto wrote to a sealed value is allowed'
        USING ERRCODE = 'P0001';
    END
    $$
  `.execute(db);
  await sql`DROP TRIGGER IF EXISTS forensic_key_private_key_conversion ON forensic_key`.execute(db);
  await sql`
    CREATE TRIGGER forensic_key_private_key_conversion BEFORE UPDATE ON forensic_key
      FOR EACH ROW EXECUTE FUNCTION forensic_key_private_key_conversion()
  `.execute(db);
  await sql`
    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cg_api') THEN
        GRANT UPDATE (private_key) ON forensic_key TO cg_api;
      END IF;
    END
    $$
  `.execute(db);
}

export async function down(db: Kysely<unknown>): Promise<void> {
  await sql`
    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cg_api') THEN
        REVOKE UPDATE (private_key) ON forensic_key FROM cg_api;
      END IF;
    END
    $$
  `.execute(db);
  await sql`DROP TRIGGER IF EXISTS forensic_key_private_key_conversion ON forensic_key`.execute(db);
  await sql`DROP FUNCTION IF EXISTS forensic_key_private_key_conversion()`.execute(db);
}
