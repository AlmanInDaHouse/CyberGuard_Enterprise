import { type Kysely, sql } from "kysely";

/**
 * SPEC-037 §Data contracts §6 (ADR-0022 Amendment 2026-12-25 (SPEC-037)) — the command key, with
 * which the api signs what it orders the agents. Run as `cg_api_owner`, in the transaction Kysely
 * runs every pending migration in, after 0009_sealed_forensic_key. Run again, it changes nothing.
 *
 * - `command_key`, one row on the model of `forensic_key` (0003): the private key's PKCS#8 in
 *   base64, sealed in the api's process (SPEC-028; `src/response/key.ts` makes it at the api's
 *   first start), and the 32 raw bytes of the public key, which each endpoint's administrator
 *   gives the agent's setup.
 * - `cg_api` has `SELECT` and `INSERT` on it, when the role exists (0007_runtime_grants): the
 *   running api makes the key once and never changes it, since no legacy value has to be
 *   converted. No other role has a right on it, so ingest cannot read it.
 */
export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    CREATE TABLE IF NOT EXISTS command_key (
      id          smallint    PRIMARY KEY DEFAULT 1 CHECK (id = 1),
      private_key bytea       NOT NULL,   -- PKCS#8 (base64) sealed by the api (SPEC-028); NEVER plaintext
      public_key  bytea       NOT NULL CHECK (octet_length(public_key) = 32),
      created_at  timestamptz NOT NULL DEFAULT now()
    )
  `.execute(db);
  await sql`
    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cg_api') THEN
        GRANT SELECT, INSERT ON command_key TO cg_api;
      END IF;
    END
    $$
  `.execute(db);
}

export async function down(db: Kysely<unknown>): Promise<void> {
  await sql`DROP TABLE IF EXISTS command_key`.execute(db);
}
