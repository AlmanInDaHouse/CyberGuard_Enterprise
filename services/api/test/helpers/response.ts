import pg from "pg";
import type { Config } from "../../src/config.js";
import { runMigrations } from "../../src/db/migrate.js";

// SPEC-037 — the response channel's fixtures for the api's tests.

/** A database of a test's own in the suite's Postgres, at the api's latest schema. */
export async function throwawayDatabase(
  config: Config,
  name: string,
): Promise<{ url: string; drop: () => Promise<void> }> {
  const admin = async (statement: string) => {
    const client = new pg.Client({ connectionString: config.API_PG_URL });
    await client.connect();
    try {
      await client.query(statement);
    } finally {
      await client.end();
    }
  };
  const drop = () => admin(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
  await drop();
  await admin(`CREATE DATABASE ${name}`);
  const url = new URL(config.API_PG_URL);
  url.pathname = `/${name}`;
  await runMigrations({ API_PG_URL: url.toString() });
  return { url: url.toString(), drop };
}

export interface ChannelAgent {
  orgId: string;
  hostname?: string;
  /** The pin it reports; `null` for none. Absent, the agent never had the channel. */
  keyId?: string | null;
  /** The last sequence it accepted; 0 by default. */
  sequence?: number;
  isolation?: string;
  isolationSince?: string | null;
  revoked?: boolean;
}

/** An agent of `orgId` whose response columns are as ingest writes them (migration 0015). */
export async function seedAgent(pool: pg.Pool, a: ChannelAgent): Promise<string> {
  const id = globalThis.crypto.randomUUID();
  const channel = a.keyId !== undefined;
  await pool.query(
    `INSERT INTO ingest.agents
            (agent_id, org_id, pubkey, cert_pem, expires_at, hostname, revoked_at,
             command_key_id, command_sequence, isolation, isolation_since, command_state_at)
     VALUES ($1, $2, '\\x00', 'c', now() + interval '90 days', $3,
             CASE WHEN $4 THEN now() END, $5, $6, $7, $8, CASE WHEN $9 THEN now() END)`,
    [
      id,
      a.orgId,
      a.hostname ?? `host-${id.slice(0, 8)}`,
      a.revoked ?? false,
      a.keyId ?? null,
      channel ? (a.sequence ?? 0) : null,
      channel ? (a.isolation ?? "none") : null,
      a.isolationSince ?? null,
      channel,
    ],
  );
  return id;
}
