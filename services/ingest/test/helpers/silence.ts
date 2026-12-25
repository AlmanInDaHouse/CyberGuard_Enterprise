import pg from "pg";
import { expect } from "vitest";
import type { Config } from "../../src/config.js";
import { runPgMigrations } from "../../src/db/migrate.js";
import type { HostState } from "../../src/schemas.js";
import { createPgDatabase, dropPgDatabase, pgDatabaseUrl } from "./throwaway.js";

// SPEC-036 — the silent agents' fixtures. A scan reads every org's agents, so each test file that
// scans has a Postgres database of its own, where its agents are the only ones; ClickHouse and
// Redis are the suite's. Times are set relative to the database's `now()`: to move an agent's
// `last_seen` back is to let the database's time go by.

export interface SilenceDatabase {
  config: Config;
  pool: pg.Pool;
  drop(): Promise<void>;
}

/** A database at ingest's latest migration, and a pool on it. */
export async function silenceDatabase(base: Config, name: string): Promise<SilenceDatabase> {
  const database = `silent_${name}_${Date.now()}`;
  await createPgDatabase(base.INGEST_PG_URL, database);
  const config = { ...base, INGEST_PG_URL: pgDatabaseUrl(base.INGEST_PG_URL, database) };
  await runPgMigrations(config);
  const pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
  pool.on("error", () => {});
  return {
    config,
    pool,
    async drop() {
      await pool.end();
      await dropPgDatabase(base.INGEST_PG_URL, database);
    },
  };
}

/** A `host_state` of §1's form: a workstation up for a day, its agent with it. */
export function hostState(members: Partial<HostState> = {}): HostState {
  return { kind: "workstation", windows_seconds: 86_400, agent_seconds: 86_400, ...members };
}

/** The columns of an agent's row that a request writes of its silences. */
export interface SilenceColumns {
  host_kind: string | null;
  leaving: string | null;
  last_silence_leaving: string | null;
  last_silence_ended: string | null;
  last_silence_taken: boolean | null;
  /** The two ends of the last silence, in seconds before the database's present: read with `about`. */
  since_ago: number | null;
  until_ago: number | null;
}

export async function silenceColumnsOf(pool: pg.Pool, agentId: string): Promise<SilenceColumns> {
  const r = await pool.query<SilenceColumns>(
    `SELECT host_kind, leaving, last_silence_leaving, last_silence_ended, last_silence_taken,
            extract(epoch FROM now() - last_silence_since)::float8 AS since_ago,
            extract(epoch FROM now() - last_silence_until)::float8 AS until_ago
       FROM agents WHERE agent_id = $1`,
    [agentId],
  );
  const row = r.rows[0];
  if (row === undefined) throw new Error(`no agent ${agentId}`);
  return row;
}

/** Lets `seconds` go by since the agent was last heard. */
export async function silentFor(pool: pg.Pool, agentId: string, seconds: number): Promise<void> {
  await pool.query(
    "UPDATE agents SET last_seen = now() - make_interval(secs => $2) WHERE agent_id = $1",
    [agentId, seconds],
  );
}

/** `seconds` give or take 5, for what a test reads some moments after it set it. */
export const about = (seconds: number): number => expect.closeTo(seconds, -1) as number;
