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
