import { type ClickHouseClient, createClient } from "@clickhouse/client";
import pg from "pg";
import type { DetectConfig } from "./types.js";

// Debt #25: a detection cycle runs on the service's Postgres pool and ClickHouse client when
// its config carries them, as the production driver's does (ADR-0012 Amendment 2026-06-07,
// "It shares the already-constructed services clients"), and leaves them open. Without them,
// as in the tests' and the marquee's explicit cycles, each call opens a client of its own and
// ends it.

/** Run `use` on the cycle's Postgres pool. */
export async function withPool<T>(
  config: DetectConfig,
  use: (pool: pg.Pool) => Promise<T>,
): Promise<T> {
  if (config.stores !== undefined) return use(config.stores.pool);
  const pool = new pg.Pool({ connectionString: config.ingest.INGEST_PG_URL });
  try {
    return await use(pool);
  } finally {
    await pool.end();
  }
}

/** Run `use` on the cycle's ClickHouse client. */
export async function withClickHouse<T>(
  config: DetectConfig,
  use: (ch: ClickHouseClient) => Promise<T>,
): Promise<T> {
  if (config.stores !== undefined) return use(config.stores.ch);
  const ch = createClient({
    url: config.ingest.INGEST_CH_URL,
    username: config.ingest.INGEST_CH_USER,
    password: config.ingest.INGEST_CH_PASSWORD,
    database: config.ingest.INGEST_CH_DB,
  });
  try {
    return await use(ch);
  } finally {
    await ch.close();
  }
}
