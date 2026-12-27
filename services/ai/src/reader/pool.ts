import pg from "pg";
import { type StoreLog, watchPool } from "./store-events.js";

/** How long a query waits for a connection, whether PostgreSQL gives none or the pool is busy. */
const CONNECTION_TIMEOUT_MS = 5000;
/** The server cancels a statement that runs this long. A batch's longest takes well under 1 s. */
const STATEMENT_TIMEOUT_MS = 30_000;
/** The client gives up on a peer that says nothing, after the server's own ceiling. */
const QUERY_TIMEOUT_MS = 35_000;
/**
 * The server ends a transaction in which nothing is said for so long. A reader that hangs inside one
 * would hold the rows that `delete_expired()` has to delete, which ingest calls each minute. Between two
 * statements a batch writes its texts, which takes a few seconds at most.
 */
const IDLE_IN_TRANSACTION_MS = 60_000;

/**
 * The reader's pool, as `cg_ai`. With no bound a connection that died without a word would hold the
 * reader for ever; with one the query fails, the cursor stays and the reader tries again (SPEC-039
 * §Operational §5).
 */
export function createPool(
  connectionString: string,
  log?: StoreLog,
  options: { idleInTransactionMs?: number } = {},
): pg.Pool {
  const pool = new pg.Pool({
    connectionString,
    connectionTimeoutMillis: CONNECTION_TIMEOUT_MS,
    statement_timeout: STATEMENT_TIMEOUT_MS,
    query_timeout: QUERY_TIMEOUT_MS,
    idle_in_transaction_session_timeout: options.idleInTransactionMs ?? IDLE_IN_TRANSACTION_MS,
  });
  watchPool(pool, log);
  return pool;
}

/**
 * `use` in one transaction: all of it or nothing. A connection whose rollback fails is thrown away
 * and not given back with a transaction open.
 */
export async function inTransaction<T>(
  pool: pg.Pool,
  use: (client: pg.PoolClient) => Promise<T>,
): Promise<T> {
  const client = await pool.connect();
  let broken: Error | undefined;
  try {
    await client.query("BEGIN");
    const result = await use(client);
    await client.query("COMMIT");
    return result;
  } catch (err) {
    try {
      await client.query("ROLLBACK");
    } catch (rollbackErr) {
      broken = rollbackErr as Error;
    }
    throw err;
  } finally {
    client.release(broken);
  }
}
