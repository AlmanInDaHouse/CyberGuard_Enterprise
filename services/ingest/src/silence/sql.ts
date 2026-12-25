import type pg from "pg";

// SPEC-036 — what the scan's steps and the daily summary share of their SQL. `a` is the agent's row.

/** A computer always on: an admin's word for it, or else a server (Amendment 2026-12-25 §2, §5). */
export const ALWAYS_ON = "COALESCE(a.always_on, a.host_kind = 'server', false)";

/** A time as a text: ISO 8601, in UTC, to the microsecond, which a cast reads back whole. */
export const isoOf = (time: string) =>
  `to_char(${time} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')`;

/** Runs `work` in a transaction, rolled back when it gives null or fails. */
export async function inTransaction<T>(
  pool: pg.Pool,
  work: (client: pg.PoolClient) => Promise<T | null>,
): Promise<T | null> {
  const client = await pool.connect();
  let broken = false;
  try {
    await client.query("BEGIN");
    const result = await work(client);
    await client.query(result === null ? "ROLLBACK" : "COMMIT");
    return result;
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {
      broken = true;
    });
    throw err;
  } finally {
    client.release(broken);
  }
}

/** Locks the agents' rows until the transaction ends, in one order, whoever scans. */
export async function lockAgents(client: pg.PoolClient, agentIds: string[]): Promise<void> {
  await client.query(
    "SELECT 1 FROM agents WHERE agent_id = ANY($1::uuid[]) ORDER BY agent_id FOR UPDATE",
    [agentIds],
  );
}
