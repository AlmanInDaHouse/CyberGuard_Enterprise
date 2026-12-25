import pg, { type Pool, type PoolClient } from "pg";
import { StoreUnavailableError } from "./errors.js";

/** Whether an error is the server's answer, with a SQLSTATE, rather than the connection's. */
export function isServerAnswer(err: unknown): boolean {
  return err instanceof pg.DatabaseError;
}

/** An integrity violation (SQLSTATE class 23): the connection is sound. */
export function isIntegrityViolation(err: unknown): boolean {
  return isServerAnswer(err) && String((err as { code?: unknown }).code).startsWith("23");
}

/**
 * Run `work` in one transaction on one client of `pool`, a store view (`asStore`); any failure
 * rolls it back.
 * - A store failure leaves the pool with its client (SPEC-008 Amendment 2026-10-15 item 15), a
 *   statement cancelled by `statement_timeout` included; only an integrity violation (a taken
 *   address) returns the connection to the pool.
 * - A failure of the connection itself, not an answer of the server (a timeout, a reset), is not
 *   followed by a ROLLBACK, which would wait behind the query that hung: closing the connection
 *   rolls the transaction back.
 * - A COMMIT that got no answer leaves the outcome unknown, and is marked so. A COMMIT the server
 *   refused rolled back, and is not.
 */
export async function inTransaction<T>(
  pool: Pool,
  work: (db: PoolClient) => Promise<T>,
): Promise<T> {
  const db = asStore(await pool.connect());
  let broken = false;
  let committing = false;
  try {
    await db.query("BEGIN");
    const result = await work(db);
    committing = true;
    await db.query("COMMIT");
    return result;
  } catch (err) {
    const store = err instanceof StoreUnavailableError;
    const answered = store && isServerAnswer(err.cause);
    broken = store && !isIntegrityViolation(err.cause);
    if (!store || answered) await db.query("ROLLBACK").catch(() => {});
    if (committing && store && !answered) {
      Object.assign(err, { commitUncertain: true });
    }
    throw err;
  } finally {
    db.release(broken);
  }
}

/**
 * Run one store call; its failure is the store's, whatever the client threw
 * (SPEC-009 Amendment 2026-10-14 §3; SPEC-008 Amendment 2026-10-15 items 14 and
 * 15). An error the caller raises itself (an AuthError, say) is raised outside the
 * call, so it is never wrapped.
 */
export async function fromStore<T>(call: () => Promise<T>): Promise<T> {
  try {
    return await call();
  } catch (err) {
    // A call on a store view (`asStore`, a transaction's client) has already failed as the
    // store's: wrapped once, so that its cause is still the client's error.
    if (err instanceof StoreUnavailableError) throw err;
    throw new StoreUnavailableError(err);
  }
}

/**
 * A view of a store client whose every call fails as the store's: a rejection, a
 * throw, and the calls of a transaction or pipeline it returns. The auth service
 * reads Postgres and Redis through it, so a store that cannot answer on SPEC-008's
 * routes is a 503 (SPEC-008 Amendment 2026-10-15 items 14 and 15).
 */
export function asStore<T extends object>(client: T): T {
  return new Proxy(client, {
    get(target, prop, receiver) {
      const value = Reflect.get(target, prop, target);
      if (typeof value !== "function") return value;
      return (...args: unknown[]) => {
        let result: unknown;
        try {
          result = (value as (...a: unknown[]) => unknown).apply(target, args);
        } catch (err) {
          throw new StoreUnavailableError(err);
        }
        // A chained call (a pipeline's incr().expire()) stays inside the view.
        if (result === target) return receiver;
        if (result instanceof Promise) {
          return result.then(undefined, (err: unknown) => {
            throw new StoreUnavailableError(err);
          });
        }
        if (prop === "multi" || prop === "pipeline") return asStore(result as object);
        return result;
      };
    },
  });
}
