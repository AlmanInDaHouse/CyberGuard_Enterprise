import type { Logger as ClickHouseLogger } from "@clickhouse/client";
import type { Redis } from "ioredis";
import type pg from "pg";

/** Where a store's lost connection is logged (pino's `Logger` satisfies it). */
export interface StoreLog {
  warn(obj: Record<string, unknown>, msg: string): void;
  info(obj: Record<string, unknown>, msg: string): void;
}

/** Where the ClickHouse client's warnings and errors are logged (pino's `Logger` satisfies it). */
export interface ClientLog {
  warn(obj: Record<string, unknown>, msg: string): void;
  error(obj: Record<string, unknown>, msg: string): void;
}

/** An error's name, code and type, for a log line: never its message, which may quote a row. */
export function errorFields(err: unknown): Record<string, unknown> {
  const e = (err ?? {}) as { name?: unknown; code?: unknown; type?: unknown };
  return {
    err_name: typeof e.name === "string" ? e.name : null,
    err_code: typeof e.code === "string" || typeof e.code === "number" ? String(e.code) : null,
    err_type: typeof e.type === "string" ? e.type : null,
  };
}

/**
 * The ClickHouse client's own logger (SPEC-020 §Operational §7): the client's default
 * writes an error's message to the console, and ClickHouse quotes in it the row an insert
 * could not take, a logon's user name or a process's command line. This one logs the
 * client's module and message with the error's name, code and type, and never the error's
 * message or the call's arguments.
 */
export function clickHouseLogger(log: ClientLog): new () => ClickHouseLogger {
  return class implements ClickHouseLogger {
    trace(): void {}
    debug(): void {}
    info(): void {}
    warn(params: { module: string; message: string; err?: Error }): void {
      log.warn(
        { event: "clickhouse_client", module: params.module, ...errorFields(params.err) },
        params.message,
      );
    }
    error(params: { module: string; message: string; err: Error }): void {
      log.error(
        { event: "clickhouse_client", module: params.module, ...errorFields(params.err) },
        params.message,
      );
    }
  };
}

/**
 * Listen to the pool's lost connections, so that none ends the process: a client's
 * connection that ends, Postgres restarting or unreachable, is an `error` event of the
 * client, idle or checked out, and of the pool when the client was idle; without a listener
 * each would be an uncaught exception. Each is logged from the client's listener (a client
 * whose socket errors and then ends logs twice); the query that needed the connection
 * fails where it is made.
 */
export function watchPool(pool: pg.Pool, log?: StoreLog): void {
  pool.on("connect", (client) => {
    client.on("error", (err) =>
      log?.warn({ event: "pg_connection_lost", error: err.message }, "postgres connection lost"),
    );
  });
  // The pool re-emits an idle client's error, which the client's listener has logged.
  pool.on("error", () => {});
}

/**
 * Listen to the Redis client's connection errors, which ioredis emits at each failed
 * reconnection, and would print as unhandled: logged once when Redis becomes unreachable and
 * once when it is reachable again; the commands' failures reach their callers.
 */
export function watchRedis(redis: Redis, log?: StoreLog): void {
  let down = false;
  redis.on("error", (err) => {
    if (down) return;
    down = true;
    log?.warn({ event: "redis_unreachable", error: err.message }, "redis unreachable");
  });
  redis.on("ready", () => {
    if (!down) return;
    down = false;
    log?.info({ event: "redis_reachable" }, "redis reachable again");
  });
}
