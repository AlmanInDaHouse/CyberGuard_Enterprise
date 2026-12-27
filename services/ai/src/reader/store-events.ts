import type { Logger as ClickHouseLogger } from "@clickhouse/client";
import type pg from "pg";

// The service's own copy of what ingest's and the api's `store-events.ts` do.

/** Where the stores' troubles are logged (pino's `Logger` satisfies it). */
export interface StoreLog {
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
 * The ClickHouse client's own logger: the client's default writes an error's message to the console,
 * and ClickHouse can quote in it a value of a query. This one logs the client's module and message
 * with the error's name, code and type, and never the error's message or the call's arguments.
 */
export function clickHouseLogger(log: StoreLog): new () => ClickHouseLogger {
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
 * Listen to the pool's lost connections, so that none ends the process: a client's connection that
 * ends, PostgreSQL restarting or unreachable, is an `error` event of the client, idle or checked
 * out, and of the pool when the client was idle; without a listener each would be an uncaught
 * exception. The query that needed the connection fails where it is made.
 */
export function watchPool(pool: pg.Pool, log?: StoreLog): void {
  pool.on("connect", (client) => {
    client.on("error", (err) =>
      log?.warn({ event: "pg_connection_lost", ...errorFields(err) }, "postgres connection lost"),
    );
  });
  // The pool re-emits an idle client's error, which the client's listener has logged.
  pool.on("error", () => {});
}
