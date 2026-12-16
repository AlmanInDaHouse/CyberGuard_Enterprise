import { ClickHouseLogLevel, type Logger as ClickHouseLogger } from "@clickhouse/client";

// SPEC-032 §Operational §5: no value of a search in a line the api's process writes. The
// explorer's routes carry their filters in the query string, and an error can quote one (a
// ClickHouse error's message, a parser's), so the request line holds the path alone, and an
// error on those routes, or one the stores' clients log, is written with its type, its code
// and its stack's frames, never its message.

/** The frames of an error's stack, its `at` lines: its first line repeats the message. */
function stackFrames(err: Error): string[] {
  return (err.stack ?? "")
    .split("\n")
    .filter((line) => /^\s+at /.test(line))
    .map((line) => line.trim());
}

/** An error's type: its name, or its class's when the name is Error's (a ClickHouseError). */
function typeOf(err: Error): string {
  const ctor = err.constructor?.name;
  return err.name === "Error" && ctor ? ctor : err.name;
}

/**
 * What a log line may say about an error whose message can quote a value: its type, its code,
 * ClickHouse's name for it when it is ClickHouse's, its stack's frames, and the same of its
 * cause. Never its message, nor another member.
 */
export function redactedError(err: unknown, depth = 0): Record<string, unknown> {
  if (!(err instanceof Error)) return { type: typeof err };
  const { code, type } = err as { code?: unknown; type?: unknown };
  const out: Record<string, unknown> = {
    type: typeOf(err),
    code: typeof code === "string" || typeof code === "number" ? code : undefined,
    frames: stackFrames(err),
  };
  if (typeof type === "string" && /^[A-Z][A-Z0-9_]*$/.test(type)) out.clickhouse_type = type;
  if (err.cause !== undefined && depth < 3) out.cause = redactedError(err.cause, depth + 1);
  return out;
}

/** A URL's path, without its query string. */
export function pathOf(url: string): string {
  const at = url.indexOf("?");
  return at === -1 ? url : url.slice(0, at);
}

interface LoggedRequest {
  method?: string;
  url?: string;
  host?: string;
  ip?: string;
  socket?: { remotePort?: number } | null;
}

/** The request as Fastify's lines write it (its arrival, its completion, an error), the path in
 *  place of the URL: the rule holds for every route (§5). */
export function serializeRequest(req: LoggedRequest): Record<string, unknown> {
  return {
    method: req.method,
    url: typeof req.url === "string" ? pathOf(req.url) : undefined,
    host: req.host,
    remoteAddress: req.ip,
    remotePort: req.socket ? req.socket.remotePort : undefined,
  };
}

/** Where the ClickHouse client's lines go: the stores' log (pino's `Logger` satisfies it). */
export interface LevelLog {
  trace(obj: Record<string, unknown>, msg: string): void;
  debug(obj: Record<string, unknown>, msg: string): void;
  info(obj: Record<string, unknown>, msg: string): void;
  warn(obj: Record<string, unknown>, msg: string): void;
  error(obj: Record<string, unknown>, msg: string): void;
}

/** The client's level for the api's: its lines at the level the api logs. */
export function clickHouseLogLevel(level: string): ClickHouseLogLevel {
  switch (level) {
    case "trace":
      return ClickHouseLogLevel.TRACE;
    case "debug":
      return ClickHouseLogLevel.DEBUG;
    case "info":
      return ClickHouseLogLevel.INFO;
    case "warn":
      return ClickHouseLogLevel.WARN;
    case "silent":
      return ClickHouseLogLevel.OFF;
    default:
      return ClickHouseLogLevel.ERROR;
  }
}

/**
 * The ClickHouse client's logger: each line on `log`, with the client's module, its message (a
 * fixed text of the client's), the query's id and the error redacted. The client's own logger
 * would print the error whole on the console, a ClickHouse message that quotes a value
 * included, and its arguments.
 */
export function clickHouseLogClass(log: LevelLog): new () => ClickHouseLogger {
  type Params = { module: string; message: string; args?: Record<string, unknown>; err?: Error };
  const fields = ({ module, args, err }: Params): Record<string, unknown> => ({
    event: "clickhouse_client",
    module,
    query_id: typeof args?.query_id === "string" ? args.query_id : undefined,
    ...(err === undefined ? {} : { error: redactedError(err) }),
  });
  return class implements ClickHouseLogger {
    trace(p: Params) {
      log.trace(fields(p), p.message);
    }
    debug(p: Params) {
      log.debug(fields(p), p.message);
    }
    info(p: Params) {
      log.info(fields(p), p.message);
    }
    warn(p: Params) {
      log.warn(fields(p), p.message);
    }
    error(p: Params) {
      log.error(fields(p), p.message);
    }
  };
}
