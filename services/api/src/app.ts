import cookie from "@fastify/cookie";
import Fastify, { type FastifyInstance, type FastifyServerOptions } from "fastify";
import { registerAiRoutes } from "./ai/routes.js";
import { appendAudit } from "./auth/audit.js";
import { requestContext } from "./auth/context.js";
import { registerAuthRoutes } from "./auth/routes.js";
import { registerCommandLineRoutes } from "./command-lines/routes.js";
import { registerDetectionRoutes } from "./detection/routes.js";
import {
  AuthError,
  BadRequestError,
  ConflictError,
  ForbiddenError,
  NotFoundError,
  QueryLimitError,
  RateLimitError,
  StoreUnavailableError,
} from "./errors.js";
import { EXPLORE_LIMITS, type ExploreLimits, registerExploreRoutes } from "./explore/routes.js";
import { registerFleetRoutes } from "./fleet/routes.js";
import { redactedError, serializeRequest } from "./log-redaction.js";
import { registerOverviewRoutes } from "./overview/routes.js";
import { registerReadRoutes } from "./read/routes.js";
import { registerResponseRoutes } from "./response/routes.js";
import type { Services } from "./services.js";
import { fromStore } from "./stores.js";
import { registerTriageRoutes } from "./triage/routes.js";

type LoggerOpt = FastifyServerOptions["logger"];

/** What a test may set: the explorer's limits, lowered to reach them (SPEC-032 §Data contracts
 *  §6). */
export interface AppOptions {
  exploreLimits?: Partial<ExploreLimits>;
}

/** The logger's options with the request written as its path alone, its query string never
 *  (SPEC-032 §Operational §5). */
function withRedaction(logger: LoggerOpt): LoggerOpt {
  if (logger === false || logger === undefined) return logger;
  const options = logger === true ? {} : logger;
  return {
    ...options,
    serializers: { ...options.serializers, req: serializeRequest },
  };
}

declare module "fastify" {
  interface FastifyContextConfig {
    /** The route answers `Cache-Control: no-store`, whatever its status (SPEC-026 §3). */
    noStore?: boolean;
    /** An error on the route is logged with its type, its code and its frames, never its
     *  message, which can quote a value the request searched for (SPEC-032 §Operational §5). */
    quietErrors?: boolean;
  }
}

/** What a log line may say about an error: its type, code, message and stack, never the
 *  rest of the object. A Postgres error's `detail` can quote a whole row, and a `users`
 *  row holds a password hash and an encrypted TOTP secret (SPEC-009 Amendment
 *  2026-10-14 §4). Logged under `error`, not `err`: pino's `err` serializer would
 *  replace `type` with this object's own constructor name. */
function loggable(err: unknown): Record<string, unknown> {
  if (!(err instanceof Error)) return { type: typeof err };
  const { code } = err as { code?: unknown };
  return { type: err.name, code, message: err.message, stack: err.stack };
}

/**
 * Once `app` closes, each answer also ends its connection. Fastify says so only to the requests
 * that arrive from then on; the connection of one already in flight would hold the close for the
 * keep-alive time, 72 s, and Docker kills a container 10 s after its stop.
 */
function endConnectionsOnClose(app: FastifyInstance): void {
  let closing = false;
  app.addHook("preClose", async () => {
    closing = true;
  });
  app.addHook("onSend", async (_req, reply) => {
    if (closing) reply.header("connection", "close");
  });
}

/**
 * Build the human-facing API (SPEC-008). User-facing only — NO agent mTLS (that
 * is services/ingest's boundary, ADR-0014 §3). `@fastify/cookie` backs the opaque
 * session cookie. The error handler maps the error taxonomy to status codes:
 * AuthError→401, RateLimitError→429, ForbiddenError→403 (RBAC/CSRF, a refused code),
 * BadRequestError→400 and StoreUnavailableError→503 (SPEC-009 Amendment
 * 2026-10-14), NotFoundError→404 and ConflictError→409 (SPEC-008 Amendment
 * 2026-10-15), QueryLimitError→422 (SPEC-032 §Data contracts §4, a 429's `busy` too).
 * A 422 and a 5xx are logged with their cause, on the explorer's, the command lines' and the
 * AI's routes without its message; no body carries internal detail. A request's line holds its
 * path, never its query string (SPEC-032 §Operational §5).
 * Each request gets a UUID as its id, the `reqId` of its log lines and the
 * `correlation_id` of its audit rows; an id the client sends is ignored.
 */
export function buildApp(
  services: Services,
  logger: LoggerOpt = false,
  options: AppOptions = {},
): FastifyInstance {
  const app = Fastify({
    logger: withRedaction(logger),
    genReqId: () => globalThis.crypto.randomUUID(),
    requestIdHeader: false,
  });
  app.register(cookie);
  endConnectionsOnClose(app);

  // SPEC-026 §Data contracts §3: every route of its tables answers `Cache-Control: no-store`,
  // its refusals included; a route declares it with `config: { noStore: true }`.
  app.addHook("onSend", async (req, reply) => {
    if (req.routeOptions.config?.noStore) reply.header("cache-control", "no-store");
  });

  app.setErrorHandler(async (err, req, reply) => {
    // What a line may say of an error on this route: on a `quietErrors` one, never its message.
    const describe = req.routeOptions.config?.quietErrors ? redactedError : loggable;
    if (err instanceof AuthError) return reply.code(401).send({ error: err.code });
    if (err instanceof RateLimitError) return reply.code(429).send({ error: err.code });
    if (err instanceof QueryLimitError) {
      req.log.warn({ error: describe(err) }, "query stopped at a limit");
      return reply.code(422).send({ error: err.code });
    }
    if (err instanceof ForbiddenError) {
      // SPEC-008 Amendment 2026-10-16 item 1: a role or CSRF refusal of a session's
      // principal writes its row; the request is refused either way. A refused code has no
      // reason here: its service wrote the act's own row (SPEC-037 §Operational §2).
      const session = req.authSession;
      const reason = err.reason;
      if (reason && session) {
        const ctx = requestContext(req, services.trustedProxies);
        try {
          await fromStore(() =>
            appendAudit(services.pg, {
              userId: session.user_id,
              orgId: session.org_id,
              action: "access.denied",
              outcome: "denied",
              sourceIp: ctx.sourceIp,
              correlationId: ctx.correlationId,
              detail: { reason, route: `${req.method} ${req.routeOptions.url}` },
            }),
          );
        } catch (cause) {
          // The row cannot be written: every failure of the write is the store's.
          const store = cause instanceof StoreUnavailableError ? cause.cause : cause;
          req.log.error({ error: describe(store) }, "store unavailable");
          return reply.code(503).send({ error: "unavailable" });
        }
      }
      return reply.code(403).send({ error: err.code });
    }
    if (err instanceof BadRequestError) return reply.code(400).send({ error: err.code });
    if (err instanceof NotFoundError) return reply.code(404).send({ error: "not_found" });
    if (err instanceof ConflictError) return reply.code(409).send({ error: err.code });
    if (err instanceof StoreUnavailableError) {
      req.log.error({ error: describe(err.cause) }, "store unavailable");
      return reply.code(503).send({ error: err.code });
    }
    // An error Fastify raises with its own status keeps it; anything else is a 500.
    const statusCode = (err as { statusCode?: number }).statusCode;
    const code = typeof statusCode === "number" ? statusCode : 500;
    if (code >= 500) req.log.error({ error: describe(err) }, "request failed");
    // A body Fastify cannot read keeps Fastify's 4xx (SPEC-008 Amendment 2026-10-15
    // item 2): 400, 413 or 415.
    return reply.code(code).send({ error: code < 500 ? "bad_request" : "internal" });
  });

  // SPEC-032 §Operational §5: a request no route takes is answered without a line of its own.
  // Fastify's answer would log its URL, the query string included, and send it back.
  app.setNotFoundHandler(async (_req, reply) => reply.code(404).send({ error: "not_found" }));

  // SPEC-023 §Data contracts §2 (debt #20): the container's health check. It calls
  // nothing, so it answers while a store is unreachable.
  app.get("/health", async () => ({ status: "ok" }));
  registerAuthRoutes(app, services);
  registerReadRoutes(app, services);
  registerTriageRoutes(app, services);
  registerFleetRoutes(app, services);
  registerExploreRoutes(app, services, { ...EXPLORE_LIMITS, ...options.exploreLimits });
  registerCommandLineRoutes(app, services);
  registerDetectionRoutes(app, services);
  registerOverviewRoutes(app, services);
  registerResponseRoutes(app, services);
  registerAiRoutes(app, services);
  return app;
}
