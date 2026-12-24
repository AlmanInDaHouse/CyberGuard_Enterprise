import type { ServerOptions as HttpsServerOptions } from "node:https";
import type { TLSSocket } from "node:tls";
import Fastify, { type FastifyInstance, type FastifyServerOptions } from "fastify";
import { expiredPresentedCertificate } from "./agent-request.js";
import { registerEnrollRoutes } from "./routes/enroll.js";
import { registerHeartbeatRoutes } from "./routes/heartbeat.js";
import { registerRenewRoutes } from "./routes/renew.js";
import type { Services } from "./services.js";

type LoggerOpt = FastifyServerOptions["logger"];

/**
 * NFR-003: once `app` closes, each answer also ends its connection. Fastify says so only to
 * the requests that arrive from then on; the connection of one already in flight would hold the
 * close for the keep-alive time, 72 s, and Docker kills a container 10 s after its stop.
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
 * The enrollment listener's app (FR-002): `/health` + `POST /v1/agents/enroll`. It asks
 * for no client certificate (enrollment chicken-and-egg). Over HTTPS with `https`, the
 * server certificate's options (SPEC-023 §Operational §6); plain HTTP without.
 */
export function buildEnrollApp(
  services: Services,
  logger: LoggerOpt = false,
  https?: HttpsServerOptions,
): FastifyInstance {
  const app = https ? Fastify({ logger, https }) : Fastify({ logger });
  endConnectionsOnClose(app as unknown as FastifyInstance);
  registerEnrollRoutes(app as unknown as FastifyInstance, services);
  return app as unknown as FastifyInstance;
}

/**
 * Largest heartbeat body the mTLS listener accepts: 4 MiB, so a batch of
 * 1024 events with long paths is not refused by Fastify's 1 MiB default
 * (SPEC-017 §Operational §7).
 */
export const HEARTBEAT_BODY_LIMIT_BYTES = 4 * 1024 * 1024;

/**
 * How long the mTLS listener keeps an idle connection, and says so in each answer's
 * `Keep-Alive`: 72 s, Fastify 5's default, set here because the agent's keep limit relies on
 * it (SPEC-003 Amendment 2026-12-06, item 4).
 */
export const HEARTBEAT_KEEP_ALIVE_MS = 72_000;

/**
 * mTLS listener app (FR-002): `POST /v1/agents/heartbeat` and SPEC-025's
 * `POST /v1/agents/renew`. The TLS options
 * (`requestCert` + `rejectUnauthorized` against the CA) are applied by the
 * caller via Fastify's `https` server options.
 */
export function buildHeartbeatApp(
  services: Services,
  https: HttpsServerOptions,
  logger: LoggerOpt = false,
): FastifyInstance {
  const app = Fastify({
    logger,
    https,
    bodyLimit: HEARTBEAT_BODY_LIMIT_BYTES,
    keepAliveTimeout: HEARTBEAT_KEEP_ALIVE_MS,
  });
  endConnectionsOnClose(app);
  // SPEC-003 Amendment 2026-12-06, item 5: before any other check, a request whose
  // connection presented a certificate past its notAfter ends the connection without an
  // answer, so that the agent's next connection meets the handshake's refusal.
  app.addHook("onRequest", async (req, reply) => {
    const socket = req.raw.socket as TLSSocket;
    const expired = expiredPresentedCertificate(socket, Date.now());
    if (expired === null) return;
    req.log.warn(
      { cn: expired.cn, not_after: expired.notAfter.toISOString() },
      "agent request refused: certificate expired",
    );
    reply.hijack();
    socket.destroy();
  });
  registerHeartbeatRoutes(app, services);
  registerRenewRoutes(app, services);
  return app;
}
