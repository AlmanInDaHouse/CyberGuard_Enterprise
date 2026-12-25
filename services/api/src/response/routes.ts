import type { FastifyInstance, FastifyRequest } from "fastify";
import { requestContext } from "../auth/context.js";
import {
  makeRequireCsrf,
  makeRequireIdParam,
  makeRequireRole,
  makeRequireSession,
} from "../auth/prehandlers.js";
import { parseBody } from "../auth/schemas.js";
import type { RequestContext } from "../auth/service.js";
import { redactedError } from "../log-redaction.js";
import type { Services } from "../services.js";
import { HostsBody, KillBody, type ResponseService, createResponseService } from "./service.js";

/**
 * SPEC-037 §Data contracts §7 — the response's routes, an admin's and an analyst's. The checks run
 * in SPEC-008's order, as `onRequest` hooks before the body is read: the session (401), the role
 * (403, with its `access.denied` row), the CSRF token on an order (403), the `:id`, canonical or
 * 404; then the body, by its strict schema (400), and the user's fresh code (403 `totp_rejected`,
 * 429). Every route answers `Cache-Control: no-store`.
 */
export function registerResponseRoutes(
  app: FastifyInstance,
  services: Services,
  response: ResponseService = createResponseService(services),
): void {
  const requireSession = makeRequireSession(services);
  const requireOrderer = makeRequireRole("admin", "analyst");
  const requireCsrf = makeRequireCsrf();
  const requireId = makeRequireIdParam();
  const config = { noStore: true };

  const ctxOf = (req: FastifyRequest): RequestContext =>
    requestContext(req, services.trustedProxies);
  const idOf = (req: FastifyRequest): string => (req.params as { id: string }).id;

  for (const action of ["isolate", "release"] as const) {
    app.post(
      `/v1/response/${action}`,
      { config, onRequest: [requireSession, requireOrderer, requireCsrf] },
      async (req) =>
        response.orderHosts(action, parseBody(HostsBody, req.body), ctxOf(req), (err) =>
          req.log.error({ error: redactedError(err.cause) }, "store unavailable"),
        ),
    );
  }

  app.post(
    "/v1/response/kill",
    { config, onRequest: [requireSession, requireOrderer, requireCsrf] },
    async (req, reply) => {
      const order = await response.orderKill(parseBody(KillBody, req.body), ctxOf(req));
      return reply.code(201).send(order);
    },
  );

  app.get(
    "/v1/response/orders",
    { config, onRequest: [requireSession, requireOrderer] },
    async (req) => response.listOrders(req.query, ctxOf(req)),
  );

  app.get(
    "/v1/response/orders/:id",
    { config, onRequest: [requireSession, requireOrderer, requireId] },
    async (req) => response.getOrder(idOf(req), ctxOf(req)),
  );
}
