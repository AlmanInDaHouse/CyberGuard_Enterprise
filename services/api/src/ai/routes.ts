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
import type { Services } from "../services.js";
import { CopyBody, PriceBody, SwitchBody, parsePairs } from "./params.js";
import { createAiService } from "./service.js";

/**
 * SPEC-039 §Operational §10 — the AI's routes. The marks are every role's; the state, the copies and
 * a computer's counts an admin's and an analyst's; the switch and the price an admin's. The checks
 * run in the order of the response's routes: the session (401), the role (403, with its
 * `access.denied` row), the CSRF token on a POST (403), the `:id`, canonical or 404; then the body
 * (400) and, to turn the function on, the user's fresh code (403 `totp_rejected`, 429).
 *
 * Every route answers `Cache-Control: no-store`. A line about an error of theirs has its type and
 * code and never its message, which can quote a row of the schema `ai`.
 */
export function registerAiRoutes(app: FastifyInstance, services: Services): void {
  const ai = createAiService(services);
  const requireSession = makeRequireSession(services);
  const requireAnalyst = makeRequireRole("admin", "analyst");
  const requireAdmin = makeRequireRole("admin");
  const requireCsrf = makeRequireCsrf();
  const requireId = makeRequireIdParam();
  const config = { noStore: true, quietErrors: true };

  const ctxOf = (req: FastifyRequest): RequestContext =>
    requestContext(req, services.trustedProxies);
  const idOf = (req: FastifyRequest): string => (req.params as { id: string }).id;

  app.get("/v1/ai/marks", { config, onRequest: [requireSession] }, async (req) =>
    ai.marks(parsePairs((req.query as { pairs?: unknown }).pairs), ctxOf(req)),
  );

  app.get("/v1/ai", { config, onRequest: [requireSession, requireAnalyst] }, async (req) =>
    ai.status(ctxOf(req)),
  );

  app.post(
    "/v1/ai/triage/switch",
    { config, onRequest: [requireSession, requireAdmin, requireCsrf] },
    async (req) => ai.turn(parseBody(SwitchBody, req.body), ctxOf(req)),
  );

  app.post(
    "/v1/ai/triage/price",
    { config, onRequest: [requireSession, requireAdmin, requireCsrf] },
    async (req) => ai.setPrice(parseBody(PriceBody, req.body), ctxOf(req)),
  );

  app.post(
    "/v1/ai/copies",
    { config, onRequest: [requireSession, requireAnalyst, requireCsrf] },
    async (req, reply) =>
      reply.code(202).send(await ai.requestCopy(parseBody(CopyBody, req.body), ctxOf(req))),
  );

  // No HEAD form: it would record the read of a copy that it does not send.
  app.get(
    "/v1/ai/copies/:id",
    { config, onRequest: [requireSession, requireAnalyst, requireId], exposeHeadRoute: false },
    async (req) => ai.readCopy(idOf(req), ctxOf(req)),
  );

  app.get(
    "/v1/agents/:id/ai",
    { config, onRequest: [requireSession, requireAnalyst, requireId] },
    async (req) => ai.agentCounts(idOf(req), ctxOf(req)),
  );
}
