import type { FastifyInstance, FastifyRequest } from "fastify";
import { requestContext } from "../auth/context.js";
import {
  makeRequireCsrf,
  makeRequireIdParam,
  makeRequireRole,
  makeRequireSession,
} from "../auth/prehandlers.js";
import { EmptyBody, parseBody } from "../auth/schemas.js";
import type { RequestContext } from "../auth/service.js";
import type { Services } from "../services.js";
import { type AgentsService, AlwaysOnBody, RevokeBody, createAgentsService } from "./agents.js";
import { readIncidentSilences } from "./silences.js";
import { TokenIssueBody, type TokensService, createTokensService } from "./tokens.js";

/**
 * SPEC-026 §Data contracts §3, *Enrollment tokens* and *Agents*. The checks run in SPEC-008's
 * order, as `onRequest` hooks before the body is read: the session (401), the role (403, with
 * its `access.denied` row), the CSRF token on a change (403), the `:id`, canonical or 404; then
 * the body, by its strict schema (400). The roles are §Operational §1's: the tokens and a
 * revocation are an admin's, the inventory an admin's and an analyst's. Every route answers
 * `Cache-Control: no-store`. SPEC-036's Amendment 2026-12-25 §5 adds an admin's mark on an agent,
 * and the agents of a silence's incident, read as the inventory is, since it names computers and
 * says when each was away.
 */
export function registerFleetRoutes(
  app: FastifyInstance,
  services: Services,
  agents: AgentsService = createAgentsService(services.pg, services.commandKey),
  tokens: TokensService = createTokensService(services.pg),
): void {
  const requireSession = makeRequireSession(services);
  const requireAdmin = makeRequireRole("admin");
  const requireReader = makeRequireRole("admin", "analyst");
  const requireCsrf = makeRequireCsrf();
  const requireId = makeRequireIdParam();
  const noStore = { noStore: true };

  const ctxOf = (req: FastifyRequest): RequestContext =>
    requestContext(req, services.trustedProxies);
  const idOf = (req: FastifyRequest): string => (req.params as { id: string }).id;

  app.post(
    "/v1/enrollment-tokens",
    { config: noStore, onRequest: [requireSession, requireAdmin, requireCsrf] },
    async (req, reply) => {
      const issued = await tokens.issueToken(parseBody(TokenIssueBody, req.body), ctxOf(req));
      return reply.code(201).send(issued);
    },
  );

  app.get(
    "/v1/enrollment-tokens",
    { config: noStore, onRequest: [requireSession, requireAdmin] },
    async (req) => tokens.listTokens(req.query, ctxOf(req)),
  );

  app.post(
    "/v1/enrollment-tokens/:id/withdraw",
    { config: noStore, onRequest: [requireSession, requireAdmin, requireCsrf, requireId] },
    async (req, reply) => {
      parseBody(EmptyBody, req.body);
      await tokens.withdrawToken(idOf(req), ctxOf(req));
      return reply.code(204).send();
    },
  );

  app.get(
    "/v1/agents",
    { config: noStore, onRequest: [requireSession, requireReader] },
    async (req) => agents.listAgents(req.query, ctxOf(req)),
  );

  app.get(
    "/v1/agents/:id",
    { config: noStore, onRequest: [requireSession, requireReader, requireId] },
    async (req) => agents.getAgent(idOf(req), ctxOf(req)),
  );

  app.post(
    "/v1/agents/:id/revoke",
    { config: noStore, onRequest: [requireSession, requireAdmin, requireCsrf, requireId] },
    async (req, reply) => {
      await agents.revokeAgent(idOf(req), parseBody(RevokeBody, req.body), ctxOf(req));
      return reply.code(204).send();
    },
  );

  app.post(
    "/v1/agents/:id/always-on",
    { config: noStore, onRequest: [requireSession, requireAdmin, requireCsrf, requireId] },
    async (req, reply) => {
      await agents.setAlwaysOn(idOf(req), parseBody(AlwaysOnBody, req.body), ctxOf(req));
      return reply.code(204).send();
    },
  );

  app.get(
    "/v1/incidents/:id/silences",
    { config: noStore, onRequest: [requireSession, requireReader, requireId] },
    async (req) => readIncidentSilences(services.pg, idOf(req), ctxOf(req)),
  );
}
