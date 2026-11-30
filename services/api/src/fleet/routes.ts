import type { FastifyInstance, FastifyRequest } from "fastify";
import { requestContext } from "../auth/context.js";
import { makeRequireIdParam, makeRequireRole, makeRequireSession } from "../auth/prehandlers.js";
import type { RequestContext } from "../auth/service.js";
import type { Services } from "../services.js";
import { type AgentsService, createAgentsService } from "./agents.js";

/**
 * SPEC-026 §Data contracts §3, *Agents*. The checks run in SPEC-008's order, as `onRequest`
 * hooks: the session (401), the role (403, with its `access.denied` row), the `:id`, canonical
 * or 404. The inventory is an admin's and an analyst's (§Operational §1). Every route answers
 * `Cache-Control: no-store`.
 */
export function registerFleetRoutes(
  app: FastifyInstance,
  services: Services,
  agents: AgentsService = createAgentsService(services.pg),
): void {
  const requireSession = makeRequireSession(services);
  const requireReader = makeRequireRole("admin", "analyst");
  const requireId = makeRequireIdParam();
  const noStore = { noStore: true };

  const ctxOf = (req: FastifyRequest): RequestContext =>
    requestContext(req, services.trustedProxies);
  const idOf = (req: FastifyRequest): string => (req.params as { id: string }).id;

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
}
