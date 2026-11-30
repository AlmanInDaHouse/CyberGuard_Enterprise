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
import {
  AlertStatusBody,
  AssigneeBody,
  IncidentStatusBody,
  type TriageService,
  createTriageService,
} from "./service.js";

/**
 * SPEC-026 §Data contracts §3, *Triage* and *The audit view*. The checks run in
 * SPEC-008's order, as `onRequest` hooks before the body is read: the session (401), the role
 * (403, with its `access.denied` row), the CSRF token on a change (403), the `:id`, canonical or
 * 404; then the body, by its strict schema (400). The roles are §Operational §1's: a change is
 * an admin's or an analyst's, the history's and the audit log's reads an admin's. Every route answers
 * `Cache-Control: no-store`.
 */
export function registerTriageRoutes(
  app: FastifyInstance,
  services: Services,
  triage: TriageService = createTriageService(services.pg),
): void {
  const requireSession = makeRequireSession(services);
  const requireTriager = makeRequireRole("admin", "analyst");
  const requireAdmin = makeRequireRole("admin");
  const requireCsrf = makeRequireCsrf();
  const requireId = makeRequireIdParam();
  const noStore = { noStore: true };
  const change = {
    config: noStore,
    onRequest: [requireSession, requireTriager, requireCsrf, requireId],
  };

  const ctxOf = (req: FastifyRequest): RequestContext =>
    requestContext(req, services.trustedProxies);
  const idOf = (req: FastifyRequest): string => (req.params as { id: string }).id;

  app.post("/v1/incidents/:id/status", change, async (req) =>
    triage.changeIncidentStatus(idOf(req), parseBody(IncidentStatusBody, req.body), ctxOf(req)),
  );

  app.post("/v1/incidents/:id/assignee", change, async (req) =>
    triage.assignIncident(idOf(req), parseBody(AssigneeBody, req.body), ctxOf(req)),
  );

  app.post("/v1/alerts/:id/status", change, async (req) =>
    triage.changeAlertStatus(idOf(req), parseBody(AlertStatusBody, req.body), ctxOf(req)),
  );

  app.get(
    "/v1/triage-history",
    { config: noStore, onRequest: [requireSession, requireAdmin] },
    async (req) => triage.readTriageHistory(req.query, ctxOf(req)),
  );

  app.get(
    "/v1/audit-log",
    { config: noStore, onRequest: [requireSession, requireAdmin] },
    async (req) => triage.readAuditLog(req.query, ctxOf(req)),
  );
}
