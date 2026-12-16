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
import { NotFoundError } from "../errors.js";
import type { Services } from "../services.js";
import { ExpiryBody, RULE_ID, RuleStateBody, SuppressionBody } from "./conditions.js";
import { type DetectionService, createDetectionService } from "./service.js";

/** The `:rule_id` of a rule route: a rule's id, or a 404 before the body is read. */
function makeRequireRuleIdParam() {
  return async (req: FastifyRequest): Promise<void> => {
    const { rule_id } = req.params as { rule_id: string };
    if (!RULE_ID.test(rule_id)) throw new NotFoundError();
  };
}

/**
 * SPEC-031 §Data contracts §4 — the rules, the suppressions, an alert's detail and the controls'
 * history. The checks run in SPEC-008's order, as `onRequest` hooks before the body is read: the
 * session (401), the role (403, with its `access.denied` row), the CSRF token on a change (403),
 * the path's id, canonical or 404; then the body, by its strict schema (400). The roles are
 * §Operational §1's: every role reads the rules, the suppressions and an alert's detail; a
 * suppression's creation, expiry and revocation, a rule's state and the history are an admin's.
 * Every route answers `Cache-Control: no-store`.
 */
export function registerDetectionRoutes(
  app: FastifyInstance,
  services: Services,
  detection: DetectionService = createDetectionService(services.pg, services.ch),
): void {
  const requireSession = makeRequireSession(services);
  const requireAdmin = makeRequireRole("admin");
  const requireCsrf = makeRequireCsrf();
  const requireId = makeRequireIdParam();
  const requireRuleId = makeRequireRuleIdParam();
  const config = { noStore: true };

  const ctxOf = (req: FastifyRequest): RequestContext =>
    requestContext(req, services.trustedProxies);
  const idOf = (req: FastifyRequest): string => (req.params as { id: string }).id;
  const ruleIdOf = (req: FastifyRequest): string => (req.params as { rule_id: string }).rule_id;

  app.get("/v1/rules", { config, onRequest: [requireSession] }, async (req) =>
    detection.listRules(req.query, ctxOf(req)),
  );

  app.get(
    "/v1/rules/:rule_id",
    { config, onRequest: [requireSession, requireRuleId] },
    async (req) => detection.getRule(ruleIdOf(req), ctxOf(req)),
  );

  app.post(
    "/v1/rules/:rule_id/state",
    { config, onRequest: [requireSession, requireAdmin, requireCsrf, requireRuleId] },
    async (req) =>
      detection.setRuleState(ruleIdOf(req), parseBody(RuleStateBody, req.body), ctxOf(req)),
  );

  app.get("/v1/suppressions", { config, onRequest: [requireSession] }, async (req) =>
    detection.listSuppressions(req.query, ctxOf(req)),
  );

  app.get("/v1/suppressions/:id", { config, onRequest: [requireSession, requireId] }, async (req) =>
    detection.getSuppression(idOf(req), ctxOf(req)),
  );

  app.post(
    "/v1/suppressions",
    { config, onRequest: [requireSession, requireAdmin, requireCsrf] },
    async (req, reply) => {
      const created = await detection.createSuppression(
        parseBody(SuppressionBody, req.body),
        ctxOf(req),
      );
      return reply.code(201).send(created);
    },
  );

  app.post(
    "/v1/suppressions/:id/expiry",
    { config, onRequest: [requireSession, requireAdmin, requireCsrf, requireId] },
    async (req) => detection.changeExpiry(idOf(req), parseBody(ExpiryBody, req.body), ctxOf(req)),
  );

  app.post(
    "/v1/suppressions/:id/revoke",
    { config, onRequest: [requireSession, requireAdmin, requireCsrf, requireId] },
    async (req, reply) => {
      parseBody(EmptyBody, req.body);
      await detection.revokeSuppression(idOf(req), ctxOf(req));
      return reply.code(204).send();
    },
  );

  app.get("/v1/alerts/:id", { config, onRequest: [requireSession, requireId] }, async (req) =>
    detection.getAlertDetail(idOf(req), ctxOf(req)),
  );

  app.get(
    "/v1/detection-history",
    { config, onRequest: [requireSession, requireAdmin] },
    async (req) => detection.readDetectionHistory(req.query, ctxOf(req)),
  );
}
