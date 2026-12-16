import { createHash } from "node:crypto";
import type { FastifyInstance, FastifyRequest } from "fastify";
import { appendAudit } from "../auth/audit.js";
import { requestContext } from "../auth/context.js";
import { makeRequireSession } from "../auth/prehandlers.js";
import { sessionOf } from "../fleet/paging.js";
import type { Services } from "../services.js";
import { fromStore } from "../stores.js";
import { parseExecutionsQuery, parsePeriod, parseStaleMinutes } from "./params.js";
import { inSnapshot, listExecutions, readCoverage, readOverview } from "./queries.js";
import { readPeriodReport, renderPeriodReport } from "./report.js";

/**
 * SPEC-033 §Data contracts §3 to §8 — the SOC overview's routes: the KPIs, the ATT&CK coverage,
 * the org's playbook executions and the period report. Each is a `GET` behind SPEC-008's session
 * preHandler, org-scoped to the session's org, open to the three roles (§Operational §1), answers
 * `Cache-Control: no-store` and takes no CSRF token. Its parameters are checked before any store
 * is read (400); a store that cannot answer is a 503 (SPEC-009 Amendment 2026-10-14). Each reads
 * in one `REPEATABLE READ` transaction. The report writes its `report.period` row once the PDF is
 * built and before it is sent; when the row cannot be written, no document is sent (503). It has
 * no `HEAD` form, which would record a document it does not send.
 */
export function registerOverviewRoutes(app: FastifyInstance, services: Services): void {
  const requireSession = makeRequireSession(services);
  const config = { noStore: true };
  const queryOf = (req: FastifyRequest) => (req.query ?? {}) as Record<string, unknown>;
  const orgOf = (req: FastifyRequest) =>
    sessionOf(requestContext(req, services.trustedProxies)).org_id;

  app.get("/v1/overview", { config, onRequest: requireSession }, async (req) => {
    const query = queryOf(req);
    const period = parsePeriod(query);
    const stale = parseStaleMinutes(query);
    const orgId = orgOf(req);
    return inSnapshot(services.pg, (db) =>
      readOverview(db, orgId, period, stale, services.releaseVersion),
    );
  });

  app.get("/v1/overview/coverage", { config, onRequest: requireSession }, async (req) => {
    const orgId = orgOf(req);
    return inSnapshot(services.pg, (db) => readCoverage(db, orgId));
  });

  app.get("/v1/playbook-executions", { config, onRequest: requireSession }, async (req) => {
    const q = parseExecutionsQuery(queryOf(req));
    const orgId = orgOf(req);
    return inSnapshot(services.pg, (db) => listExecutions(db, orgId, q));
  });

  app.get(
    "/v1/reports/period",
    { config, onRequest: requireSession, exposeHeadRoute: false },
    async (req, reply) => {
      const query = queryOf(req);
      const period = parsePeriod(query);
      const stale = parseStaleMinutes(query);
      const ctx = requestContext(req, services.trustedProxies);
      const session = sessionOf(ctx);
      const data = await inSnapshot(services.pg, (db) =>
        readPeriodReport(db, session.org_id, period, stale, services.releaseVersion),
      );
      const pdf = await renderPeriodReport(data);
      // §Data contracts §8: the row that records the document, before it is sent.
      await fromStore(() =>
        appendAudit(services.pg, {
          userId: session.user_id,
          orgId: session.org_id,
          action: "report.period",
          outcome: "ok",
          sourceIp: ctx.sourceIp,
          correlationId: ctx.correlationId,
          detail: {
            from: period.from,
            to: period.to,
            report_sha256: createHash("sha256").update(pdf).digest("hex"),
          },
        }),
      );
      return reply.type("application/pdf").send(pdf);
    },
  );
}
