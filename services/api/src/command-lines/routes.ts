import type { FastifyInstance, FastifyRequest } from "fastify";
import type { Pool } from "pg";
import { appendAudit } from "../auth/audit.js";
import { requestContext } from "../auth/context.js";
import { makeRequireIdParam, makeRequireRole, makeRequireSession } from "../auth/prehandlers.js";
import { countLineRead } from "../auth/ratelimit.js";
import type { SessionInfo } from "../auth/session.js";
import { BadRequestError, NotFoundError, RateLimitError } from "../errors.js";
import { chLiteral, eventTime, given, uuid } from "../explore/params.js";
import { readIncidentRows, sourceEventIds } from "../read/queries.js";
import type { Services } from "../services.js";
import { fromStore } from "../stores.js";
import { type CitedEvents, type CommandLine, readCommandLines } from "./query.js";

/** §Operational §3: a user's reads in a minute, the three routes together. */
const READS_PER_MINUTE = 60;
const RATE_WINDOW_SECONDS = 60;

/** §Operational §4: how far from the alerts' times the events they cite can be. A correlation's
 *  window is an hour at most (SPEC-034 §Data contracts §2), and an alert from before migration 0004
 *  has its time to five minutes. */
const BEFORE_MS = 60 * 60 * 1000;
const AFTER_MS = 5 * 60 * 1000;

interface CitingAlert {
  source_events: string[];
  event_time: Date;
}

/** The events that `alerts`, of `agentId`'s, cite, and the span that holds them. */
function citedBy(agentId: string, alerts: CitingAlert[]): CitedEvents {
  const times = alerts.map((a) => a.event_time.getTime());
  const at = (ms: number) => chLiteral(new Date(ms).toISOString());
  if (times.length === 0) return { agentId, eventIds: [], from: "", to: "" };
  return {
    agentId,
    eventIds: sourceEventIds(alerts),
    from: at(times.reduce((a, b) => Math.min(a, b)) - BEFORE_MS),
    to: at(times.reduce((a, b) => Math.max(a, b)) + AFTER_MS),
  };
}

/** The events an alert of the org cites, or a 404. */
async function eventsOfAlert(pg: Pool, orgId: string, id: string): Promise<CitedEvents> {
  const r = await fromStore(() =>
    pg.query<CitingAlert & { agent_id: string }>(
      `SELECT agent_id, source_events, event_time
         FROM ingest.alerts WHERE alert_id = $1 AND org_id = $2`,
      [id, orgId],
    ),
  );
  const alert = r.rows[0];
  if (!alert) throw new NotFoundError();
  return citedBy(alert.agent_id, [alert]);
}

/** The events that the alerts of an incident of the org cite, as the drill has them, or a 404. */
async function eventsOfIncident(pg: Pool, orgId: string, id: string): Promise<CitedEvents> {
  const read = await readIncidentRows(pg, orgId, id);
  if (!read) throw new NotFoundError();
  return citedBy(read.inc.agent_id, read.alerts);
}

/** No parameter is taken by the routes of an alert and of an incident. */
function noParameters(req: FastifyRequest): void {
  given(req.query, []);
}

/** The event a request names: its agent and its time, both required, beside the `:id`. */
function namedEvent(req: FastifyRequest, id: string): CitedEvents {
  const q = given(req.query, ["agent_id", "event_time"]);
  const [agent, time] = [q.get("agent_id"), q.get("event_time")];
  if (typeof agent !== "string" || typeof time !== "string") {
    throw new BadRequestError("agent_id and event_time are required");
  }
  const at = eventTime("event_time", time);
  return { agentId: uuid("agent_id", agent), eventIds: [id], from: at, to: at };
}

/**
 * SPEC-041 — the command lines of an alert's events, of an incident's and of one event, for an
 * analyst or an admin who asks for them. The checks run in §Operational §2's order: the session
 * (401); the role (403, with its `access.denied` row); the `:id` (404) and the parameters (400),
 * before any store but the session's is read; the rate (429); the alert or the incident (404); the
 * lines; then the `command_line.read` row, committed before the answer leaves: when it cannot be
 * written the answer is 503 and no line is sent. Every answer is `no-store`, an error is logged
 * without its message, which can quote a line, and no route has a HEAD form, which would record a
 * reading nobody made.
 */
export function registerCommandLineRoutes(app: FastifyInstance, services: Services): void {
  const route = {
    config: { noStore: true, quietErrors: true },
    exposeHeadRoute: false,
    onRequest: [
      makeRequireSession(services),
      makeRequireRole("admin", "analyst"),
      makeRequireIdParam(),
    ],
  };
  const idOf = (req: FastifyRequest): string => (req.params as { id: string }).id;

  function sessionOf(req: FastifyRequest): SessionInfo {
    const session = req.authSession;
    if (!session) throw new Error("unreachable: requireSession populates authSession");
    return session;
  }

  async function countRead(userId: string): Promise<void> {
    const n = await fromStore(() => countLineRead(services.redis, userId, RATE_WINDOW_SECONDS));
    if (n > READS_PER_MINUTE) throw new RateLimitError("too many reads of command lines");
  }

  /** §Data contracts §4: the row of a reading, with how much it gave and none of it. */
  async function record(
    req: FastifyRequest,
    of: "alert" | "incident" | "event",
    agentId: string,
    items: CommandLine[],
  ): Promise<void> {
    const session = sessionOf(req);
    const ctx = requestContext(req, services.trustedProxies);
    await fromStore(() =>
      appendAudit(services.pg, {
        userId: session.user_id,
        orgId: session.org_id,
        action: "command_line.read",
        targetId: idOf(req),
        outcome: "ok",
        sourceIp: ctx.sourceIp,
        correlationId: ctx.correlationId,
        detail: {
          of,
          agent_id: agentId,
          events: String(items.length),
          lines: String(items.filter((i) => i.state === "line").length),
        },
      }),
    );
  }

  for (const [of, path, eventsOf] of [
    ["alert", "/v1/alerts/:id/command-lines", eventsOfAlert],
    ["incident", "/v1/incidents/:id/command-lines", eventsOfIncident],
  ] as const) {
    app.get(path, route, async (req) => {
      noParameters(req);
      const { user_id, org_id } = sessionOf(req);
      await countRead(user_id);
      const cited = await eventsOf(services.pg, org_id, idOf(req));
      const read = await readCommandLines(services.ch, org_id, cited, req.id);
      await record(req, of, cited.agentId, read.items);
      return read;
    });
  }

  app.get("/v1/events/:id/command-line", route, async (req) => {
    const event = namedEvent(req, idOf(req));
    const { user_id, org_id } = sessionOf(req);
    await countRead(user_id);
    const { items } = await readCommandLines(services.ch, org_id, event, req.id);
    const [line] = items;
    if (line === undefined) throw new NotFoundError();
    await record(req, "event", event.agentId, items);
    return line;
  });
}
