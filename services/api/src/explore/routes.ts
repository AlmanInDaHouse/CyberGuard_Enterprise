import type { FastifyInstance, FastifyRequest } from "fastify";
import { appendAudit } from "../auth/audit.js";
import { requestContext } from "../auth/context.js";
import { makeRequireSession } from "../auth/prehandlers.js";
import { countSearch } from "../auth/ratelimit.js";
import { ForbiddenError, RateLimitError } from "../errors.js";
import type { Services } from "../services.js";
import { fromStore } from "../stores.js";
import { type ExplorerParams, carriesUserFilter, parseSearch, parseTimeline } from "./params.js";
import { type ExplorerPage, readExplorerPage } from "./query.js";

/** SPEC-032 §Data contracts §6's limits held by the api and by ClickHouse's settings. Each is a
 *  constant; a change to one is an amendment of the SPEC. The suite may build the app with lower
 *  values to reach them. */
export interface ExploreLimits {
  /** A query's time, in seconds: ClickHouse's `max_execution_time`. */
  maxExecutionTime: number;
  /** A query's rows read: ClickHouse's `max_rows_to_read`. */
  maxRowsToRead: number;
  /** A user's searches in a minute, both routes together. */
  searchesPerMinute: number;
  /** A user's searches in flight, and the process's. */
  inFlightPerUser: number;
  inFlightPerProcess: number;
}

export const EXPLORE_LIMITS: ExploreLimits = {
  maxExecutionTime: 15,
  maxRowsToRead: 200_000_000,
  searchesPerMinute: 60,
  inFlightPerUser: 2,
  inFlightPerProcess: 4,
};

/** The rate's window, in seconds. */
const RATE_WINDOW_SECONDS = 60;

/**
 * §6's searches in flight, in this process: a slot is taken before the audit row and held until
 * the query has ended in ClickHouse, answered in full or failed. A client that goes does not end
 * it: the api does not abandon the query, so no slot frees while its query still runs.
 */
export class SearchSlots {
  private readonly held = new Map<string, number>();
  private total = 0;

  constructor(
    private readonly perUser: number,
    private readonly perProcess: number,
  ) {}

  /** A slot for `userId` and its release, or null when the user's or the process's are taken. */
  take(userId: string): (() => void) | null {
    const mine = this.held.get(userId) ?? 0;
    if (mine >= this.perUser || this.total >= this.perProcess) return null;
    this.held.set(userId, mine + 1);
    this.total += 1;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.total -= 1;
      const left = (this.held.get(userId) ?? 1) - 1;
      if (left <= 0) this.held.delete(userId);
      else this.held.set(userId, left);
    };
  }
}

/** A logon's names are an admin's and an analyst's (§Operational §1, a1; SPEC-042 §Data contracts §7). */
function readsUserNames(role: string | undefined): boolean {
  return role === "admin" || role === "analyst";
}

/**
 * SPEC-032 — `GET /v1/events`, the search, and `GET /v1/events/timeline`, one agent's events in
 * time order. The checks run in §Operational §2's order: the session (401); on the search, the
 * role, a viewer's filter on a logon's user name or domain refused with 403 and its
 * `access.denied` row; the parameters (400), before any store but the session's is read; the
 * rate, then the searches in flight (429), neither running a query nor writing an `events.*` row;
 * the audit row, written and committed before the query (503 when it cannot be); the query (200,
 * 422 or 503). Every answer is `no-store`; on these routes an error is logged without its message
 * (`quietErrors`, §Operational §5). No HEAD form: a HEAD would be a recorded search no one reads.
 */
export function registerExploreRoutes(
  app: FastifyInstance,
  services: Services,
  limits: ExploreLimits = EXPLORE_LIMITS,
): void {
  const requireSession = makeRequireSession(services);
  const slots = new SearchSlots(limits.inFlightPerUser, limits.inFlightPerProcess);
  const route = { config: { noStore: true, quietErrors: true }, exposeHeadRoute: false };

  const requireUserNameRole = async (req: FastifyRequest): Promise<void> => {
    if (carriesUserFilter(req.query) && !readsUserNames(req.authSession?.role)) {
      throw new ForbiddenError("a filter on a logon's user is not this role's", "role");
    }
  };

  async function explore(
    req: FastifyRequest,
    kind: "search" | "timeline",
    p: ExplorerParams,
  ): Promise<ExplorerPage> {
    const session = req.authSession;
    if (!session) throw new Error("unreachable: requireSession populates authSession");
    const count = await fromStore(() =>
      countSearch(services.redis, session.user_id, RATE_WINDOW_SECONDS),
    );
    if (count > limits.searchesPerMinute) throw new RateLimitError("too many searches");
    const release = slots.take(session.user_id);
    if (release === null) throw new RateLimitError("too many searches in flight", "busy");
    try {
      const ctx = requestContext(req, services.trustedProxies);
      await fromStore(() =>
        appendAudit(services.pg, {
          userId: session.user_id,
          orgId: session.org_id,
          action: `events.${kind}`,
          targetId: p.agentId ?? null,
          outcome: "ok",
          sourceIp: ctx.sourceIp,
          correlationId: ctx.correlationId,
          detail: p.detail,
        }),
      );
      return await readExplorerPage(services.ch, session.org_id, p, {
        order: kind === "search" ? "desc" : "asc",
        withUserName: readsUserNames(session.role),
        queryId: req.id,
        settings: {
          maxExecutionTime: limits.maxExecutionTime,
          maxRowsToRead: limits.maxRowsToRead,
        },
      });
    } finally {
      release();
    }
  }

  app.get(
    "/v1/events",
    { ...route, onRequest: [requireSession, requireUserNameRole] },
    async (req) => explore(req, "search", parseSearch(req.query)),
  );

  app.get("/v1/events/timeline", { ...route, onRequest: requireSession }, async (req) =>
    explore(req, "timeline", parseTimeline(req.query)),
  );
}
