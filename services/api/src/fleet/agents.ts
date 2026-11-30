import type { Pool } from "pg";
import type { RequestContext } from "../auth/service.js";
import { BadRequestError, NotFoundError } from "../errors.js";
import { fromStore } from "../stores.js";
import {
  UUID,
  before,
  clampLimit,
  decodeCursor,
  encodeCursor,
  iso,
  sessionOf,
  single,
} from "./paging.js";

/**
 * SPEC-026 §Data contracts §3, *Agents*: the inventory of the org's agents, an admin's and an
 * analyst's (§Operational §1). It answers §Data contracts §1's `SELECT` grant on `agents`,
 * `org_id` aside: never an agent's key or certificate, which the api's runtime role cannot read.
 */

/** §1's `SELECT` grant on `agents`, `org_id` aside: what the inventory answers. */
const AGENT_COLUMNS = `agent_id, enrolled_at, expires_at, last_seen, enrolled_by_token_id,
              hostname, platform, agent_version, revoked_at, revocation_reason,
              duplicate_signal, duplicate_signal_at`;

export interface AgentItem {
  agent_id: string;
  enrolled_at: string;
  expires_at: string;
  last_seen: string | null;
  enrolled_by_token_id: string | null;
  hostname: string | null;
  platform: string | null;
  agent_version: string | null;
  revoked_at: string | null;
  revocation_reason: string | null;
  duplicate_signal: string | null;
  duplicate_signal_at: string | null;
}

type AgentRow = Omit<
  AgentItem,
  "enrolled_at" | "expires_at" | "last_seen" | "revoked_at" | "duplicate_signal_at"
> & {
  enrolled_at: Date;
  expires_at: Date;
  last_seen: Date | null;
  revoked_at: Date | null;
  duplicate_signal_at: Date | null;
};

function agentItem(row: AgentRow): AgentItem {
  return {
    agent_id: row.agent_id,
    enrolled_at: row.enrolled_at.toISOString(),
    expires_at: row.expires_at.toISOString(),
    last_seen: iso(row.last_seen),
    enrolled_by_token_id: row.enrolled_by_token_id,
    hostname: row.hostname,
    platform: row.platform,
    agent_version: row.agent_version,
    revoked_at: iso(row.revoked_at),
    revocation_reason: row.revocation_reason,
    duplicate_signal: row.duplicate_signal,
    duplicate_signal_at: iso(row.duplicate_signal_at),
  };
}

export function createAgentsService(rawPool: Pool) {
  return {
    /** `GET /v1/agents`: the org's agents, `(enrolled_at, agent_id)` descending, by `state`
     *  (`active`: not revoked; `revoked`) and the enrolling `token_id`; a filter its schema
     *  refuses is a 400. */
    async listAgents(query: unknown, ctx: RequestContext) {
      const session = sessionOf(ctx);
      const q = (query ?? {}) as Record<string, unknown>;
      const state = single(q.state);
      if (state !== undefined && state !== "active" && state !== "revoked") {
        throw new BadRequestError("malformed state");
      }
      const tokenId = single(q.token_id);
      if (tokenId !== undefined && !UUID.test(tokenId)) {
        throw new BadRequestError("malformed token_id");
      }
      const limit = clampLimit(q.limit);
      const rawCursor = single(q.cursor);
      const cur = rawCursor === undefined ? null : decodeCursor(rawCursor);
      const args: unknown[] = [session.org_id];
      const where = ["org_id = $1"];
      if (state === "active") where.push("revoked_at IS NULL");
      if (state === "revoked") where.push("revoked_at IS NOT NULL");
      if (tokenId !== undefined) {
        args.push(tokenId.toLowerCase());
        where.push(`enrolled_by_token_id = $${args.length}::uuid`);
      }
      if (cur) {
        args.push(cur.t, cur.id);
        where.push(before("enrolled_at", "agent_id", args.length - 1));
      }
      args.push(limit + 1);
      const r = await fromStore(() =>
        rawPool.query<AgentRow & { micros: string }>(
          `SELECT ${AGENT_COLUMNS},
                  (extract(epoch FROM enrolled_at) * 1000000)::bigint::text AS micros
             FROM ingest.agents
            WHERE ${where.join(" AND ")}
            ORDER BY enrolled_at DESC, agent_id DESC
            LIMIT $${args.length}`,
          args,
        ),
      );
      const rows = r.rows.slice(0, limit);
      const last = rows.at(-1);
      return {
        items: rows.map(agentItem),
        next_cursor:
          r.rows.length > limit && last ? encodeCursor(last.micros, last.agent_id) : null,
      };
    },

    /** `GET /v1/agents/:id`: one agent of the org, else 404. */
    async getAgent(id: string, ctx: RequestContext): Promise<AgentItem> {
      const session = sessionOf(ctx);
      const r = await fromStore(() =>
        rawPool.query<AgentRow>(
          `SELECT ${AGENT_COLUMNS} FROM ingest.agents WHERE agent_id = $1 AND org_id = $2`,
          [id, session.org_id],
        ),
      );
      const row = r.rows[0];
      if (!row) throw new NotFoundError();
      return agentItem(row);
    },
  };
}

export type AgentsService = ReturnType<typeof createAgentsService>;
