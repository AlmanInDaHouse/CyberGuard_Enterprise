import type { Pool } from "pg";
import { z } from "zod";
import { appendAudit } from "../auth/audit.js";
import type { RequestContext } from "../auth/service.js";
import { BadRequestError, ConflictError, NotFoundError } from "../errors.js";
import { type ChannelColumns, type ChannelStatus, channelStatus } from "../response/channel.js";
import type { CommandKey } from "../response/key.js";
import { asStore, fromStore, inTransaction } from "../stores.js";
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
import { PRESENCE, type Presence, type SilenceItem, readAgentSilences } from "./silences.js";

/**
 * SPEC-026 §Data contracts §3, *Agents*: the inventory of the org's agents, an admin's and an
 * analyst's, and an agent's revocation, an admin's (§Operational §1). The inventory answers §Data
 * contracts §1's `SELECT` grant on `agents`, `org_id` aside, what the agent says of its
 * response channel (SPEC-037 §Data contracts §7), whether it is there, what kind of computer it
 * is and whether an admin marked it as always on (SPEC-036 Amendment 2026-12-25 §5), and the
 * platform it enrolled as (SPEC-042 §Data contracts §7): never an
 * agent's key or certificate, which the api's runtime role cannot read. A revocation, and a mark,
 * commits with its `audit_log` row (ADR-0022 Amendment 2026-11-20, §Operational §5): a failure of
 * the row rolls it back and answers 503. A revocation is write-once in the database, which takes its
 * own time for it (SPEC-025).
 */

/** A revocation's reason: 1 to 500 code points, as the column's CHECK counts them, and no
 *  NUL, which Postgres's text refuses. */
export const RevokeBody = z
  .object({
    reason: z.string().refine((s) => {
      const n = [...s].length;
      return n >= 1 && n <= 500 && !s.includes(String.fromCharCode(0));
    }),
  })
  .strict();

/** An admin's mark: whether the computer is always on, or `null`, its kind decides (SPEC-036
 *  Amendment 2026-12-25 §2 and §5). */
export const AlwaysOnBody = z.object({ always_on: z.boolean().nullable() }).strict();

/** §1's `SELECT` grant on `agents`, `org_id` aside: what the inventory answers. */
const AGENT_COLUMNS = `agent_id, enrolled_at, expires_at, last_seen, enrolled_by_token_id,
              hostname, platform, enrolled_platform, agent_version, revoked_at, revocation_reason,
              duplicate_signal, duplicate_signal_at, command_key_id, isolation, isolation_since,
              command_state_at, command_signature_refused_at, host_kind, always_on,
              ${PRESENCE} AS presence`;

/** Whether the agent takes the api's orders, and the last it said of its isolation. */
export interface AgentResponse {
  status: ChannelStatus;
  isolation: string | null;
  isolation_since: string | null;
  state_changed_at: string | null;
  signature_refused_at: string | null;
}

export interface AgentItem {
  agent_id: string;
  enrolled_at: string;
  expires_at: string;
  last_seen: string | null;
  enrolled_by_token_id: string | null;
  hostname: string | null;
  /** The last text the agent sent of its platform. */
  platform: string | null;
  /** What it enrolled as, which its events are judged by: `windows`, `linux` or `other`. */
  enrolled_platform: string;
  agent_version: string | null;
  revoked_at: string | null;
  revocation_reason: string | null;
  duplicate_signal: string | null;
  duplicate_signal_at: string | null;
  presence: Presence;
  /** `server` or `workstation`; `null` for an agent that never said it. */
  host_kind: string | null;
  always_on: boolean | null;
  response: AgentResponse;
}

/** An agent's detail: its item, and its last silences, the latest first. */
export interface AgentDetail extends AgentItem {
  silences: SilenceItem[];
}

type AgentRow = Omit<
  AgentItem,
  "enrolled_at" | "expires_at" | "last_seen" | "revoked_at" | "duplicate_signal_at" | "response"
> &
  ChannelColumns & {
    enrolled_at: Date;
    expires_at: Date;
    last_seen: Date | null;
    revoked_at: Date | null;
    duplicate_signal_at: Date | null;
    isolation: string | null;
    isolation_since: Date | null;
    command_signature_refused_at: Date | null;
  };

function agentItem(row: AgentRow, commandKey: CommandKey): AgentItem {
  return {
    agent_id: row.agent_id,
    enrolled_at: row.enrolled_at.toISOString(),
    expires_at: row.expires_at.toISOString(),
    last_seen: iso(row.last_seen),
    enrolled_by_token_id: row.enrolled_by_token_id,
    hostname: row.hostname,
    platform: row.platform,
    enrolled_platform: row.enrolled_platform,
    agent_version: row.agent_version,
    revoked_at: iso(row.revoked_at),
    revocation_reason: row.revocation_reason,
    duplicate_signal: row.duplicate_signal,
    duplicate_signal_at: iso(row.duplicate_signal_at),
    presence: row.presence,
    host_kind: row.host_kind,
    always_on: row.always_on,
    response: {
      status: channelStatus(row, commandKey.id),
      isolation: row.isolation,
      isolation_since: iso(row.isolation_since),
      state_changed_at: iso(row.command_state_at),
      signature_refused_at: iso(row.command_signature_refused_at),
    },
  };
}

/** `commandKey` is the api's own, against which an agent takes orders or not. */
export function createAgentsService(rawPool: Pool, commandKey: CommandKey) {
  const pool = asStore(rawPool);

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
        items: rows.map((row) => agentItem(row, commandKey)),
        next_cursor:
          r.rows.length > limit && last ? encodeCursor(last.micros, last.agent_id) : null,
      };
    },

    /** `GET /v1/agents/:id`: one agent of the org, with its last silences, else 404. */
    async getAgent(id: string, ctx: RequestContext): Promise<AgentDetail> {
      const session = sessionOf(ctx);
      const r = await fromStore(() =>
        rawPool.query<AgentRow>(
          `SELECT ${AGENT_COLUMNS} FROM ingest.agents WHERE agent_id = $1 AND org_id = $2`,
          [id, session.org_id],
        ),
      );
      const row = r.rows[0];
      if (!row) throw new NotFoundError();
      const silences = await readAgentSilences(rawPool, session.org_id, id);
      return { ...agentItem(row, commandKey), silences };
    },

    /** `POST /v1/agents/:id/always-on`: 404 for an agent of no org's or another's, 409
     *  `agent_revoked`. Its row holds the mark before and after, `""` for none. The next scan of
     *  ingest judges the agent's silence by it, one that lasts already included. */
    async setAlwaysOn(
      id: string,
      body: z.infer<typeof AlwaysOnBody>,
      ctx: RequestContext,
    ): Promise<void> {
      const session = sessionOf(ctx);
      await inTransaction(pool, async (db) => {
        const r = await db.query<{ revoked: boolean; always_on: boolean | null }>(
          `SELECT revoked_at IS NOT NULL AS revoked, always_on FROM ingest.agents
            WHERE agent_id = $1 AND org_id = $2 FOR UPDATE`,
          [id, session.org_id],
        );
        const row = r.rows[0];
        if (!row) throw new NotFoundError();
        if (row.revoked) throw new ConflictError("agent revoked", "agent_revoked");
        await db.query(
          "UPDATE ingest.agents SET always_on = $3 WHERE agent_id = $1 AND org_id = $2",
          [id, session.org_id, body.always_on],
        );
        await appendAudit(db, {
          userId: session.user_id,
          orgId: session.org_id,
          action: "agent.always_on",
          targetId: id,
          outcome: "ok",
          sourceIp: ctx.sourceIp,
          correlationId: ctx.correlationId,
          detail: { from: String(row.always_on ?? ""), to: String(body.always_on ?? "") },
        });
      });
    },

    /** `POST /v1/agents/:id/revoke`: 404 for an agent of no org's or another's, 409
     *  `already_revoked`; the database takes its own time for the revocation, and the reason
     *  is in no audit row. The agent's next heartbeat or renewal is refused by ingest
     *  (SPEC-025 §Operational §2). */
    async revokeAgent(
      id: string,
      body: z.infer<typeof RevokeBody>,
      ctx: RequestContext,
    ): Promise<void> {
      const session = sessionOf(ctx);
      await inTransaction(pool, async (db) => {
        const r = await db.query<{ revoked: boolean }>(
          `SELECT revoked_at IS NOT NULL AS revoked FROM ingest.agents
            WHERE agent_id = $1 AND org_id = $2 FOR UPDATE`,
          [id, session.org_id],
        );
        const row = r.rows[0];
        if (!row) throw new NotFoundError();
        if (row.revoked) throw new ConflictError("agent revoked", "already_revoked");
        await db.query(
          `UPDATE ingest.agents SET revoked_at = now(), revocation_reason = $3
            WHERE agent_id = $1 AND org_id = $2`,
          [id, session.org_id, body.reason],
        );
        await appendAudit(db, {
          userId: session.user_id,
          orgId: session.org_id,
          action: "agent.revoke",
          targetId: id,
          outcome: "ok",
          sourceIp: ctx.sourceIp,
          correlationId: ctx.correlationId,
        });
      });
    },
  };
}

export type AgentsService = ReturnType<typeof createAgentsService>;
