import type { PoolClient } from "pg";
import { v7 as uuidv7 } from "uuid";
import { z } from "zod";
import { appendAudit } from "../auth/audit.js";
import { totpCode } from "../auth/schemas.js";
import type { RequestContext } from "../auth/service.js";
import { reason } from "../detection/conditions.js";
import { ConflictError, NotFoundError, StoreUnavailableError } from "../errors.js";
import { UUID, sessionOf } from "../fleet/paging.js";
import type { Page } from "../read/types.js";
import type { Services } from "../services.js";
import { asStore, inTransaction, isIntegrityViolation } from "../stores.js";
import { type ChannelColumns, type ChannelStatus, channelStatus } from "./channel.js";
import {
  type Action,
  MAX_COMMAND_BYTES,
  type Order,
  commandBytes,
  signCommand,
} from "./command.js";
import { readLaunch } from "./launch.js";
import { type OrderObject, readOrder, readOrders } from "./orders.js";

/**
 * SPEC-037 §Data contracts §7 and §Operational §2 — what a person orders a host's agent to do:
 * isolate it, release it, or end one of its processes.
 *
 * Each submission takes a fresh code of the session's user (`AuthService.requireCode`), before
 * anything it names is looked up, and one code is one submission. Each order is a transaction of
 * its own: the agent read in the session's org, the command signed by the api's command key, its
 * row in ingest's `response_orders`, inserted with the columns ADR-0022's Amendment 2026-12-25
 * (SPEC-037) grants, and its `audit_log` row; a failure of any leaves none. Ingest's guard holds
 * the row to its command. No error here names a path, a reason or a person, since a line may
 * carry it.
 */

/** The hosts of a submission, an agent's orders with no outcome and not expired, and an order's
 *  life (§Operational §1). */
const MAX_HOSTS = 100;
const MAX_PENDING = 16;
const LIFE_MS = 15 * 60 * 1000;
/** How often an order is tried when another took its sequence. */
const ORDER_ATTEMPTS = 3;

const uuid = z
  .string()
  .regex(UUID)
  .transform((s) => s.toLowerCase());

/** `POST /v1/response/isolate` and `/release`: 1 to 100 distinct agents. */
export const HostsBody = z
  .object({
    agent_ids: z
      .array(uuid)
      .min(1)
      .max(MAX_HOSTS)
      .refine((ids) => new Set(ids).size === ids.length),
    reason,
    totp_code: totpCode,
  })
  .strict();

/** `POST /v1/response/kill`: the event of a process's start, never a pid or a path. */
export const KillBody = z.object({ event_id: uuid, reason, totp_code: totpCode }).strict();

/** Why an agent is not ordered (§Data contracts §7). */
type Refusal =
  | "unknown_agent"
  | "agent_revoked"
  | Exclude<ChannelStatus, "ready">
  | "too_many_pending";

type Placed = { order: OrderObject; refused: null } | { order: null; refused: Refusal };

/** One host's item of a submission's answer. `unavailable` is the order that could not be written,
 *  or whose writing the database did not confirm. */
export type HostItem = { agent_id: string } & (Placed | { order: null; refused: "unavailable" });

/** What an order asks of its agent, and why. */
interface Asked extends Pick<Order, "agent_id" | "action" | "params"> {
  /** The start a kill was ordered from. */
  event_id: string | null;
  reason: string;
}

interface AgentRow extends ChannelColumns {
  revoked: boolean;
  /** The greater of its highest order's sequence and the last it reported, as text. */
  mark: string;
  pending: number;
}

/** The agent of the org, with what decides an order for it, all of one instant: another order
 *  that commits after it takes the sequence this one is about to, and this one is tried again. */
async function readAgent(db: PoolClient, orgId: string, id: string): Promise<AgentRow | undefined> {
  const r = await db.query<AgentRow>(
    `SELECT a.revoked_at IS NOT NULL AS revoked, a.command_key_id, a.command_state_at,
            greatest(a.command_sequence, 0,
                     (SELECT max(o.sequence) FROM ingest.response_orders o
                       WHERE o.agent_id = a.agent_id)) AS mark,
            (SELECT count(*)::int FROM ingest.response_orders o
              WHERE o.agent_id = a.agent_id AND o.outcome IS NULL AND o.expires_at > now())
              AS pending
       FROM ingest.agents a
      WHERE a.agent_id = $1 AND a.org_id = $2`,
    [id, orgId],
  );
  return r.rows[0];
}

/** Why `agent` takes no order now, or null. An agent is never refused for its silence: the order
 *  waits for it as long as it lives. */
function refusalOf(agent: AgentRow, keyId: string): Refusal | null {
  if (agent.revoked) return "agent_revoked";
  const status = channelStatus(agent, keyId);
  if (status !== "ready") return status;
  return agent.pending >= MAX_PENDING ? "too_many_pending" : null;
}

/** The database refused this order's row by a constraint: its sequence, taken by another order or
 *  past the last there is, which an agent can report. It says nothing of the other hosts. */
function rowRefused(err: unknown): err is StoreUnavailableError {
  return err instanceof StoreUnavailableError && isIntegrityViolation(err.cause);
}

/** Another order of the same agent committed the sequence first. */
function sequenceTaken(err: unknown): boolean {
  if (!rowRefused(err)) return false;
  return (err.cause as { constraint?: unknown }).constraint === "response_orders_agent_sequence";
}

export function createResponseService({
  pg: rawPool,
  ch,
  auth,
  commandKey,
}: Pick<Services, "pg" | "ch" | "auth" | "commandKey">) {
  const pool = asStore(rawPool);

  /** One order, in one transaction: its answer, or why its agent takes none. */
  function tryOrder(asked: Asked, ctx: RequestContext): Promise<Placed> {
    const session = sessionOf(ctx);
    return inTransaction(pool, async (db): Promise<Placed> => {
      const agent = await readAgent(db, session.org_id, asked.agent_id);
      if (!agent) return { order: null, refused: "unknown_agent" };
      const refused = refusalOf(agent, commandKey.id);
      if (refused !== null) return { order: null, refused };

      const issued = Date.now();
      const command = await signCommand(commandKey, {
        command_id: uuidv7(),
        org_id: session.org_id,
        agent_id: asked.agent_id,
        sequence: Number(agent.mark) + 1,
        action: asked.action,
        params: asked.params,
        issued_at: new Date(issued).toISOString(),
        expires_at: new Date(issued + LIFE_MS).toISOString(),
      });
      if (commandBytes(command) > MAX_COMMAND_BYTES) {
        throw new ConflictError("the command is too large", "path_too_long");
      }
      await db.query(
        `INSERT INTO ingest.response_orders
           (command_id, org_id, agent_id, sequence, action, event_id, command, reason, ordered_by,
            issued_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
        [
          command.command_id,
          command.org_id,
          command.agent_id,
          command.sequence,
          command.action,
          asked.event_id,
          JSON.stringify(command),
          asked.reason,
          session.user_id,
          command.issued_at,
          command.expires_at,
        ],
      );
      await appendAudit(db, {
        userId: session.user_id,
        orgId: session.org_id,
        action: `response.${asked.action}`,
        targetId: asked.agent_id,
        outcome: "ok",
        sourceIp: ctx.sourceIp,
        correlationId: ctx.correlationId,
        detail: {
          command_id: command.command_id,
          ...(asked.event_id === null ? {} : { event_id: asked.event_id }),
        },
      });
      const order = await readOrder(db, session.org_id, command.command_id);
      if (!order) throw new Error("unreachable: the order was inserted in this transaction");
      return { order, refused: null };
    });
  }

  /** An order, tried again when another of the same agent's took its sequence, so that an agent's
   *  sequences commit in order. */
  async function placeOrder(asked: Asked, ctx: RequestContext): Promise<Placed> {
    for (let attempt = 1; ; attempt++) {
      try {
        return await tryOrder(asked, ctx);
      } catch (err) {
        if (!sequenceTaken(err) || attempt === ORDER_ATTEMPTS) throw err;
      }
    }
  }

  return {
    /**
     * `POST /v1/response/isolate` and `/release`: an order per host, each on its own, and an item
     * per id in the request's order. A host whose row the database refused is `unavailable` and
     * does not stop the others. A failure of the store itself would meet the others too: that host
     * and the ones after it are `unavailable`, untried. Each failure goes to `failed`.
     */
    async orderHosts(
      action: Exclude<Action, "kill">,
      body: z.infer<typeof HostsBody>,
      ctx: RequestContext,
      failed: (err: StoreUnavailableError) => void,
    ): Promise<{ items: HostItem[] }> {
      await auth.requireCode(body.totp_code, { action: `response.${action}` }, ctx);
      const items: HostItem[] = [];
      let stopped = false;
      for (const agent_id of body.agent_ids) {
        const asked = { agent_id, action, params: {}, event_id: null, reason: body.reason };
        if (!stopped) {
          try {
            items.push({ agent_id, ...(await placeOrder(asked, ctx)) });
            continue;
          } catch (err) {
            if (!(err instanceof StoreUnavailableError)) throw err;
            failed(err);
            stopped = !rowRefused(err);
          }
        }
        items.push({ agent_id, order: null, refused: "unavailable" });
      }
      return { items };
    },

    /** `POST /v1/response/kill`: the end of the process whose start the event is, on the agent
     *  the event belongs to. */
    async orderKill(body: z.infer<typeof KillBody>, ctx: RequestContext): Promise<OrderObject> {
      await auth.requireCode(body.totp_code, { action: "response.kill" }, ctx);
      const launch = await readLaunch(ch, sessionOf(ctx).org_id, body.event_id);
      const { order, refused } = await placeOrder(
        {
          agent_id: launch.agentId,
          action: "kill",
          params: launch.process,
          event_id: body.event_id,
          reason: body.reason,
        },
        ctx,
      );
      if (refused === "unknown_agent") throw new NotFoundError();
      if (refused !== null) throw new ConflictError("the agent takes no order", refused);
      return order;
    },

    /** `GET /v1/response/orders`. */
    listOrders(query: unknown, ctx: RequestContext): Promise<Page<OrderObject>> {
      return readOrders(rawPool, sessionOf(ctx).org_id, query);
    },

    /** `GET /v1/response/orders/:id`: one order of the org, else 404. */
    async getOrder(id: string, ctx: RequestContext): Promise<OrderObject> {
      const order = await readOrder(rawPool, sessionOf(ctx).org_id, id);
      if (!order) throw new NotFoundError();
      return order;
    },
  };
}

export type ResponseService = ReturnType<typeof createResponseService>;
