import type { Pool, PoolClient } from "pg";
import { BadRequestError } from "../errors.js";
import {
  UUID,
  before,
  clampLimit,
  decodeCursor,
  encodeCursor,
  iso,
  single,
} from "../fleet/paging.js";
import type { Page } from "../read/types.js";
import { fromStore } from "../stores.js";
import type { Action, KillParams } from "./command.js";

/**
 * SPEC-037 §Data contracts §7 — the orders as the api reads them: an order object and the org's
 * list. The table is ingest's (`ingest.response_orders`, §Data contracts §4), and is itself the
 * record of what was ordered: a kill's pid and image are those of the command that was signed. The
 * orderer's email is read from `users` when the answer is built; `null` for one no longer in the
 * org.
 */

const ACTIONS: readonly Action[] = ["isolate", "release", "kill"];
/** An agent's reports (§Data contracts §2). */
const OUTCOMES = [
  "done",
  "already",
  "not_found",
  "protected",
  "denied",
  "failed",
  "interrupted",
  "refused",
] as const;
type Outcome = (typeof OUTCOMES)[number];
type OrderState = "pending" | "sent" | "expired" | Outcome;

/** An order object (§Data contracts §7). */
export interface OrderObject {
  command_id: string;
  agent_id: string;
  hostname: string | null;
  action: Action;
  target: { event_id: string; pid: number; image_path: string } | null;
  reason: string;
  ordered_by_email: string | null;
  issued_at: string;
  expires_at: string;
  first_sent_at: string | null;
  outcome: Outcome | null;
  outcome_detail: string | null;
  outcome_step: string | null;
  outcome_at: string | null;
  recorded_at: string | null;
  state: OrderState;
}

interface OrderRow {
  command_id: string;
  agent_id: string;
  hostname: string | null;
  action: Action;
  event_id: string | null;
  params: KillParams;
  reason: string;
  ordered_by_email: string | null;
  issued_at: Date;
  expires_at: Date;
  first_sent_at: Date | null;
  outcome: Outcome | null;
  outcome_detail: string | null;
  outcome_step: string | null;
  outcome_at: Date | null;
  recorded_at: Date | null;
  state: OrderState;
  micros: string;
}

/** What a read runs on: the pool, or an order's client inside its transaction. */
type Db = Pool | PoolClient;

/** The orders with their host's name, their orderer's email and their state by the database's
 *  clock: `expired` is read, never stored, so a report that comes later is still the outcome. */
const ORDER_SELECT = `
  SELECT o.command_id, o.agent_id, a.hostname, o.action, o.event_id, o.command -> 'params' AS params,
         o.reason,
         (SELECT u.email FROM users u
           WHERE u.user_id = o.ordered_by AND u.org_id = o.org_id) AS ordered_by_email,
         o.issued_at, o.expires_at, o.first_sent_at, o.outcome, o.outcome_detail, o.outcome_step,
         o.outcome_at, o.recorded_at,
         CASE WHEN o.outcome IS NOT NULL THEN o.outcome
              WHEN o.expires_at <= now() THEN 'expired'
              WHEN o.first_sent_at IS NOT NULL THEN 'sent'
              ELSE 'pending' END AS state,
         (extract(epoch FROM o.created_at) * 1000000)::bigint::text AS micros
    FROM ingest.response_orders o
    JOIN ingest.agents a ON a.agent_id = o.agent_id`;

/** The state filter's condition for a state that is no outcome. */
const UNREPORTED: Record<string, string> = {
  pending: "o.outcome IS NULL AND o.expires_at > now() AND o.first_sent_at IS NULL",
  sent: "o.outcome IS NULL AND o.expires_at > now() AND o.first_sent_at IS NOT NULL",
  expired: "o.outcome IS NULL AND o.expires_at <= now()",
};

function orderObject(row: OrderRow): OrderObject {
  return {
    command_id: row.command_id,
    agent_id: row.agent_id,
    hostname: row.hostname,
    action: row.action,
    target:
      row.event_id === null
        ? null
        : { event_id: row.event_id, pid: row.params.pid, image_path: row.params.image_path },
    reason: row.reason,
    ordered_by_email: row.ordered_by_email,
    issued_at: row.issued_at.toISOString(),
    expires_at: row.expires_at.toISOString(),
    first_sent_at: iso(row.first_sent_at),
    outcome: row.outcome,
    outcome_detail: row.outcome_detail,
    outcome_step: row.outcome_step,
    outcome_at: iso(row.outcome_at),
    recorded_at: iso(row.recorded_at),
    state: row.state,
  };
}

/** One order of the org, or null. */
export async function readOrder(db: Db, orgId: string, id: string): Promise<OrderObject | null> {
  const r = await fromStore(() =>
    db.query<OrderRow>(`${ORDER_SELECT} WHERE o.command_id = $1 AND o.org_id = $2`, [id, orgId]),
  );
  const row = r.rows[0];
  return row ? orderObject(row) : null;
}

/** The org's orders, `(created_at, command_id)` descending, by `agent_id`, `action` and `state`; a
 *  filter with another value is a 400. */
export async function readOrders(
  pool: Pool,
  orgId: string,
  query: unknown,
): Promise<Page<OrderObject>> {
  const q = (query ?? {}) as Record<string, unknown>;
  const agentId = single(q.agent_id);
  if (agentId !== undefined && !UUID.test(agentId)) throw new BadRequestError("malformed agent_id");
  const action = single(q.action);
  if (action !== undefined && !(ACTIONS as readonly string[]).includes(action)) {
    throw new BadRequestError("malformed action");
  }
  const state = single(q.state);
  const outcome = (OUTCOMES as readonly string[]).includes(state ?? "");
  const unreported = state === undefined ? undefined : UNREPORTED[state];
  if (state !== undefined && !outcome && unreported === undefined) {
    throw new BadRequestError("malformed state");
  }
  const limit = clampLimit(q.limit);
  const rawCursor = single(q.cursor);
  const cur = rawCursor === undefined ? null : decodeCursor(rawCursor);

  const args: unknown[] = [orgId];
  const where = ["o.org_id = $1"];
  if (agentId !== undefined) {
    args.push(agentId.toLowerCase());
    where.push(`o.agent_id = $${args.length}::uuid`);
  }
  if (action !== undefined) {
    args.push(action);
    where.push(`o.action = $${args.length}`);
  }
  if (outcome) {
    args.push(state);
    where.push(`o.outcome = $${args.length}`);
  }
  if (unreported !== undefined) where.push(unreported);
  if (cur) {
    args.push(cur.t, cur.id);
    where.push(before("o.created_at", "o.command_id", args.length - 1));
  }
  args.push(limit + 1);
  const r = await fromStore(() =>
    pool.query<OrderRow>(
      `${ORDER_SELECT}
        WHERE ${where.join(" AND ")}
        ORDER BY o.created_at DESC, o.command_id DESC
        LIMIT $${args.length}`,
      args,
    ),
  );
  const rows = r.rows.slice(0, limit);
  const last = rows.at(-1);
  return {
    items: rows.map(orderObject),
    next_cursor: r.rows.length > limit && last ? encodeCursor(last.micros, last.command_id) : null,
  };
}
