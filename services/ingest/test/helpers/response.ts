import type pg from "pg";
import { v7 as uuidv7 } from "uuid";
import { vi } from "vitest";
import type { Config } from "../../src/config.js";
import { issueToken } from "./db.js";
import type { RenewHarness } from "./renew.js";
import {
  type AgentIdentity,
  type EnvelopeOptions,
  buildSignedEnvelope,
  enroll,
  postHeartbeat,
} from "./test-client.js";

// SPEC-037 — the response channel's fixtures: a command of §Data contracts §1's form and the
// order's row the api writes with it. Ingest verifies no command's signature (the agent does), so
// the one here is a text of the signature's form. The rows are written as the shared Postgres's
// superuser, which the table's triggers bind as they bind the api.

/** A `key_id` of §Data contracts §1's form. */
export const KEY_ID = `sha256:${"56475aa7".repeat(8)}`;

/** 15 minutes, an order's life (§Operational §1). */
export const ORDER_LIFE_MS = 15 * 60 * 1000;

/** What runs a statement: a pool, or a client inside a transaction. */
export type Queryable = Pick<pg.ClientBase, "query">;

export type Command = Record<string, unknown> & { command_id: string; sequence: number };

/** The database's present, to the millisecond, as epoch milliseconds: a command's `issued_at`,
 *  which the guard holds to within a minute of `now()`. */
export async function databaseNowMs(db: Queryable): Promise<number> {
  const r = await db.query<{ ms: string }>(
    "SELECT floor(extract(epoch FROM now()) * 1000)::bigint AS ms",
  );
  return Number(r.rows[0]?.ms);
}

export interface OrderFixture {
  agentId: string;
  orgId?: string;
  sequence: number;
  action?: "isolate" | "release" | "kill";
  commandId?: string;
  /** A kill's image; `C:\Probe\probe.exe` by default. */
  imagePath?: string;
  /** Milliseconds from the database's present to `issued_at`; 0 by default. */
  issuedInMs?: number;
  /** Milliseconds from `issued_at` to `expires_at`; 15 minutes by default. */
  lifeMs?: number;
}

/** The signed command of an order, as the api makes it (§Data contracts §1). */
export function buildCommand(order: OrderFixture, nowMs: number): Command {
  const action = order.action ?? "isolate";
  const issuedMs = nowMs + (order.issuedInMs ?? 0);
  return {
    command_version: "1",
    command_id: order.commandId ?? uuidv7(),
    org_id: order.orgId ?? "default",
    agent_id: order.agentId,
    sequence: order.sequence,
    action,
    params:
      action === "kill"
        ? {
            pid: 4312,
            created_time: "1798192800123456700",
            image_path: order.imagePath ?? "C:\\Probe\\probe.exe",
          }
        : {},
    issued_at: new Date(issuedMs).toISOString(),
    expires_at: new Date(issuedMs + (order.lifeMs ?? ORDER_LIFE_MS)).toISOString(),
    key_id: KEY_ID,
    signature: "A".repeat(86),
  };
}

/** The row of `command` as the api inserts it, each column from the command unless `columns`
 *  gives another. */
export function orderInsert(
  command: Command,
  columns: Record<string, unknown> = {},
): { text: string; values: unknown[] } {
  const row: Record<string, unknown> = {
    command_id: command.command_id,
    org_id: command.org_id,
    agent_id: command.agent_id,
    sequence: command.sequence,
    action: command.action,
    event_id: command.action === "kill" ? globalThis.crypto.randomUUID() : null,
    command: JSON.stringify(command),
    reason: "a test's order",
    ordered_by: globalThis.crypto.randomUUID(),
    issued_at: command.issued_at,
    expires_at: command.expires_at,
    ...columns,
  };
  const names = Object.keys(row);
  return {
    text: `INSERT INTO response_orders (${names.join(", ")})
           VALUES (${names.map((_, i) => `$${i + 1}`).join(", ")})`,
    values: Object.values(row),
  };
}

/** An order for an agent, as the api writes one; returns its command. */
export async function insertOrder(db: Queryable, order: OrderFixture): Promise<Command> {
  const command = buildCommand(order, await databaseNowMs(db));
  const { text, values } = orderInsert(command);
  await db.query(text, values);
  return command;
}

export interface OrderRow {
  first_sent_at: Date | null;
  outcome: string | null;
  outcome_detail: string | null;
  outcome_step: string | null;
  outcome_at: Date | null;
  recorded_at: Date | null;
}

/** What ingest writes of an order. */
export async function orderRow(db: Queryable, commandId: string): Promise<OrderRow> {
  const r = await db.query<OrderRow>(
    `SELECT first_sent_at, outcome, outcome_detail, outcome_step, outcome_at, recorded_at
       FROM response_orders WHERE command_id = $1`,
    [commandId],
  );
  const row = r.rows[0];
  if (row === undefined) throw new Error(`no order ${commandId}`);
  return row;
}

export interface ChannelRow {
  command_key_id: string | null;
  command_sequence: string | null;
  isolation: string | null;
  isolation_since: Date | null;
  command_state_at: Date | null;
  command_signature_refused_at: Date | null;
}

/** An agent's six columns of the channel (§Data contracts §4). */
export async function channelRow(db: Queryable, agentId: string): Promise<ChannelRow> {
  const r = await db.query<ChannelRow>(
    `SELECT command_key_id, command_sequence, isolation, isolation_since, command_state_at,
            command_signature_refused_at
       FROM agents WHERE agent_id = $1`,
    [agentId],
  );
  const row = r.rows[0];
  if (row === undefined) throw new Error(`no agent row for ${agentId}`);
  return row;
}

/** A `command_state` of §Data contracts §2's form: a pinned key, nothing accepted, no isolation. */
export function commandState(members: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    key_id: KEY_ID,
    last_sequence: 0,
    isolation: "none",
    isolation_since: null,
    ...members,
  };
}

/** An element of `command_results` (§Data contracts §2): `done` unless `members` says otherwise. */
export function commandResult(
  commandId: string,
  members: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    command_id: commandId,
    outcome: "done",
    detail: null,
    step: null,
    at: "2026-12-25T10:00:01.234Z",
    ...members,
  };
}

/** An enrolled agent of the harness's. */
export async function enrolled(harness: RenewHarness, config: Config): Promise<AgentIdentity> {
  return enroll(harness.enrollUrl, await issueToken(config));
}

export interface ChannelAnswer {
  status: number;
  retryAfter?: string;
  body: { status?: string; error?: string; commands?: Command[] };
}

/** One heartbeat of an agent, its answer parsed. The body has the channel's members only when
 *  `opts.body` gives them. */
export async function heartbeat(
  harness: RenewHarness,
  identity: AgentIdentity,
  opts: EnvelopeOptions = {},
): Promise<ChannelAnswer> {
  const result = await postHeartbeat(harness.heartbeatUrl, {
    caCertPem: harness.caCertPem,
    identity,
    envelope: await buildSignedEnvelope(identity, opts),
  });
  return {
    status: result.status,
    ...(result.retryAfter === undefined ? {} : { retryAfter: result.retryAfter }),
    body: JSON.parse(result.bodyText) as ChannelAnswer["body"],
  };
}

/** The text of each statement the harness's pool ran during `body`, in order; one `fails`
 *  accepts is refused instead of sent. */
export async function statementsDuring(
  harness: RenewHarness,
  body: () => Promise<void>,
  fails: (text: string) => boolean = () => false,
): Promise<string[]> {
  const pool = harness.services.pool;
  const query = pool.query.bind(pool) as (...args: unknown[]) => unknown;
  const texts: string[] = [];
  const spy = vi.spyOn(pool, "query").mockImplementation(((...args: unknown[]) => {
    const text = String(args[0]);
    texts.push(text);
    if (fails(text)) return Promise.reject(new Error("a test's injected Postgres failure"));
    return query(...args);
  }) as never);
  try {
    await body();
  } finally {
    spy.mockRestore();
  }
  return texts;
}
