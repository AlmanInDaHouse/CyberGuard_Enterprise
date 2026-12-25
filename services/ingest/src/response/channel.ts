import type { FastifyBaseLogger } from "fastify";
import type pg from "pg";
import type { AgentRequestRow } from "../agent-request.js";
import {
  type CommandResult,
  CommandResultSchema,
  type CommandState,
  CommandStateSchema,
} from "../schemas.js";

/**
 * SPEC-037 §Operational §3 — ingest's part of the response channel: what an authenticated request
 * of an agent says of the channel is recorded, and the agent's orders are read for its answer.
 * Ingest makes no order and checks no command's signature: the api signs one and the agent
 * verifies it (ADR-0023 §2). Its log names ids and codes, never a member it could not read.
 */

/** The orders one answer carries (§Operational §1). */
export const MAX_COMMANDS = 8;
/** Their JSON together, the array's brackets and commas included (§Data contracts §3). The agent
 *  keeps 64 KiB of an answer; a command is of at most 40 (§Data contracts §1), so the first fits. */
export const MAX_COMMANDS_BYTES = 48 * 1024;
/** The reports one body carries (§Data contracts §2). */
export const MAX_RESULTS = 16;

/** Whether the state the agent reports is another than the one its row holds. */
function stateChanged(row: AgentRequestRow, state: CommandState): boolean {
  const since = state.isolation_since === null ? null : Date.parse(state.isolation_since);
  return (
    row.command_key_id !== state.key_id ||
    row.command_sequence !== String(state.last_sequence) ||
    row.isolation !== state.isolation ||
    (row.isolation_since?.getTime() ?? null) !== since
  );
}

/**
 * The reports of a body that have §Data contracts §2's form, as sent; what has another is logged
 * and dropped, so that no report holds the agent's events back.
 */
function readResults(results: unknown, agentId: string, log: FastifyBaseLogger): CommandResult[] {
  const reports: CommandResult[] = [];
  if (results === undefined) return reports;
  const drop = (reason: string, fields: Record<string, unknown> = {}) =>
    log.warn({ agent_id: agentId, reason, ...fields }, "command result dropped");
  if (!Array.isArray(results)) {
    drop("malformed_results");
    return reports;
  }
  if (results.length > MAX_RESULTS) drop("too_many_results", { count: results.length });
  for (const [index, element] of results.slice(0, MAX_RESULTS).entries()) {
    const parsed = CommandResultSchema.safeParse(element);
    if (parsed.success) {
      reports.push(parsed.data);
    } else {
      drop("malformed_result", { index });
    }
  }
  return reports;
}

/**
 * Record what a body says of the channel: the agent's columns when a value differs from the
 * row's, and each report on the agent's own order of its id, if it has no outcome. Rejects when
 * Postgres does not take a write, and the request is then answered `503`; a body sent again
 * changes nothing that was written.
 *
 * A `command_state` of another form is logged and not written, and refuses nothing. The body is
 * signed by our own agent, so it is a defect of the agent's or a word of a newer one's; a `400`
 * would drop its events, and leaving out its orders would leave a host that cannot be released.
 */
export async function recordAgentResponse(args: {
  pool: pg.Pool;
  log: FastifyBaseLogger;
  agentId: string;
  /** The agent's row as the request read it. */
  row: AgentRequestRow;
  /** `command_state` and `command_results`, as sent. */
  state: unknown;
  results: unknown;
}): Promise<void> {
  const { pool, log, agentId, row } = args;

  const state = CommandStateSchema.safeParse(args.state);
  if (!state.success) {
    log.warn({ agent_id: agentId, reason: "malformed_state" }, "command state dropped");
  } else if (stateChanged(row, state.data)) {
    await pool.query(
      `UPDATE agents
          SET command_key_id = $2, command_sequence = $3, isolation = $4, isolation_since = $5,
              command_state_at = now()
        WHERE agent_id = $1`,
      [
        agentId,
        state.data.key_id,
        state.data.last_sequence,
        state.data.isolation,
        state.data.isolation_since,
      ],
    );
  }

  const results = readResults(args.results, agentId, log);
  if (results.length === 0) return;

  // An order the agent refused for its signature is one we did not make, whatever its id: a
  // forged one has no row, or copies the id of one that has its own report (§Operational §3).
  const forged = results.filter((r) => r.outcome === "refused" && r.step === "signature");
  if (forged.length > 0) {
    for (const { command_id } of forged) {
      log.error({ agent_id: agentId, command_id }, "command_signature_refused");
    }
    await pool.query("UPDATE agents SET command_signature_refused_at = now() WHERE agent_id = $1", [
      agentId,
    ]);
  }

  // The first report of each order: one statement changes a row once.
  const first = new Map<string, CommandResult>();
  for (const result of results) {
    if (!first.has(result.command_id)) first.set(result.command_id, result);
  }
  const reports = [...first.values()];
  const written = await pool.query<{ command_id: string; known: boolean }>(
    `WITH report AS (
       SELECT * FROM unnest($2::uuid[], $3::text[], $4::text[], $5::text[], $6::timestamptz[])
         AS r (command_id, outcome, detail, step, at)
     ), recorded AS (
       UPDATE response_orders o
          SET outcome = r.outcome, outcome_detail = r.detail, outcome_step = r.step,
              outcome_at = r.at
         FROM report r
        WHERE o.command_id = r.command_id AND o.agent_id = $1 AND o.outcome IS NULL
     )
     SELECT r.command_id,
            EXISTS (SELECT 1 FROM response_orders o
                     WHERE o.command_id = r.command_id AND o.agent_id = $1) AS known
       FROM report r`,
    [
      agentId,
      reports.map((r) => r.command_id),
      reports.map((r) => r.outcome),
      reports.map((r) => r.detail),
      reports.map((r) => r.step),
      reports.map((r) => r.at),
    ],
  );
  const forgedIds = new Set(forged.map((r) => r.command_id));
  for (const { command_id, known } of written.rows) {
    if (known || forgedIds.has(command_id)) continue;
    log.warn({ agent_id: agentId, reason: "unknown_order", command_id }, "command result dropped");
  }
}

/**
 * The agent's orders for this answer (§Data contracts §3): those with no outcome and not expired,
 * in ascending sequence, within the two bounds, `first_sent_at` set on those not sent before. An
 * order that does not fit holds the later ones back, since the agent refuses one below the last
 * sequence it accepted; one no answer could hold is passed over. A failure of either statement is
 * logged and gives none, so that an order never leaves without its row saying so.
 */
export async function dueCommands(
  pool: pg.Pool,
  log: FastifyBaseLogger,
  agentId: string,
): Promise<unknown[]> {
  try {
    const due = await pool.query<{ command_id: string; command: unknown; sent: boolean }>(
      `SELECT command_id, command, first_sent_at IS NOT NULL AS sent
         FROM response_orders
        WHERE agent_id = $1 AND outcome IS NULL AND expires_at > now()
        ORDER BY sequence
        LIMIT ${MAX_COMMANDS}`,
      [agentId],
    );
    const taken: typeof due.rows = [];
    let bytes = 1;
    for (const order of due.rows) {
      // Its JSON and the comma or the bracket after it.
      const size = Buffer.byteLength(JSON.stringify(order.command)) + 1;
      if (1 + size > MAX_COMMANDS_BYTES) {
        log.error(
          { agent_id: agentId, command_id: order.command_id },
          "response order too large to send",
        );
        continue;
      }
      if (bytes + size > MAX_COMMANDS_BYTES) break;
      bytes += size;
      taken.push(order);
    }
    const unsent = taken.filter((order) => !order.sent).map((order) => order.command_id);
    if (unsent.length > 0) {
      await pool.query(
        `UPDATE response_orders SET first_sent_at = now()
          WHERE command_id = ANY($1::uuid[]) AND first_sent_at IS NULL`,
        [unsent],
      );
    }
    return taken.map((order) => order.command);
  } catch (err) {
    log.error({ agent_id: agentId, error: String(err) }, "response orders not read");
    return [];
  }
}
