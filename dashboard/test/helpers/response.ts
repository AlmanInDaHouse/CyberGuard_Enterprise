import type { AgentDetail, AgentResponse } from "../../src/lib/api/agents";
import type { OrderObject } from "../../src/lib/api/response";

// SPEC-037 §Data contracts §7 — an agent's item and an order object, as the api answers them.

type Over = Partial<Omit<AgentDetail, "response">> & { response?: Partial<AgentResponse> };

/** A host that takes orders and is not isolated, seen at `last_seen`, with no silences: an agent's
 *  item, and its detail. */
export function agentOf(over: Over = {}): AgentDetail {
  const { response, ...rest } = over;
  return {
    agent_id: "aaaaaaaa-1111-4111-8111-111111111111",
    enrolled_at: "2026-12-01T09:00:00.000Z",
    expires_at: "2027-03-01T09:00:00.000Z",
    last_seen: "2026-12-25T10:00:00.000Z",
    enrolled_by_token_id: null,
    hostname: "WS-FIN-014",
    platform: "windows",
    enrolled_platform: "windows",
    agent_version: "1.1.0",
    revoked_at: null,
    revocation_reason: null,
    duplicate_signal: null,
    duplicate_signal_at: null,
    presence: "reporting",
    host_kind: "workstation",
    always_on: null,
    silences: [],
    ...rest,
    response: {
      status: "ready",
      isolation: "none",
      isolation_since: null,
      state_changed_at: "2026-12-25T09:00:00.000Z",
      signature_refused_at: null,
      ...response,
    },
  };
}

/** An isolation just ordered, which no answer carried yet. */
export function orderOf(over: Partial<OrderObject> = {}): OrderObject {
  return {
    command_id: "0195f000-0000-7000-8000-000000000001",
    agent_id: "aaaaaaaa-1111-4111-8111-111111111111",
    hostname: "WS-FIN-014",
    action: "isolate",
    target: null,
    reason: "files encrypted, INC-4411",
    ordered_by_email: "ana@responsedash.test",
    issued_at: "2026-12-25T10:00:10.000Z",
    expires_at: "2026-12-25T10:15:10.000Z",
    first_sent_at: null,
    outcome: null,
    outcome_detail: null,
    outcome_step: null,
    outcome_at: null,
    recorded_at: null,
    state: "pending",
    ...over,
  };
}
