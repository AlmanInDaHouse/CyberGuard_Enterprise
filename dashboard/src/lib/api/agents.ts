import type { ApiClient } from "./client";
import { listPath } from "./incidents";
import type { ReadResult } from "./result";
import type { Page } from "./types";

/** An item of `GET /v1/agents` (SPEC-026 §Data contracts §3): §1's `SELECT` grant on `agents`,
 *  `org_id` aside, never a key or a certificate. */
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

/** The list's `state` filter, as the api reads it: active is not revoked. */
export const AGENT_STATES = ["active", "revoked"] as const;

/** The agents' inventory is an admin's and an analyst's (SPEC-026 §Operational §1). */
export function canReadAgents(role: string): boolean {
  return role === "admin" || role === "analyst";
}

/** A revocation is an admin's alone (SPEC-026 §Operational §1). */
export function canRevokeAgents(role: string): boolean {
  return role === "admin";
}

/** The agents list's filters, each as the api reads it. */
export interface AgentsQuery {
  state?: string;
  token_id?: string;
  cursor?: string;
}

/** `GET /v1/agents`: a page of the org's agents by the filters given, after `cursor`, the api's
 *  opaque text (SPEC-026 §Operational §9, phase 3). A 400 is a filter or a cursor the api
 *  refused, a 403 a role the inventory is not for. */
export async function getAgents(
  client: ApiClient,
  cookieHeader: string | undefined,
  query: AgentsQuery = {},
): Promise<ReadResult<Page<AgentItem>>> {
  const res = await client.get(
    listPath("/v1/agents", {
      state: query.state,
      token_id: query.token_id,
      cursor: query.cursor,
    }),
    cookieHeader,
  );
  if (res.status === 401) return { ok: false, reason: "unauthenticated" };
  if (res.status === 403) return { ok: false, reason: "forbidden" };
  if (res.status === 400) return { ok: false, reason: "bad_request" };
  if (res.status !== 200) throw new Error(`read-API GET /v1/agents: ${res.status}`);
  return { ok: true, data: res.body as Page<AgentItem> };
}

/** A revocation's reason as the api bounds it: 1 to 500 code points, counted as the database's
 *  `char_length` counts them, and not blank, which the page asks for though the api takes it. */
export function reasonAccepted(reason: string): boolean {
  const n = [...reason].length;
  return n >= 1 && n <= 500 && reason.trim() !== "";
}
