import type { ApiClient } from "./client";
import { listPath } from "./incidents";
import type { ReadResult } from "./result";
import type { SilenceItem } from "./silence";
import type { Page } from "./types";

/** Whether an agent takes the api's orders, and the last it said of its isolation (SPEC-037 §Data
 *  contracts §7): `isolation` is §2's six words, `null` while it never reported one. */
export interface AgentResponse {
  status: "ready" | "no_channel" | "no_key" | "other_key";
  isolation: string | null;
  isolation_since: string | null;
  state_changed_at: string | null;
  signature_refused_at: string | null;
}

/** An item of `GET /v1/agents` (SPEC-026 §Data contracts §3): §1's `SELECT` grant on `agents`,
 *  `org_id` aside, never a key or a certificate; whether the agent is there, what kind of computer
 *  it runs on and an admin's mark (SPEC-036 Amendment 2026-12-25 §5); and its response channel
 *  (SPEC-037). */
export interface AgentItem {
  agent_id: string;
  enrolled_at: string;
  expires_at: string;
  last_seen: string | null;
  enrolled_by_token_id: string | null;
  hostname: string | null;
  /** The last text the agent sent of its platform. */
  platform: string | null;
  /** What it enrolled as (SPEC-042 §Data contracts §1): `windows`, `linux`, or `other` for any other
   *  text, which the server does not keep. */
  enrolled_platform: string;
  agent_version: string | null;
  revoked_at: string | null;
  revocation_reason: string | null;
  duplicate_signal: string | null;
  duplicate_signal_at: string | null;
  presence: string;
  /** `server`, `workstation`, or `null` for an agent that never said it. */
  host_kind: string | null;
  /** Whether the computer is always on, by an admin's word; `null` where its kind decides. */
  always_on: boolean | null;
  response: AgentResponse;
}

/** `GET /v1/agents/:id`'s answer: the item, and the agent's last 20 silences, the latest first. */
export interface AgentDetail extends AgentItem {
  silences: SilenceItem[];
}

/** What the agent enrolled as, in words, when what it says now is another platform (SPEC-042
 *  §Operational §2 and §4); else null. Its events are still judged by the one it enrolled as. */
export function enrolledAs({
  platform,
  enrolled_platform: enrolled,
}: Pick<AgentItem, "platform" | "enrolled_platform">): string | null {
  const says = platform === "windows" || platform === "linux" ? platform : "other";
  if (platform === null || says === enrolled) return null;
  return `enrolled as ${enrolled === "other" ? "another platform" : enrolled}`;
}

/** The list's `state` filter, as the api reads it: active is not revoked. */
export const AGENT_STATES = ["active", "revoked"] as const;

/** The agents' inventory is an admin's and an analyst's (SPEC-026 §Operational §1). */
export function canReadAgents(role: string): boolean {
  return role === "admin" || role === "analyst";
}

/** The mark of a computer as always on, or not, is an admin's alone (SPEC-036 Amendment 2026-12-25
 *  §5). */
export function canMarkAgents(role: string): boolean {
  return role === "admin";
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

/** `GET /v1/agents/:id`: one agent of the org, for its page and for an incident's (SPEC-037
 *  §Operational §10). Any other answer is `unavailable`, which the page that reads it decides. */
export async function getAgent(
  client: ApiClient,
  cookieHeader: string | undefined,
  id: string,
): Promise<ReadResult<AgentDetail>> {
  const res = await client.get(`/v1/agents/${encodeURIComponent(id)}`, cookieHeader);
  if (res.status === 401) return { ok: false, reason: "unauthenticated" };
  if (res.status === 403) return { ok: false, reason: "forbidden" };
  if (res.status === 404) return { ok: false, reason: "not_found" };
  if (res.status !== 200) return { ok: false, reason: "unavailable" };
  return { ok: true, data: res.body as AgentDetail };
}

/** A revocation's reason as the api bounds it: 1 to 500 code points, counted as the database's
 *  `char_length` counts them. */
export function reasonAccepted(reason: string): boolean {
  const n = [...reason].length;
  return n >= 1 && n <= 500;
}
