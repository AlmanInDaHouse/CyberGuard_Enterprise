import type { ApiClient } from "./client";
import type { ReadResult } from "./result";
import type { Page } from "./types";

/** An item of `GET /v1/enrollment-tokens` (SPEC-026 §Data contracts §3): never the token or its
 *  hash. */
export interface TokenItem {
  token_id: string;
  max_uses: number;
  uses: number;
  issued_at: string;
  expires_at: string;
  withdrawn_at: string | null;
  state: string;
}

/** The answer of `POST /v1/enrollment-tokens`: the token, answered once. */
export interface IssuedToken {
  token_id: string;
  token: string;
  max_uses: number;
  expires_at: string;
}

/** Enrollment tokens are an admin's alone: list, issue, withdraw (SPEC-026 §Operational §1). */
export function canManageTokens(role: string): boolean {
  return role === "admin";
}

/** A token for several uses: 2 to 1000 uses, for 1 to 168 hours (SPEC-026 §Data contracts §3). */
export const SEVERAL_USES = { min: 2, max: 1000 } as const;
export const SEVERAL_HOURS = { min: 1, max: 168 } as const;

/** `GET /v1/enrollment-tokens`: a page of the org's tokens, the latest issued first, after
 *  `cursor`, the api's opaque text (SPEC-026 §Operational §9, phase 3). A 400 is a cursor the api
 *  did not issue, a 403 a role the tokens are not for. */
export async function getTokens(
  client: ApiClient,
  cookieHeader: string | undefined,
  cursor: string | undefined,
): Promise<ReadResult<Page<TokenItem>>> {
  const path =
    cursor === undefined
      ? "/v1/enrollment-tokens"
      : `/v1/enrollment-tokens?cursor=${encodeURIComponent(cursor)}`;
  const res = await client.get(path, cookieHeader);
  if (res.status === 401) return { ok: false, reason: "unauthenticated" };
  if (res.status === 403) return { ok: false, reason: "forbidden" };
  if (res.status === 400) return { ok: false, reason: "bad_request" };
  if (res.status !== 200) throw new Error(`read-API GET /v1/enrollment-tokens: ${res.status}`);
  return { ok: true, data: res.body as Page<TokenItem> };
}
