import type { UserItem } from "@/components/users-admin";
import type { ApiClient } from "./client";
import type { ReadResult } from "./result";
import type { AssignableUser, Page } from "./types";

/** `GET /v1/users` (SPEC-026 §Data contracts §3), an admin's: a page of the org's users after
 *  `cursor`, the api's opaque text, which the page passes on as it came. */
export async function getUsers(
  client: ApiClient,
  cookieHeader: string | undefined,
  cursor: string | undefined,
): Promise<ReadResult<Page<UserItem>>> {
  const path =
    cursor === undefined ? "/v1/users" : `/v1/users?cursor=${encodeURIComponent(cursor)}`;
  const res = await client.get(path, cookieHeader);
  if (res.status === 401) return { ok: false, reason: "unauthenticated" };
  if (res.status === 403) return { ok: false, reason: "forbidden" };
  if (res.status === 400) return { ok: false, reason: "bad_request" };
  if (res.status !== 200) throw new Error(`read-API GET /v1/users: ${res.status}`);
  return { ok: true, data: res.body as Page<UserItem> };
}

/** The assignee's picker reads up to this many pages of 200, the list's largest page. */
export const ASSIGNABLE_PAGES = 10;

/** The assignable users, and whether the list holds all of them. */
export interface AssignableUsers {
  items: AssignableUser[];
  complete: boolean;
}

/**
 * `GET /v1/users/assignable` (SPEC-026 §Data contracts §3), an admin's or an analyst's: the
 * org's users an incident can be assigned to, page after page, up to `ASSIGNABLE_PAGES`; past
 * them `complete` is false, which the picker says. A 401 is the page's; a 403 is `forbidden`;
 * any other answer, `unavailable`.
 */
export async function getAssignableUsers(
  client: ApiClient,
  cookieHeader: string | undefined,
): Promise<ReadResult<AssignableUsers>> {
  const items: AssignableUser[] = [];
  let cursor: string | null = null;
  for (let page = 0; page < ASSIGNABLE_PAGES; page++) {
    const path: string =
      cursor === null
        ? "/v1/users/assignable?limit=200"
        : `/v1/users/assignable?limit=200&cursor=${encodeURIComponent(cursor)}`;
    const res = await client.get(path, cookieHeader);
    if (res.status === 401) return { ok: false, reason: "unauthenticated" };
    if (res.status === 403) return { ok: false, reason: "forbidden" };
    if (res.status !== 200) return { ok: false, reason: "unavailable" };
    const answered = res.body as Page<AssignableUser>;
    items.push(...answered.items);
    cursor = answered.next_cursor;
    if (cursor === null) return { ok: true, data: { items, complete: true } };
  }
  return { ok: true, data: { items, complete: false } };
}
