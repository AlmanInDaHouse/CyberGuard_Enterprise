import type { ApiClient } from "./client";
import { listPath } from "./incidents";
import type { ReadResult } from "./result";
import type { Page } from "./types";

/** An item of `GET /v1/audit-log` (SPEC-026 §Data contracts §3, *The audit view*). */
export interface AuditLogItem {
  id: string;
  occurred_at: string;
  user_id: string | null;
  user_email: string | null;
  action: string;
  target_id: string | null;
  outcome: string;
  source_ip: string | null;
  correlation_id: string | null;
  detail: Record<string, string> | null;
}

/** An item of `GET /v1/triage-history`: §Data contracts §1's row, `org_id` aside, with the
 *  assignees' emails. */
export interface TriageHistoryItem {
  history_id: string;
  object_kind: string;
  object_id: string;
  field: string;
  old_value: string | null;
  new_value: string | null;
  changed_at: string;
  changed_by_role: string;
  old_email: string | null;
  new_email: string | null;
}

/** What an action's code says, for those whose code alone does not: the AI's (SPEC-039 §Operational
 *  §10) and the reading of command lines (SPEC-041 §Operational §6). They name the act, done or
 *  refused, which the row's outcome says. */
const ACTION_WORDS: Readonly<Record<string, string>> = {
  "ai.switch.on": "Turning the AI triage on",
  "ai.switch.off": "Turning the AI triage off",
  "ai.price.set": "Writing the AI's price",
  "ai.copy.request": "Asking for a copy of what was sent to the AI",
  "ai.copy.read": "Reading a copy of what was sent to the AI",
  "command_line.read": "Reading command lines",
};

export function actionWords(action: string): string | null {
  return ACTION_WORDS[action] ?? null;
}

/** The audit view is an admin's alone (SPEC-026 §Operational §1). */
export function canReadAudit(role: string): boolean {
  return role === "admin";
}

export const OUTCOMES = ["ok", "denied", "error"] as const;
export const OBJECT_KINDS = ["incident", "alert"] as const;

const UUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const ACTION = /^[a-z0-9_.]{1,64}$/;
/** A time as the api reads it: ISO 8601 with its offset. The api checks it is a real instant. */
const TIME =
  /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,6})?(Z|[+-][0-9]{2}:[0-9]{2})$/;

/** The audit log's filters, each as the api reads it. */
export interface AuditLogQuery {
  action?: string;
  user_id?: string;
  outcome?: string;
  since?: string;
  until?: string;
}

/** The triage history's filters, each as the api reads it. */
export interface TriageHistoryQuery {
  object_kind?: string;
  object_id?: string;
  since?: string;
  until?: string;
}

const keep = (value: string | undefined, ok: (v: string) => boolean) =>
  value !== undefined && ok(value) ? value : undefined;

/** The audit log's filters a page's address gives, those the api would refuse left out. */
export function auditLogFilters(raw: Record<string, string | undefined>): AuditLogQuery {
  return {
    action: keep(raw.action, (v) => ACTION.test(v)),
    user_id: keep(raw.user_id, (v) => UUID.test(v)),
    outcome: keep(raw.outcome, (v) => (OUTCOMES as readonly string[]).includes(v)),
    since: keep(raw.since, (v) => TIME.test(v)),
    until: keep(raw.until, (v) => TIME.test(v)),
  };
}

/** The triage history's filters a page's address gives, those the api would refuse left out. */
export function triageHistoryFilters(raw: Record<string, string | undefined>): TriageHistoryQuery {
  return {
    object_kind: keep(raw.object_kind, (v) => (OBJECT_KINDS as readonly string[]).includes(v)),
    object_id: keep(raw.object_id, (v) => UUID.test(v)),
    since: keep(raw.since, (v) => TIME.test(v)),
    until: keep(raw.until, (v) => TIME.test(v)),
  };
}

/** A read of the audit view: 401 the login's, 403 `forbidden`, 400 a filter or cursor refused,
 *  503 `unavailable`, the read not recorded and no row sent (§Operational §8). */
async function readView<T>(
  client: ApiClient,
  cookieHeader: string | undefined,
  forwarded: Record<string, string>,
  path: string,
): Promise<ReadResult<Page<T>>> {
  const res = await client.get(path, cookieHeader, forwarded);
  if (res.status === 401) return { ok: false, reason: "unauthenticated" };
  if (res.status === 403) return { ok: false, reason: "forbidden" };
  if (res.status === 400) return { ok: false, reason: "bad_request" };
  if (res.status === 503) return { ok: false, reason: "unavailable" };
  if (res.status !== 200) throw new Error(`read-API GET ${path.split("?")[0]}: ${res.status}`);
  return { ok: true, data: res.body as Page<T> };
}

/** `GET /v1/audit-log`, with the session cookie alone and the request's `X-Forwarded-For`: a
 *  read that records a source address (SPEC-026 §Operational §9). */
export function getAuditLog(
  client: ApiClient,
  cookieHeader: string | undefined,
  forwarded: Record<string, string>,
  query: AuditLogQuery & { cursor?: string },
): Promise<ReadResult<Page<AuditLogItem>>> {
  return readView(client, cookieHeader, forwarded, listPath("/v1/audit-log", { ...query }));
}

/** `GET /v1/triage-history`, as `getAuditLog` reads. */
export function getTriageHistory(
  client: ApiClient,
  cookieHeader: string | undefined,
  forwarded: Record<string, string>,
  query: TriageHistoryQuery & { cursor?: string },
): Promise<ReadResult<Page<TriageHistoryItem>>> {
  return readView(client, cookieHeader, forwarded, listPath("/v1/triage-history", { ...query }));
}
