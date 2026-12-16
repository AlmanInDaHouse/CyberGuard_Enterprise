import type { ApiClient } from "./client";
import { listPath } from "./incidents";
import type { ReadResult } from "./result";
import type { Page, ResolvedAlert } from "./types";

// SPEC-031 §Data contracts §4 and §5 — the detection controls as the dashboard reads them: the
// rules and their state in the org, the suppressions, an alert's detail and the controls'
// history. The role shows or hides a control; the api's checks decide (§Operational §7).

/** A rule's state in the org, as a rule object answers it. */
export interface RuleState {
  enabled: boolean;
  reason: string;
  changed_at: string;
  changed_by_email: string | null;
}

/** A rule object (§Data contracts §5). */
export interface RuleObject {
  rule_id: string;
  title: string;
  level: string;
  severity_id: number;
  category: string;
  class_uid: number;
  cg_mitre: { tactics: string[]; techniques: string[] };
  loaded: boolean;
  enabled: boolean;
  state: RuleState | null;
  alerts_30d: number;
  suppressed_30d: number;
  active_suppressions: number;
}

/** A suppression's condition keys (§Data contracts §2), in their order. */
export const CONDITION_KEYS = [
  "agent_id",
  "image",
  "parent_image",
  "src_ip",
  "dst_ip",
  "user_name",
] as const;
export type ConditionKey = (typeof CONDITION_KEYS)[number];

/** A suppression object (§Data contracts §5). */
export interface SuppressionObject {
  suppression_id: string;
  rule_id: string;
  rule_title: string;
  conditions: Partial<Record<ConditionKey, string | null>>;
  withheld: string[];
  reason: string;
  created_at: string;
  created_by_email: string | null;
  expires_at: string;
  revoked_at: string | null;
  revoked_by_email: string | null;
  state: "active" | "expired" | "revoked";
  alerts_suppressed: number;
}

/** An alert detail object (§Data contracts §5). */
export interface AlertDetail extends ResolvedAlert {
  agent_id: string;
  source_events: string[];
  match_fields: Record<string, string> | null;
  user_name: string | null;
  withheld: string[];
  suppression: SuppressionObject | null;
}

/** A row of the controls' history, `org_id` aside. */
export interface DetectionHistoryItem {
  history_id: string;
  object_kind: string;
  object_id: string;
  field: string;
  old_value: string | null;
  new_value: string | null;
  reason: string | null;
  changed_at: string;
  changed_by_role: string;
}

/** A suppression's creation, expiry and revocation, and a rule's state, are an admin's alone
 *  (§Operational §1). */
export function canManageControls(role: string): boolean {
  return role === "admin";
}

/** A rule's id (SPEC-016 §Data contracts §1). */
export const RULE_ID = /^rule[.][a-z0-9_]+$/;

export const SUPPRESSION_STATES = ["active", "expired", "revoked"] as const;

/** The alerts list's suppression filter: the suppressed alerts hidden (the default), included or
 *  alone. */
export const SUPPRESSED_FILTERS = [
  { value: "exclude", label: "Hidden" },
  { value: "include", label: "Included" },
  { value: "only", label: "Only suppressed" },
] as const;

/** Each condition's label. */
export const CONDITION_LABELS: Readonly<Record<ConditionKey, string>> = {
  agent_id: "Agent",
  image: "Image",
  parent_image: "Parent image",
  src_ip: "Source address",
  dst_ip: "Destination address",
  user_name: "User name",
};

/** The conditions a rule of `classUid` carries (§Data contracts §2): the agent for every class;
 *  a process's image and parent image; a connection's actor's image (SPEC-034 §Operational §2)
 *  and its two addresses; a logon's source address and user name. */
export function conditionsOfClass(classUid: number): ConditionKey[] {
  switch (classUid) {
    case 1007:
      return ["agent_id", "image", "parent_image"];
    case 4001:
      return ["agent_id", "image", "src_ip", "dst_ip"];
    case 3002:
      return ["agent_id", "src_ip", "user_name"];
    default:
      return ["agent_id"];
  }
}

/** A reason as the api bounds it: 1 to 500 code points. */
export function reasonAccepted(reason: string): boolean {
  const n = [...reason].length;
  return n >= 1 && n <= 500;
}

/** A read of the api: its 401, 403, 404, 400 and 503 as a page decides them. */
async function read<T>(
  client: ApiClient,
  cookieHeader: string | undefined,
  path: string,
  forwarded?: Record<string, string>,
): Promise<ReadResult<T>> {
  const res = await client.get(path, cookieHeader, forwarded);
  if (res.status === 401) return { ok: false, reason: "unauthenticated" };
  if (res.status === 403) return { ok: false, reason: "forbidden" };
  if (res.status === 404) return { ok: false, reason: "not_found" };
  if (res.status === 400) return { ok: false, reason: "bad_request" };
  if (res.status === 503) return { ok: false, reason: "unavailable" };
  if (res.status !== 200) throw new Error(`read-API GET ${path.split("?")[0]}: ${res.status}`);
  return { ok: true, data: res.body as T };
}

/** `GET /v1/rules`: a page of the loaded rules, after `cursor`. */
export function getRules(
  client: ApiClient,
  cookieHeader: string | undefined,
  cursor?: string,
): Promise<ReadResult<Page<RuleObject>>> {
  return read(client, cookieHeader, listPath("/v1/rules", { cursor }));
}

/** `GET /v1/rules/:rule_id`: a rule of the catalog, loaded or not. */
export function getRule(
  client: ApiClient,
  cookieHeader: string | undefined,
  ruleId: string,
): Promise<ReadResult<RuleObject>> {
  return read(client, cookieHeader, `/v1/rules/${ruleId}`);
}

/** `GET /v1/suppressions`: a page of the org's suppressions by rule and state. */
export function getSuppressions(
  client: ApiClient,
  cookieHeader: string | undefined,
  query: { rule_id?: string; state?: string; cursor?: string },
): Promise<ReadResult<Page<SuppressionObject>>> {
  return read(client, cookieHeader, listPath("/v1/suppressions", { ...query }));
}

/** `GET /v1/alerts/:id`: an alert's detail. */
export function getAlertDetail(
  client: ApiClient,
  cookieHeader: string | undefined,
  id: string,
): Promise<ReadResult<AlertDetail>> {
  return read(client, cookieHeader, `/v1/alerts/${id}`);
}

/** The controls' history's filters, each as the api reads it. */
export interface DetectionHistoryQuery {
  object_kind?: string;
  object_id?: string;
  since?: string;
  until?: string;
}

const UUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
/** A time as the api reads it: ISO 8601 with its offset. The api checks it is a real instant. */
const TIME =
  /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,6})?(Z|[+-][0-9]{2}:[0-9]{2})$/;
export const HISTORY_OBJECT_KINDS = ["rule", "suppression"] as const;

const keep = (value: string | undefined, ok: (v: string) => boolean) =>
  value !== undefined && ok(value) ? value : undefined;

/** The history's filters a page's address gives, those the api would refuse left out. */
export function detectionHistoryFilters(
  raw: Record<string, string | undefined>,
): DetectionHistoryQuery {
  return {
    object_kind: keep(raw.object_kind, (v) =>
      (HISTORY_OBJECT_KINDS as readonly string[]).includes(v),
    ),
    object_id: keep(raw.object_id, (v) => RULE_ID.test(v) || UUID.test(v)),
    since: keep(raw.since, (v) => TIME.test(v)),
    until: keep(raw.until, (v) => TIME.test(v)),
  };
}

/** `GET /v1/detection-history`, with the session cookie alone and the request's
 *  `X-Forwarded-For`: a read the api records (`audit.read`). */
export function getDetectionHistory(
  client: ApiClient,
  cookieHeader: string | undefined,
  forwarded: Record<string, string>,
  query: DetectionHistoryQuery & { cursor?: string },
): Promise<ReadResult<Page<DetectionHistoryItem>>> {
  return read(client, cookieHeader, listPath("/v1/detection-history", { ...query }), forwarded);
}
