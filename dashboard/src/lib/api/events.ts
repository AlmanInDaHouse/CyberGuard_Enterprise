import type { ApiClient } from "./client";
import { listPath } from "./incidents";

// SPEC-032 — the event explorer, as the dashboard reads and shows it: `GET /v1/events`, the
// search, and `GET /v1/events/timeline`, one agent's events in time order. The browser reaches
// them through the dashboard's handlers (`POST /api/events/search` and `/timeline`), the
// filters in the handlers' bodies and never in a URL (§Operational §5); an incident's Timeline
// tab reads the timeline from the page's server.

/** §Data contracts §3: a row, its members the columns' names; a member its class does not fill
 *  is `null`, and a viewer's logon carries no user name nor domain, nor the account that sudo turned
 *  into. */
export interface ExplorerEvent {
  event_id: string;
  agent_id: string;
  class_uid: number;
  activity_id: number;
  event_time: string;
  process_pid: number | null;
  process_uid: string | null;
  process_name: string | null;
  image_file_name: string | null;
  process_parent_pid: number | null;
  process_exit_code: number | null;
  src_ip: string | null;
  dst_ip: string | null;
  net_protocol: string | null;
  net_direction: string | null;
  src_port: number | null;
  dst_port: number | null;
  user_uid: string | null;
  user_name: string | null;
  user_domain: string | null;
  status_code: string | null;
  status_detail: string | null;
  auth_protocol: string | null;
  src_hostname: string | null;
  logon_type_id: number | null;
  status_id: number | null;
  auth_protocol_id: number | null;
  elevated_token: boolean | null;
  /** A Linux logon's three, `null` when they do not apply (SPEC-042 §Data contracts §7). */
  logon_service: string | null;
  logon_outcome: string | null;
  logon_target_user: string | null;
}

export interface ExplorerPage {
  items: ExplorerEvent[];
  next_cursor: string | null;
}

/** The classes the explorer reads, and their names. */
export const EVENT_CLASSES = [
  { id: "1007", name: "Process" },
  { id: "4001", name: "Network" },
  { id: "3002", name: "Logon" },
] as const;

/** A class's name, or its id. */
export function className(classUid: number): string {
  return EVENT_CLASSES.find((c) => c.id === String(classUid))?.name ?? String(classUid);
}

/** OCSF's activities of each class, by id; another id shows as its number. */
const ACTIVITIES: Record<number, Record<number, string>> = {
  1007: { 1: "Launch", 2: "Terminate", 3: "Open", 4: "Inject", 5: "Set user id" },
  4001: { 1: "Open", 2: "Close", 3: "Reset", 4: "Fail", 5: "Refuse", 6: "Traffic", 7: "Listen" },
  3002: {
    1: "Logon",
    2: "Logoff",
    3: "Authentication ticket",
    4: "Service ticket",
    5: "Service ticket renew",
    6: "Preauth",
  },
};

export function activityName(classUid: number, activityId: number): string {
  return ACTIVITIES[classUid]?.[activityId] ?? String(activityId);
}

/** What the page calls the service of a Linux logon (SPEC-042 §Operational §4). */
const LOGON_SERVICES: Readonly<Record<string, string>> = { ssh: "SSH", sudo: "sudo" };

export function logonServiceName(service: string): string {
  return LOGON_SERVICES[service] ?? service;
}

/** Why a Linux logon was refused, by the api's code. */
const LOGON_OUTCOMES: Readonly<Record<string, string>> = {
  no_such_account: "no such account",
  wrong_credential: "wrong password or key",
  not_allowed: "not allowed",
  unknown: "reason not known",
};

/** How a Linux logon ended, in words. Only a refusal has an outcome. */
export function logonOutcomeText({
  status_id,
  logon_outcome,
}: Pick<ExplorerEvent, "status_id" | "logon_outcome">): string {
  if (logon_outcome !== null) {
    return `Refused: ${LOGON_OUTCOMES[logon_outcome] ?? logon_outcome}`;
  }
  return status_id === 1 ? "Accepted" : "Refused";
}

/** A logon's user name and domain, and the filters on them, are an admin's and an analyst's
 *  (§Operational §1, Manuel's decision a1). The api withholds them; the form follows it. */
export function canFilterUserName(role: string): boolean {
  return role === "admin" || role === "analyst";
}

export type ExplorerMode = "search" | "timeline";

/** What an address of `/events` may carry (§Operational §5 and §6): the mode, the agent, the
 *  classes, the range and a process's uid; no other filter, which names a person or an address. */
export interface ExplorerAddress {
  mode: ExplorerMode;
  agent_id?: string;
  class_uid?: string[];
  from?: string;
  to?: string;
  process_uid?: string;
}

const UUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

/** The address's parameters `/events` reads, those of another form left out. */
export function explorerAddress(
  raw: Record<string, string | string[] | undefined>,
): ExplorerAddress {
  const one = (name: string): string | undefined => {
    const v = raw[name];
    return typeof v === "string" && v !== "" ? v : undefined;
  };
  const classes = (Array.isArray(raw.class_uid) ? raw.class_uid : [raw.class_uid]).filter(
    (c): c is string => EVENT_CLASSES.some((k) => k.id === c),
  );
  const agent = one("agent_id");
  const from = one("from");
  const to = one("to");
  const processUid = one("process_uid");
  return {
    mode: one("mode") === "timeline" ? "timeline" : "search",
    ...(agent !== undefined && UUID.test(agent) ? { agent_id: agent } : {}),
    ...(classes.length > 0 ? { class_uid: [...new Set(classes)] } : {}),
    ...(from !== undefined && ISO.test(from) ? { from } : {}),
    ...(to !== undefined && ISO.test(to) ? { to } : {}),
    ...(processUid !== undefined && processUid.length <= 128 ? { process_uid: processUid } : {}),
  };
}

/** `/events` at an address: the mode, then the parameters given, in §5's list alone. */
export function eventsHref(a: ExplorerAddress): string {
  const params = new URLSearchParams({ mode: a.mode });
  if (a.agent_id !== undefined) params.set("agent_id", a.agent_id);
  for (const c of a.class_uid ?? []) params.append("class_uid", c);
  if (a.from !== undefined) params.set("from", a.from);
  if (a.to !== undefined) params.set("to", a.to);
  if (a.process_uid !== undefined) params.set("process_uid", a.process_uid);
  return `/events?${params.toString()}`;
}

const MINUTE = 60_000;
export const PIVOT_MS = 30 * MINUTE;
/** The api's widest range (§Data contracts §6). */
export const MAX_RANGE_MS = 7 * 24 * 60 * MINUTE;
const EARLIEST = 0;

/** A row's time, `YYYY-MM-DD HH:MM:SS.nnnnnnnnn` in UTC, as milliseconds since 1970: its
 *  nanoseconds past the millisecond dropped. */
export function eventTimeMs(eventTime: string): number {
  return Date.parse(`${eventTime.slice(0, 10)}T${eventTime.slice(11, 23)}Z`);
}

/** §6's *This host ±30 minutes*: the row's time minus 30 minutes to its time plus 30. */
export function hostWindow(eventTime: string): { from: string; to: string } {
  const at = eventTimeMs(eventTime);
  return {
    from: new Date(Math.max(EARLIEST, at - PIVOT_MS)).toISOString(),
    to: new Date(at + PIVOT_MS).toISOString(),
  };
}

/** §6's incident window: from the earliest of the alerts' times minus 30 minutes to the latest
 *  plus 30, the start moved to 7 days before the end when the span is longer; null without an
 *  alert. */
export function incidentWindow(alertTimes: string[]): { from: string; to: string } | null {
  const times = alertTimes.map((t) => Date.parse(t)).filter((t) => !Number.isNaN(t));
  if (times.length === 0) return null;
  const to = Math.max(...times) + PIVOT_MS;
  const from = Math.max(Math.min(...times) - PIVOT_MS, to - MAX_RANGE_MS, EARLIEST);
  return { from: new Date(from).toISOString(), to: new Date(to).toISOString() };
}

/** A read of the explorer from a page's server: the page, or the api's status and `error`. */
export type ExplorerRead =
  | { ok: true; data: ExplorerPage }
  | { ok: false; status: number; error: string | null };

/** `GET /v1/events/timeline` from an incident page's server, with the session cookie alone and
 *  the request's `X-Forwarded-For` (§Operational §6). A refusal carries the api's `error`, so that
 *  the tab shows its status's message (§Data contracts §4). */
export async function getAgentTimeline(
  client: ApiClient,
  cookieHeader: string | undefined,
  forwarded: Record<string, string>,
  query: { agent_id: string; from: string; to: string; cursor?: string },
): Promise<ExplorerRead> {
  const res = await client.get(
    listPath("/v1/events/timeline", { ...query }),
    cookieHeader,
    forwarded,
  );
  if (res.status === 200) return { ok: true, data: res.body as ExplorerPage };
  const error = (res.body as { error?: unknown } | undefined)?.error;
  return { ok: false, status: res.status, error: typeof error === "string" ? error : null };
}

/** §6: each status of §Data contracts §4 has its message; the 422s ask for a narrower range,
 *  `rate_limited` for a minute's wait, `busy` for the running search's end. */
const MESSAGES: Record<string, string> = {
  range_required: "Give the range: a start and an end.",
  range_too_wide: "The range is longer than 7 days: give a narrower range.",
  page_too_large: "A page holds at most 500 events.",
  bad_request: "The search was refused: a value is not in the form it takes.",
  unauthorized: "Your session has ended: sign in again.",
  forbidden: "Your role does not search by a user's name or domain.",
  too_many_rows: "The search would read too many events: give a narrower range, or more filters.",
  timeout: "The search took too long: give a narrower range, or more filters.",
  rate_limited: "Too many searches in the last minute: wait a minute, then search again.",
  busy: "Your earlier search is still running: wait for it to end, then search again.",
  unavailable: "The events cannot be read now: try again later.",
};

/** The message of an answer that is not a page: by the api's `error`, else by its status. */
export function explorerMessage(status: number, error: string | null): string {
  if (error !== null && MESSAGES[error] !== undefined) return MESSAGES[error];
  if (status === 401) return MESSAGES.unauthorized as string;
  if (status === 403) return MESSAGES.forbidden as string;
  if (status === 503) return MESSAGES.unavailable as string;
  if (status === 0) return "The dashboard did not answer: try again.";
  return "The search failed.";
}
