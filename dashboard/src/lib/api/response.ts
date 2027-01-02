import type { AgentItem } from "./agents";
import type { ApiClient } from "./client";
import { listPath } from "./incidents";
import type { ReadResult } from "./result";
import type { Page } from "./types";

// SPEC-037 — the response as the dashboard reads and words it: the orders, a host's state and why a
// host takes no order. The api answers codes; the words are here, for the pages and the forms
// alike. The role shows or hides an order; the api's checks decide.

/** An order object (§Data contracts §7). */
export interface OrderObject {
  command_id: string;
  agent_id: string;
  hostname: string | null;
  action: string;
  /** For the end of a process, the process its start's event named. */
  target: { event_id: string; pid: number; image_path: string } | null;
  reason: string;
  ordered_by_email: string | null;
  issued_at: string;
  expires_at: string;
  first_sent_at: string | null;
  outcome: string | null;
  outcome_detail: string | null;
  outcome_step: string | null;
  outcome_at: string | null;
  recorded_at: string | null;
  state: string;
}

/** One host's item of the answer to an isolation or a release: its order, or why it has none. */
export interface HostItem {
  agent_id: string;
  order: OrderObject | null;
  refused: string | null;
}

/** The orders, and reading them, are an admin's and an analyst's (§Data contracts §7). */
export function canOrder(role: string): boolean {
  return role === "admin" || role === "analyst";
}

/** The three orders, as a page names them. */
const ACTIONS: Readonly<Record<string, string>> = {
  isolate: "Isolate",
  release: "Release",
  kill: "End process",
};
export const ORDER_ACTIONS = Object.keys(ACTIONS);

export function actionLabel(action: string): string {
  return ACTIONS[action] ?? action;
}

/** An order's states (§Data contracts §7), as a page names them. */
const STATES: Readonly<Record<string, string>> = {
  pending: "Waiting for the host",
  sent: "Sent to the host",
  expired: "Expired",
  done: "Done",
  already: "Already so",
  not_found: "Process not found",
  protected: "Protected process",
  denied: "Refused by Windows",
  failed: "Failed",
  interrupted: "Interrupted",
  refused: "Refused by the agent",
};
export const ORDER_STATES = Object.keys(STATES);

export function stateLabel(state: string): string {
  return STATES[state] ?? state;
}

/** What each outcome means, where its name does not say it whole (§Data contracts §2). */
const OUTCOMES: Readonly<Record<string, string>> = {
  already: "The host was already so; nothing changed.",
  not_found: "No running process is the one of the event: it has most likely ended.",
  protected: "It is one the agent does not end: Windows needs it to run, or it is the agent.",
  denied: "Windows does not let the agent end it, as with an antivirus.",
  interrupted:
    "The agent stopped before it finished. Read the host's state, and order again if it is needed.",
};
/** Why an act failed, by the report's `detail`. */
const FAILURES: Readonly<Record<string, string>> = {
  no_address: "The host could not find the server's address, so it was not isolated.",
  filtering_platform: "Windows did not take the network filters.",
  server_unreachable:
    "The isolation cut the host from the server too: with no answer in 5 minutes, the agent lifted it.",
  still_ending: "The process was still running 5 seconds after it was ended.",
  state_not_written: "The agent could not record the order on the host, so it did nothing.",
  not_installed: "The agent runs from a console there, not as the installed service.",
  windows_error: "Windows answered with an error, which the agent's log has.",
};
/** Which of its checks an agent refused an order at, by the report's `step`. */
const STEPS: Readonly<Record<string, string>> = {
  signature: "It did not accept the order's signature.",
  agent: "The order was for another agent.",
  time: "The order had expired by the host's clock, or that clock is wrong.",
  replay: "The agent had already taken a later order. Order it again.",
  form: "The order's form is not one this agent knows.",
};

/** What a page adds to an order's state that its name does not say; null when there is nothing. */
export function stateNote(order: OrderObject): string | null {
  switch (order.state) {
    case "expired":
      return order.first_sent_at === null
        ? "It never reached the host."
        : "It was sent, and no report came: the host may still have carried it out.";
    case "failed":
      return FAILURES[order.outcome_detail ?? ""] ?? null;
    case "refused":
      return STEPS[order.outcome_step ?? ""] ?? null;
    default:
      return OUTCOMES[order.state] ?? null;
  }
}

/** Why a host is not ordered, by the code of an item's `refused`, of a kill's 409 or of an agent's
 *  `response.status`. */
const REFUSALS: Readonly<Record<string, string>> = {
  unknown_agent: "It is no longer one of the org's agents.",
  agent_revoked: "Its agent is revoked, and the server refuses it.",
  no_channel: "Its agent's version cannot take orders, or it has not connected yet.",
  no_key: "It was installed without the server's command key.",
  other_key: "It has another command key than this server's.",
  too_many_pending: "16 orders already wait for it: let it carry them out, or let them expire.",
  unavailable:
    "The order could not be recorded, or the server does not know whether it was. Look at the orders before you order it again.",
};

/** The same code for an agent that enrolled as `linux`, which takes no order in any version (ADR-0025
 *  §8): the words above would send the reader to upgrade it. */
const NO_CHANNEL_ON_LINUX = "The agent of a Linux server takes no orders.";

/** Why, in words; `agent` is the one that was not ordered, where the page knows it. */
export function refusalText(code: string, agent?: Pick<AgentItem, "enrolled_platform">): string {
  if (code === "no_channel" && agent?.enrolled_platform === "linux") return NO_CHANNEL_ON_LINUX;
  return REFUSALS[code] ?? "The server did not take the order.";
}

/** Why an agent's host takes no order now, or null when it does. */
export function whyNoOrders(
  agent: Pick<AgentItem, "revoked_at" | "response" | "enrolled_platform">,
): string | null {
  if (agent.revoked_at !== null) return refusalText("agent_revoked");
  return agent.response.status === "ready" ? null : refusalText(agent.response.status, agent);
}

/** A process's start, as the incident's events and the explorer's both have it. */
export interface StartEvent {
  event_id: string;
  agent_id: string;
  process_pid: number | null;
  process_name: string | null;
  image_file_name: string | null;
}

/** Whether an event is a process's start (class 1007, activity 1), the one whose process can be
 *  ended (§Operational §10). */
export function isStart(e: { class_uid: number; activity_id: number }): boolean {
  return e.class_uid === 1007 && e.activity_id === 1;
}

/** What a page knows of an event's host besides its id, and when it read it. */
export interface KnownHost {
  hostname: string | null;
  last_seen: string | null;
  readAt: string;
}

/** An agent as the host of an event; undefined for one the page did not read, or could not. */
export function knownHost(
  agent: AgentItem | null | undefined,
  readAt: string,
): KnownHost | undefined {
  return agent ? { hostname: agent.hostname, last_seen: agent.last_seen, readAt } : undefined;
}

/** Why the end of a process was not ordered, by its event's code or its agent's. */
const PROCESS_REFUSALS: Readonly<Record<string, string>> = {
  not_a_launch: "The event is not the start of a process.",
  no_kernel_time:
    "The host's agent was of an earlier version when it sent this event, which lacks the exact time the process started. Once the agent is updated, the processes it sees start can be ended.",
  no_win32_path:
    "The event does not give the program's file on a drive or a share, so the agent could not tell that it is the same process.",
  path_too_long: "The path of the program is too long for an order.",
  not_found: "The event is no longer kept, or its id is not of one event alone.",
};

/** The words of a kill's `404` or `409`. The api uses the code up before it looks the event up. */
export function processRefusal(code: string | undefined): string {
  const why = PROCESS_REFUSALS[code ?? ""] ?? refusalText(code ?? "");
  return `${why} Nothing was ordered, and the code is used up: another try needs the authenticator's next code.`;
}

/** An isolation's states (§Data contracts §2): the name a page shows, and what it means. */
const ISOLATIONS: Readonly<Record<string, { label: string; note: string | null }>> = {
  none: { label: "Not isolated", note: null },
  isolated: {
    label: "Isolated",
    note: "The host keeps only its connection to CyberGuard, until it is released.",
  },
  partial: {
    label: "Partly isolated",
    note: "Something that isolates the host is missing: some of the network filters, or WSL is not off. Part of the traffic may pass. After an isolation, WSL can take up to 2 minutes to end. If this goes on, isolate the host again to put it all back, or release it.",
  },
  released_locally: {
    label: "Released on the host",
    note: "The isolation was removed on the host, with no order from here. The host is not isolated.",
  },
  undone: {
    label: "Isolation undone",
    note: "The agent lifted the isolation, since no answer of the server reached it in the first 5 minutes. The host is not isolated.",
  },
  unknown: {
    label: "Isolation unknown",
    note: "The agent could not read the host's network filters.",
  },
};

export function isolationWords(isolation: string): { label: string; note: string | null } {
  return ISOLATIONS[isolation] ?? { label: isolation, note: null };
}

/** An isolation that did not hold, or not whole: what a reader must not take for an isolated host. */
export function isolationBroken(isolation: string): boolean {
  return ["partial", "released_locally", "undone"].includes(isolation);
}

/** How long a host may be silent before a form warns that its order may expire (§Operational §10). */
const AWAY_MS = 2 * 60 * 1000;

/** Whether a host was last seen more than 2 minutes before `readAt`, when the page's server read
 *  it, or never. Not before the present: a page that does not refresh would soon call every host
 *  silent. */
export function isAway(lastSeen: string | null, readAt: string): boolean {
  return lastSeen === null || Date.parse(readAt) - Date.parse(lastSeen) > AWAY_MS;
}

/** The orders list's filters, each as the api reads it. */
export interface OrdersQuery {
  agent_id?: string;
  action?: string;
  state?: string;
}

const UUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

const keep = (value: string | undefined, ok: (v: string) => boolean) =>
  value !== undefined && ok(value) ? value : undefined;

/** The orders' filters a page's address gives, those the api would refuse left out. */
export function orderFilters(raw: Record<string, string | undefined>): OrdersQuery {
  return {
    agent_id: keep(raw.agent_id, (v) => UUID.test(v)),
    action: keep(raw.action, (v) => ORDER_ACTIONS.includes(v)),
    state: keep(raw.state, (v) => ORDER_STATES.includes(v)),
  };
}

/** `GET /v1/response/orders`: a page of the org's orders by the filters given, the newest first,
 *  after `cursor`. */
export async function getOrders(
  client: ApiClient,
  cookieHeader: string | undefined,
  query: OrdersQuery & { cursor?: string },
): Promise<ReadResult<Page<OrderObject>>> {
  const res = await client.get(
    listPath("/v1/response/orders", {
      agent_id: query.agent_id,
      action: query.action,
      state: query.state,
      cursor: query.cursor,
    }),
    cookieHeader,
  );
  if (res.status === 401) return { ok: false, reason: "unauthenticated" };
  if (res.status === 403) return { ok: false, reason: "forbidden" };
  if (res.status === 400) return { ok: false, reason: "bad_request" };
  if (res.status !== 200) return { ok: false, reason: "unavailable" };
  return { ok: true, data: res.body as Page<OrderObject> };
}
