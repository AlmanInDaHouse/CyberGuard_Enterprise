import type { Mock } from "vitest";
import type { AiCopy, AiMark, AiState } from "../../src/lib/api/ai";
import type { AlertDetail } from "../../src/lib/api/detection";
import type { ExplorerEvent } from "../../src/lib/api/events";
import type { Answer } from "./api-routes";

// SPEC-039 — the api's answers about the AI, written by hand from its Data contracts §4 and
// Operational §10, and the pages' other reads that carry a mark.

export const AGENT = "22222222-2222-4222-8222-222222222222";
export const OTHER_AGENT = "99999999-9999-4999-8999-999999999999";
export const ALERT = "44444444-4444-4444-8444-444444444444";
export const INCIDENT = "11111111-1111-4111-8111-111111111111";
export const eventId = (n: number) => `55555555-5555-4555-8555-${String(n).padStart(12, "0")}`;

export const session = (role: string): Answer => [
  200,
  { user_id: "33333333-3333-4333-8333-333333333333", email: `${role}@ai.test`, role },
];

const NOT_RATED: Omit<AiMark, "agent_id" | "event_id" | "state"> = {
  rating: null,
  probability: null,
  leading: null,
  model: null,
  generated_by: null,
  rated_at: null,
  reason: null,
  kept_until: "2027-01-25T10:00:00.000Z",
};

export function rated(n: number, rating: "low" | "medium" | "high", probability: number): AiMark {
  return {
    ...NOT_RATED,
    agent_id: AGENT,
    event_id: eventId(n),
    state: "rated",
    rating,
    probability,
    leading: "stays_after_restart",
    model: "clef-flash-1",
    generated_by: "ai",
    rated_at: "2026-12-26T10:00:40.000Z",
  };
}
export const waiting = (n: number): AiMark => ({
  ...NOT_RATED,
  agent_id: AGENT,
  event_id: eventId(n),
  state: "waiting",
});
export const notRated = (n: number, reason: string): AiMark => ({
  ...waiting(n),
  state: "not_rated",
  reason,
});

/** An alert as `GET /v1/alerts/:id` answers it, whose source events are `events`. */
export function alertOf(events: number[], over: Partial<AlertDetail> = {}): AlertDetail {
  return {
    alert_id: ALERT,
    title: "Scheduled task created by a script",
    severity_id: 4,
    status: "new",
    rule_id: null,
    cg_mitre: null,
    event_time: "2026-12-26T10:00:01.000Z",
    final_score: 0.9,
    revision: "1780000000000002",
    suppression_id: null,
    agent_id: AGENT,
    source_events: events.map(eventId),
    match_fields: {},
    user_name: null,
    withheld: [],
    suppression: null,
    ...over,
  };
}

/** A process's start, as the explorer's and the timeline's rows have it. */
export function eventOf(n: number, over: Partial<ExplorerEvent> = {}): ExplorerEvent {
  return {
    event_id: eventId(n),
    agent_id: AGENT,
    class_uid: 1007,
    activity_id: 1,
    event_time: "2026-12-26 10:00:01.000000000",
    process_pid: 4100 + n,
    process_uid: `uid-${n}`,
    process_name: `program-${n}.exe`,
    image_file_name: `C:\\Tools\\program-${n}.exe`,
    process_parent_pid: 1000,
    process_exit_code: null,
    src_ip: null,
    dst_ip: null,
    net_protocol: null,
    net_direction: null,
    src_port: null,
    dst_port: null,
    user_uid: null,
    user_name: null,
    user_domain: null,
    status_code: null,
    status_detail: null,
    auth_protocol: null,
    src_hostname: null,
    logon_type_id: null,
    status_id: null,
    auth_protocol_id: null,
    elevated_token: null,
    logon_service: null,
    logon_outcome: null,
    logon_target_user: null,
    ...over,
  };
}

/** The figures of an evaluation's record, as services/ai writes them. */
export const FIGURES = {
  attacks: { total: 40, marked: 38, not_sent: 1 },
  ordinary: { acts: 1200, high: 4, medium_or_high: 30, not_sent: 25 },
  deceived: { marked_without: 38, fell_to_low: 1, not_sent: 0 },
};

/** `GET /v1/ai` for an admin: the triage on and working, with a passing record. */
export function aiOf(over: Partial<AiState> = {}): AiState {
  return {
    function: "triage",
    passed: true,
    evaluation: { date: "2027-01-15", model: "clef-flash-1", figures: FIGURES },
    on: true,
    confirm_again: false,
    switched: { on: true, at: "2027-01-20T09:00:00.000Z", by: "ana@ai.test" },
    state: "working",
    state_since: "2027-01-20T09:00:05.000Z",
    last_answer_at: "2027-01-26T10:00:00.000Z",
    read_at: "2027-01-26T10:00:05.000Z",
    model_is_the_evaluated: true,
    model_changed_since: null,
    waiting: 0,
    days: 7,
    not_rated: {},
    removal: null,
    admin: {
      address: "https://clef.endpoints.kepler.ai.cloud.ovh.net/v1/rate",
      model: "clef-flash-1",
      data_version: 1,
      form_version: 1,
      price: null,
      spending: {
        today: { texts: 10, input_tokens: 4000, output_tokens: 90, estimated: 0, cost: null },
        month: { texts: 310, input_tokens: 124000, output_tokens: 2800, estimated: 0, cost: null },
      },
      amount_passed: null,
    },
    ...over,
  };
}
/** The same, turned off by nobody yet. */
export const aiOff = (over: Partial<AiState> = {}): AiState =>
  aiOf({ on: false, switched: null, ...over });

/** `GET /v1/ai/copies/:id` once the reader has answered. */
export const READY: Extract<AiCopy, { state: "ready" }> = {
  state: "ready",
  text: "class: process\ncomputer: <host-1>\nimage: %PROFILE%\\<name-1 length=9-16 kind=letters random=no>.exe",
  named_text: "class: process\ncomputer: WS-FIN-014\nimage: %PROFILE%\\timesheets.exe",
  event: {
    agent_id: AGENT,
    event_id: eventId(1),
    computer: "WS-FIN-014",
    time: "2026-12-26T10:00:01.000Z",
  },
  same_event: true,
  address: "https://clef.endpoints.kepler.ai.cloud.ovh.net/v1/rate",
  model: "clef-flash-1",
  sent_at: "2026-12-26T10:00:39.000Z",
  kept_until: "2026-12-26T12:00:00.000Z",
};

/** The bodies that the browser posted to a handler of the dashboard. */
export function posted(fetchMock: Mock, path: string): unknown[] {
  return fetchMock.mock.calls
    .filter(([url]) => String(url) === path)
    .map(([, init]) => JSON.parse(String(init?.body)));
}
