import type { Mock } from "vitest";
import type { CommandLine } from "../../src/lib/api/command-lines";
import type { RuleObject } from "../../src/lib/api/detection";
import type { ExplorerEvent } from "../../src/lib/api/events";
import { AGENT, ALERT, INCIDENT, alertOf, eventId, eventOf, session } from "./ai";
import type { Answer } from "./api-routes";

// SPEC-041 — the api's answers with command lines, written by hand from its Data contracts §2, and
// the reads of the pages that show them.

export const NOTHING_TO_SHOW = "No command line, or no longer kept.";
export const EVENT_TIME = "2026-12-26 10:00:01.000000000";

/** An item of the api's answer: event `n`'s line. */
export function lineOf(
  n: number,
  command_line: string | null,
  over: Partial<CommandLine> = {},
): CommandLine {
  return {
    agent_id: AGENT,
    event_id: eventId(n),
    event_time: EVENT_TIME,
    state: "line",
    command_line,
    redacted: false,
    possibly_truncated: false,
    ...over,
  };
}

export const listOf = (items: CommandLine[], more = false): Answer => [200, { items, more }];

export const ALERT_LINES = `/api/alerts/${ALERT}/command-lines`;
export const INCIDENT_LINES = `/api/incidents/${INCIDENT}/command-lines`;
export const eventLine = (n: number) => `/api/events/${eventId(n)}/command-line`;

/** The requests for a command line that a page has sent, by their address. */
export function linesAsked(fetchMock: Mock): string[] {
  return fetchMock.mock.calls
    .map(([url]) => String(url))
    .filter((url) => url.includes("command-line"));
}

export const RULE: RuleObject = {
  rule_id: "rule.example_process",
  title: "A program the rule names",
  level: "high",
  severity_id: 4,
  category: "process_creation",
  class_uid: 1007,
  cg_mitre: { tactics: ["execution"], techniques: ["T1059"] },
  loaded: true,
  enabled: true,
  state: null,
  alerts_30d: 1,
  suppressed_30d: 0,
  active_suppressions: 0,
};

/** The reads of an alert's page; `rule` is what the api answers of its rule. */
export function alertReads(
  role: string,
  events: number[],
  ruleId: string | null = RULE.rule_id,
  rule: Answer = [200, RULE],
): Record<string, Answer> {
  return {
    "/v1/auth/session": session(role),
    [`/v1/alerts/${ALERT}`]: [200, alertOf(events, { title: RULE.title, rule_id: ruleId })],
    ...(ruleId === null ? {} : { [`/v1/rules/${ruleId}`]: rule }),
    "/api/ai/marks": [200, { marks: [] }],
  };
}

/** The reads of an incident's page, both tabs, whose events are `events`. */
export function incidentReads(role: string, events: ExplorerEvent[]): Record<string, Answer> {
  return {
    "/v1/auth/session": session(role),
    [`/v1/incidents/${INCIDENT}`]: [
      200,
      {
        incident_id: INCIDENT,
        agent_id: AGENT,
        status: "open",
        title: "A program the rule names",
        severity_id: 4,
        cg_mitre: null,
        window_start: "2026-12-26T10:00:00.000Z",
        assigned_to: null,
        assignee_email: null,
        created_at: "2026-12-26T10:00:00.000Z",
        updated_at: "2026-12-26T10:00:00.000Z",
        revision: "1780000000000001",
        alerts: [alertOf([1])],
      },
    ],
    [`/v1/incidents/${INCIDENT}/events`]: [
      200,
      { incident_id: INCIDENT, events, missing_cited_events: 0 },
    ],
    [`/v1/incidents/${INCIDENT}/playbook-executions`]: [
      200,
      { incident_id: INCIDENT, executions: [] },
    ],
    "/v1/users/assignable": [200, { items: [], next_cursor: null }],
    "/v1/events/timeline": [200, { items: events, next_cursor: null }],
    "/api/ai/marks": [200, { marks: [] }],
  };
}

/** Rows that are no start of a process: a connection, a logon and a process's end. */
export const NOT_STARTS: ExplorerEvent[] = [
  eventOf(21, { class_uid: 4001, process_name: null, image_file_name: null }),
  eventOf(22, { class_uid: 3002, process_name: null, image_file_name: null }),
  eventOf(23, { activity_id: 2 }),
];
