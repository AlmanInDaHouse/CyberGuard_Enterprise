import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import IncidentDetailPage from "../app/incidents/[id]/page";
import { type Answer, answerByPath, readUrls } from "./helpers/api-routes";

// explore_ac_017 — SPEC-032 §Operational §6, an incident's Timeline tab: chosen by the address
// (`?tab=timeline`), it reads the agent's timeline over the alerts' times widened by 30 minutes on
// each side, the start moved to 7 days before the end when the span is longer, with the session
// cookie alone and the request's `X-Forwarded-For`; it marks the incident's events and links to
// `/events` with that agent and window. An incident page without the tab, its Overview, reads no
// timeline.

const jar = vi.hoisted(() => ({ header: "", forwarded: "203.0.113.7, 10.0.0.2" }));
vi.mock("next/headers", () => ({
  cookies: async () => new RequestCookies(new Headers({ cookie: jar.header })),
  headers: async () => new Headers({ "x-forwarded-for": jar.forwarded }),
}));
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), refresh: vi.fn(), replace: vi.fn() }),
  redirect: (to: string) => {
    throw new Error(`redirect ${to}`);
  },
  notFound: () => {
    throw new Error("not found");
  },
}));

const ID = "11111111-1111-4111-8111-111111111111";
const AGENT = "22222222-2222-4222-8222-222222222222";
const EVIDENCE = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const OTHER = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

const alertAt = (n: number, eventTime: string) => ({
  alert_id: `44444444-4444-4444-8444-44444444444${n}`,
  title: `Alert ${n}`,
  severity_id: 4,
  status: "new",
  rule_id: "rule.office_spawns_script_host",
  cg_mitre: { tactics: [], techniques: [] },
  event_time: eventTime,
  final_score: 0.9,
  revision: "1780000000000002",
});

const incident = (alerts: ReturnType<typeof alertAt>[]) => ({
  incident_id: ID,
  agent_id: AGENT,
  status: "open",
  title: "Office spawned a script host",
  severity_id: 4,
  cg_mitre: { tactics: [], techniques: [] },
  window_start: "2026-11-03T10:00:00.000Z",
  assigned_to: null,
  assignee_email: null,
  created_at: "2026-11-03T10:00:00.000Z",
  updated_at: "2026-11-03T10:00:00.000Z",
  revision: "1780000000000001",
  alerts,
});

const event = (eventId: string, time: string, name: string) => ({
  event_id: eventId,
  agent_id: AGENT,
  class_uid: 1007,
  activity_id: 1,
  event_time: time,
  process_pid: 4100,
  process_uid: `uid-${name}`,
  process_name: name,
  image_file_name: `C:\\Windows\\System32\\${name}`,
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
});

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

function answers(alerts: ReturnType<typeof alertAt>[], role = "analyst") {
  const routes: Record<string, Answer> = {
    "/v1/auth/session": [200, { user_id: "u", email: `${role}@explore017.test`, role }],
    [`/v1/incidents/${ID}`]: [200, incident(alerts)],
    [`/v1/incidents/${ID}/events`]: [
      200,
      {
        incident_id: ID,
        events: [
          {
            event_id: EVIDENCE,
            agent_id: AGENT,
            activity_id: 1,
            process_pid: 4100,
            process_uid: "uid-powershell.exe",
            process_name: "powershell.exe",
            image_file_name: "C:\\Windows\\System32\\powershell.exe",
            process_parent_pid: 1000,
            event_time: "2026-11-03 10:15:00.000000000",
          },
        ],
      },
    ],
    [`/v1/incidents/${ID}/playbook-executions`]: [200, { incident_id: ID, executions: [] }],
    "/v1/users/assignable": [200, { items: [], next_cursor: null }],
    "/v1/events/timeline": [
      200,
      {
        items: [
          event(OTHER, "2026-11-03 10:05:00.000000000", "cmd.exe"),
          event(EVIDENCE, "2026-11-03 10:15:00.000000000", "powershell.exe"),
        ],
        next_cursor: null,
      },
    ],
  };
  answerByPath(fetchMock, routes);
}

const timelineReads = () => readUrls(fetchMock).filter((u) => u.pathname === "/v1/events/timeline");

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  jar.header = "__Host-cgsess=tok-017; __Host-cgcsrf=csrf-017";
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const timelinePage = () =>
  IncidentDetailPage({
    params: Promise.resolve({ id: ID }),
    searchParams: Promise.resolve({ tab: "timeline" }),
  });

test("the tab reads the agent's timeline over the alerts' times widened by 30 minutes, with the session alone and X-Forwarded-For", async () => {
  answers([alertAt(1, "2026-11-03T10:15:00.000Z"), alertAt(2, "2026-11-03T09:50:00.000Z")]);
  render(await timelinePage());
  const [read, ...more] = timelineReads();
  expect(more).toEqual([]);
  expect(Object.fromEntries(read?.searchParams ?? [])).toEqual({
    agent_id: AGENT,
    from: "2026-11-03T09:20:00.000Z",
    to: "2026-11-03T10:45:00.000Z",
  });
  const call = fetchMock.mock.calls.find(([u]) => String(u).includes("/v1/events/timeline"));
  const headers = new Headers(call?.[1]?.headers);
  expect(headers.get("cookie")).toBe("cgsess=tok-017");
  expect(headers.get("x-forwarded-for")).toBe("203.0.113.7, 10.0.0.2");
  for (const [, init] of fetchMock.mock.calls) {
    expect(new Headers(init?.headers).get("cookie")).toBe("cgsess=tok-017");
  }
});

test("the tab marks the incident's events, and links to /events with the agent and the window", async () => {
  answers([alertAt(1, "2026-11-03T10:15:00.000Z")]);
  render(await timelinePage());
  const region = screen.getByRole("region", { name: "Timeline" });
  const rows = within(region).getAllByTestId("explorer-row");
  expect(rows).toHaveLength(2);
  const marked = rows.filter((r) => r.getAttribute("data-evidence") === "true");
  expect(marked).toHaveLength(1);
  expect(marked[0]).toHaveTextContent("powershell.exe");
  expect(marked[0]).toHaveTextContent("Evidence");
  expect(rows[0]).not.toHaveTextContent("Evidence");
  const open = within(region).getByRole("link", { name: "Open in Events" });
  const url = new URL(open.getAttribute("href") ?? "", "https://soc.example");
  expect(url.pathname).toBe("/events");
  expect(Object.fromEntries(url.searchParams)).toEqual({
    mode: "timeline",
    agent_id: AGENT,
    from: "2026-11-03T09:45:00.000Z",
    to: "2026-11-03T10:45:00.000Z",
  });
  expect(screen.getByRole("link", { name: "Timeline" })).toHaveAttribute("aria-current", "page");
});

test("an incident page without the tab reads no timeline, and shows its Overview", async () => {
  answers([alertAt(1, "2026-11-03T10:15:00.000Z")]);
  render(await IncidentDetailPage({ params: Promise.resolve({ id: ID }) }));
  expect(timelineReads()).toEqual([]);
  expect(screen.getByTestId("incident-detail")).toBeInTheDocument();
  // The incident's tabs, apart from the main navigation, whose SPEC-033 entry is also *Overview*.
  const tabs = within(screen.getByRole("navigation", { name: "Incident tabs" }));
  expect(tabs.getByRole("link", { name: "Overview" })).toHaveAttribute("aria-current", "page");
  expect(tabs.getByRole("link", { name: "Timeline" })).toHaveAttribute(
    "href",
    `/incidents/${ID}?tab=timeline`,
  );
  render(
    await IncidentDetailPage({
      params: Promise.resolve({ id: ID }),
      searchParams: Promise.resolve({ tab: "overview" }),
    }),
  );
  expect(timelineReads()).toEqual([]);
});

test("a span over 7 days reads the last 7", async () => {
  answers([alertAt(1, "2026-11-01T00:00:00.000Z"), alertAt(2, "2026-11-12T00:00:00.000Z")]);
  render(await timelinePage());
  const [read] = timelineReads();
  expect(read?.searchParams.get("to")).toBe("2026-11-12T00:30:00.000Z");
  expect(read?.searchParams.get("from")).toBe("2026-11-05T00:30:00.000Z");
});

// §Operational §6: each status of §Data contracts §4 has its message, on the tab as on `/events`:
// the 422s ask for a narrower range, `rate_limited` for a minute's wait, `busy` for the running
// search's end.
const TAB_MESSAGES: [number, string, RegExp][] = [
  [422, "too_many_rows", /narrower range/],
  [422, "timeout", /took too long.*narrower range/],
  [429, "rate_limited", /wait a minute/],
  [429, "busy", /still running.*end/],
  [400, "range_too_wide", /7 days.*narrower range/],
  [503, "unavailable", /cannot be read now/],
];

test.each(TAB_MESSAGES)("the tab shows a %i %s's message", async (status, error, message) => {
  answerByPath(fetchMock, {
    "/v1/auth/session": [200, { user_id: "u", email: "a@explore017.test", role: "analyst" }],
    [`/v1/incidents/${ID}`]: [200, incident([alertAt(1, "2026-11-03T10:15:00.000Z")])],
    [`/v1/incidents/${ID}/events`]: [200, { incident_id: ID, events: [] }],
    "/v1/events/timeline": [status, { error }],
  });
  render(await timelinePage());
  const region = screen.getByRole("region", { name: "Timeline" });
  expect(within(region).getByRole("alert")).toHaveTextContent(message);
  expect(within(region).queryAllByTestId("explorer-row")).toEqual([]);
});

test("the tab pages Later with the cursor in the address, and a viewer reads it too", async () => {
  answers([alertAt(1, "2026-11-03T10:15:00.000Z")], "viewer");
  answerByPath(fetchMock, {
    "/v1/auth/session": [200, { user_id: "u", email: "v@explore017.test", role: "viewer" }],
    [`/v1/incidents/${ID}`]: [200, incident([alertAt(1, "2026-11-03T10:15:00.000Z")])],
    [`/v1/incidents/${ID}/events`]: [200, { incident_id: ID, events: [] }],
    "/v1/events/timeline": [200, { items: [], next_cursor: null }],
  });
  const cursor = Buffer.from(
    JSON.stringify({ t: "2026-11-03 10:05:00.000000000", id: OTHER }),
  ).toString("base64url");
  render(
    await IncidentDetailPage({
      params: Promise.resolve({ id: ID }),
      searchParams: Promise.resolve({ tab: "timeline", cursor }),
    }),
  );
  const [read] = timelineReads();
  expect(read?.searchParams.get("cursor")).toBe(cursor);
  expect(screen.queryByRole("link", { name: "Later" })).toBeNull();
});
