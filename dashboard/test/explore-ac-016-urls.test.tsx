import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import IncidentDetailPage from "../app/incidents/[id]/page";
import { EventExplorer } from "../src/components/event-explorer";
import { answerByPath } from "./helpers/api-routes";

// explore_ac_016 — SPEC-032 §Operational §5 and §6: a search with every filter of §5's list, and
// its next page: no URL the page sets or requests holds one of their values, which travel in the
// handler's body alone; a pivot's link holds the mode, `agent_id`, `class_uid`, `from`, `to` and
// `process_uid` alone; an incident's Timeline tab's *Later* link holds, beside the incident's
// path, the tab and the cursor alone.

const router = vi.hoisted(() => ({ push: vi.fn(), refresh: vi.fn(), replace: vi.fn() }));
const jar = vi.hoisted(() => ({ header: "" }));
vi.mock("next/headers", () => ({
  cookies: async () => new RequestCookies(new Headers({ cookie: jar.header })),
  headers: async () => new Headers({ "x-forwarded-for": "203.0.113.9" }),
}));
vi.mock("next/navigation", () => ({
  useRouter: () => router,
  redirect: (to: string) => {
    throw new Error(`redirect ${to}`);
  },
  notFound: () => {
    throw new Error("not found");
  },
}));

const AGENT = "22222222-2222-4222-8222-222222222222";
const NOW = Date.parse("2026-11-03T11:00:00.000Z");

/** §5's list: each a value no URL may hold. */
const FILTERS: [label: string, value: string][] = [
  ["Image", "zqx-image-value"],
  ["Parent image", "zqx-parent-value"],
  ["Address", "198.51.100.177"],
  ["Port", "47613"],
  ["Logon type", "11"],
  ["User uid", "S-1-5-21-424242-zqx"],
  ["User name", "zqx-name-value"],
  ["User domain", "zqx-domain-value"],
];

const ROW = (n: number, classUid: number) => ({
  event_id: `00000000-0000-4000-8000-00000000000${n}`,
  agent_id: AGENT,
  class_uid: classUid,
  activity_id: 1,
  event_time: `2026-11-03 10:1${n}:00.123456789`,
  process_pid: classUid === 3002 ? null : 4000 + n,
  process_uid: classUid === 3002 ? null : `uid-${n}`,
  process_name: classUid === 1007 ? "cmd.exe" : null,
  image_file_name: classUid === 1007 ? "C:\\Windows\\System32\\cmd.exe" : null,
  process_parent_pid: null,
  process_exit_code: null,
  src_ip: classUid === 1007 ? null : "10.0.0.5",
  dst_ip: classUid === 4001 ? "10.0.0.9" : null,
  net_protocol: classUid === 4001 ? "tcp" : null,
  net_direction: classUid === 4001 ? "outbound" : null,
  src_port: classUid === 4001 ? 50000 : null,
  dst_port: classUid === 4001 ? 443 : null,
  user_uid: classUid === 3002 ? "S-1-5-21-1-2-3-1001" : null,
  user_name: classUid === 3002 ? "alice" : null,
  user_domain: classUid === 3002 ? "CORP" : null,
  status_code: null,
  status_detail: null,
  auth_protocol: null,
  src_hostname: null,
  logon_type_id: classUid === 3002 ? 3 : null,
  status_id: classUid === 3002 ? 1 : null,
  auth_protocol_id: null,
  elevated_token: null,
  logon_service: null,
  logon_outcome: null,
  logon_target_user: null,
});

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

beforeEach(() => {
  fetchMock.mockReset();
  router.push.mockReset();
  router.replace.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  jar.header = "__Host-cgsess=tok-016; __Host-cgcsrf=csrf-016";
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

/** Every URL the page set: its links, its address and the router's navigations. */
function urlsSet(): string[] {
  const links = [...document.querySelectorAll("a[href]")].map((a) => a.getAttribute("href") ?? "");
  const navigations = [...router.push.mock.calls, ...router.replace.mock.calls].map(([u]) =>
    String(u),
  );
  return [...links, window.location.href, ...navigations];
}

/** §5's parameters, which no URL may name. */
const NAMES = [
  "image",
  "parent_image",
  "ip",
  "port",
  "logon_type_id",
  "user_uid",
  "user_name",
  "user_domain",
];

/** No URL names one of §5's parameters, nor holds one of their values; a number as short as the
 *  logon type's can be a part of a time, so it is looked for as a parameter alone. */
function expectNoValue(urls: string[]): void {
  for (const url of urls) {
    const names = [...new URL(url, "https://soc.example").searchParams.keys()];
    expect(
      names.filter((n) => NAMES.includes(n)),
      url,
    ).toEqual([]);
    for (const [label, value] of FILTERS) {
      if (label === "Logon type") continue;
      expect(decodeURIComponent(url).includes(value), `${label} in ${url}`).toBe(false);
    }
  }
}

test("a search with every filter, and its next page: no URL holds a value; the body does", async () => {
  const pages = [
    { items: [ROW(1, 1007), ROW(2, 4001), ROW(3, 3002)], next_cursor: "Y3Vyc29yLTE" },
    { items: [ROW(4, 1007)], next_cursor: null },
  ];
  fetchMock.mockImplementation(async () => {
    const body = pages.shift() ?? { items: [], next_cursor: null };
    return new Response(JSON.stringify(body), { status: 200 });
  });
  render(<EventExplorer userRole="admin" clock={() => NOW} />);
  fireEvent.change(screen.getByLabelText("Agent"), { target: { value: AGENT } });
  for (const [label, value] of FILTERS) {
    fireEvent.change(screen.getByLabelText(label), { target: { value } });
  }
  fireEvent.click(screen.getByRole("button", { name: "Search" }));
  await waitFor(() => expect(screen.getAllByTestId("explorer-row")).toHaveLength(3));
  fireEvent.click(screen.getByRole("button", { name: "Older" }));
  await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
  await waitFor(() => expect(screen.getAllByTestId("explorer-row")).toHaveLength(1));

  const requested = fetchMock.mock.calls.map(([u]) => String(u));
  expect(requested).toEqual(["/api/events/search", "/api/events/search"]);
  expectNoValue([...requested, ...urlsSet()]);

  const [first, second] = fetchMock.mock.calls.map(([, init]) => JSON.parse(String(init?.body)));
  for (const body of [first, second]) {
    expect(body).toMatchObject({
      image: "zqx-image-value",
      parent_image: "zqx-parent-value",
      ip: "198.51.100.177",
      user_uid: "S-1-5-21-424242-zqx",
      user_name: "zqx-name-value",
      user_domain: "zqx-domain-value",
      agent_id: AGENT,
    });
    expect(String(body.port)).toBe("47613");
    expect(String(body.logon_type_id)).toBe("11");
  }
  expect(first.cursor).toBeUndefined();
  expect(second.cursor).toBe("Y3Vyc29yLTE");
});

test("a pivot's link holds the mode, agent_id, class_uid, from, to and process_uid alone", async () => {
  fetchMock.mockImplementation(
    async () =>
      new Response(JSON.stringify({ items: [ROW(1, 1007), ROW(2, 4001)], next_cursor: null }), {
        status: 200,
      }),
  );
  render(<EventExplorer userRole="analyst" clock={() => NOW} />);
  fireEvent.change(screen.getByLabelText("Image"), { target: { value: "zqx-image-value" } });
  fireEvent.click(screen.getByRole("button", { name: "Search" }));
  await waitFor(() => expect(screen.getAllByTestId("explorer-row")).toHaveLength(2));
  const pivots = [
    ...screen.getAllByRole("link", { name: "This host ±30 minutes" }),
    ...screen.getAllByRole("link", { name: "This process" }),
  ];
  expect(pivots.length).toBe(4);
  const allowed = ["mode", "agent_id", "class_uid", "from", "to", "process_uid"];
  for (const a of pivots) {
    const url = new URL(a.getAttribute("href") ?? "", "https://soc.example");
    expect(url.pathname).toBe("/events");
    for (const name of url.searchParams.keys()) expect(allowed, name).toContain(name);
  }
  expectNoValue(urlsSet());
});

const INCIDENT_ID = "11111111-1111-4111-8111-111111111111";
const ALERT = {
  alert_id: "44444444-4444-4444-8444-444444444444",
  title: "Office spawned a script host",
  severity_id: 4,
  status: "new",
  rule_id: "rule.office_spawns_script_host",
  cg_mitre: { tactics: [], techniques: [] },
  event_time: "2026-11-03T10:15:00.000Z",
  final_score: 0.9,
  revision: "1780000000000002",
};

test("an incident's Timeline tab's Later link holds, beside the incident's path, the tab and the cursor alone", async () => {
  answerByPath(fetchMock, {
    "/v1/auth/session": [200, { user_id: "u", email: "a@explore016.test", role: "analyst" }],
    [`/v1/incidents/${INCIDENT_ID}`]: [
      200,
      {
        incident_id: INCIDENT_ID,
        agent_id: AGENT,
        status: "open",
        title: "t",
        severity_id: 4,
        cg_mitre: { tactics: [], techniques: [] },
        window_start: "2026-11-03T10:15:00.000Z",
        assigned_to: null,
        assignee_email: null,
        created_at: "2026-11-03T10:15:00.000Z",
        updated_at: "2026-11-03T10:15:00.000Z",
        revision: "1780000000000001",
        alerts: [ALERT],
      },
    ],
    [`/v1/incidents/${INCIDENT_ID}/events`]: [200, { incident_id: INCIDENT_ID, events: [] }],
    "/v1/events/timeline": [200, { items: [ROW(1, 1007)], next_cursor: "Y3Vyc29yLTI" }],
  });
  render(
    await IncidentDetailPage({
      params: Promise.resolve({ id: INCIDENT_ID }),
      searchParams: Promise.resolve({ tab: "timeline" }),
    }),
  );
  const later = screen.getByRole("link", { name: "Later" });
  const url = new URL(later.getAttribute("href") ?? "", "https://soc.example");
  expect(url.pathname).toBe(`/incidents/${INCIDENT_ID}`);
  expect([...url.searchParams.keys()].sort()).toEqual(["cursor", "tab"]);
  expect(url.searchParams.get("tab")).toBe("timeline");
  expect(url.searchParams.get("cursor")).toBe("Y3Vyc29yLTI");
  const tabs = screen.getByRole("navigation", { name: "Incident tabs" });
  for (const a of within(tabs).getAllByRole("link")) {
    const href = new URL(a.getAttribute("href") ?? "", "https://soc.example");
    expect(href.pathname).toBe(`/incidents/${INCIDENT_ID}`);
    for (const name of href.searchParams.keys()) expect(["tab"]).toContain(name);
  }
});
