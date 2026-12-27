import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import AccountPage from "../app/account/page";
import AlertsPage from "../app/alerts/page";
import IncidentDetailPage from "../app/incidents/[id]/page";
import IncidentsPage from "../app/incidents/page";
import { navEntries } from "../src/components/app-nav";
import { type Answer, answerByPath } from "./helpers/api-routes";

// dash_ac_010, its parts in SPEC-026 §Operational §9's first and second phases: the navigation
// shared by every page, its entries by the role `GET /v1/auth/session` answers, with no entry for
// the users' page but for an admin; and the triage part: with a viewer's session an incident's
// page shows the assignee and no triage control and no download, and the alerts' page no
// control; with an analyst's or an admin's, the triage controls and the downloads; the agents'
// entry for an analyst and an admin, the tokens' and the audit view's for an admin (phases 3 and
// 4, the pages' own tests in dash-ac-010-agents, dash-ac-012-tokens and dash-ac-010-audit).

const jar = vi.hoisted(() => ({ header: "" }));
vi.mock("next/headers", () => ({
  cookies: async () => new RequestCookies(new Headers({ cookie: jar.header })),
}));
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), refresh: vi.fn() }),
  redirect: (to: string) => {
    throw new Error(`redirect ${to}`);
  },
  notFound: () => {
    throw new Error("not found");
  },
}));

const ALERT = {
  alert_id: "44444444-4444-4444-4444-444444444444",
  title: "Office spawned a script host",
  severity_id: 4,
  status: "new",
  rule_id: "rule.office_spawns_script_host",
  cg_mitre: { tactics: [], techniques: [] },
  event_time: "2026-06-01T00:00:00.000Z",
  final_score: 0.9,
  revision: "1780000000000002",
  agent_id: "22222222-2222-2222-2222-222222222222",
  source_events: [],
};

const INCIDENT = {
  incident_id: "11111111-1111-1111-1111-111111111111",
  agent_id: "22222222-2222-2222-2222-222222222222",
  status: "open",
  title: "t",
  severity_id: 4,
  cg_mitre: { tactics: [], techniques: [] },
  window_start: "2026-06-01T00:00:00.000Z",
  assigned_to: "55555555-5555-5555-5555-555555555555",
  assignee_email: "ana@dash010.test",
  created_at: "2026-06-01T00:00:00.000Z",
  updated_at: "2026-06-01T00:00:00.000Z",
  revision: "1780000000000001",
  alerts: [ALERT],
};

const ID = INCIDENT.incident_id;

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

const session = (role: string) => ({
  user_id: "33333333-3333-3333-3333-333333333333",
  email: `${role}@dash010.test`,
  role,
});

/** Each page's reads besides the session. */
const READS: Record<string, Record<string, Answer>> = {
  incidents: { "/v1/incidents": [200, { items: [], next_cursor: null }] },
  detail: {
    [`/v1/incidents/${ID}`]: [200, INCIDENT],
    [`/v1/incidents/${ID}/events`]: [200, { incident_id: ID, events: [] }],
    [`/v1/incidents/${ID}/playbook-executions`]: [200, { incident_id: ID, executions: [] }],
    "/v1/users/assignable": [200, { items: [], next_cursor: null }],
  },
  alerts: { "/v1/alerts": [200, { items: [ALERT], next_cursor: null }] },
  account: {},
};

function answers(role: string, page: string) {
  answerByPath(fetchMock, { "/v1/auth/session": [200, session(role)], ...READS[page] });
}

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  jar.header = "__Host-cgsess=tok-010; __Host-cgcsrf=csrf-010";
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("the entries by role: the agents' page for an admin and an analyst, the tokens', the users' and the audit view's for an admin", () => {
  const labels = (role: string) => navEntries(role).map((e) => `${e.label} ${e.href}`);
  // SPEC-033 §Operational §4 (SPEC-026 §9 amended by scope): the overview, the coverage and the
  // playbooks, every role's, right after the alerts. SPEC-032 §Operational §6: Events, every
  // role's, directly after Playbooks. SPEC-031 §Operational §7 (SPEC-026 §9 amended by scope):
  // the rules, every role's, after the events.
  const common = [
    "Incidents /incidents",
    "Alerts /alerts",
    "Overview /overview",
    "Coverage /coverage",
    "Playbooks /playbooks",
    "Events /events",
    "Rules /rules",
  ];
  expect(labels("viewer")).toEqual([...common, "Account /account"]);
  // SPEC-037 §Operational §10: the orders, an admin's and an analyst's, after the agents. SPEC-039
  // §Operational §11: the AI's page, theirs too, after the orders.
  expect(labels("analyst")).toEqual([
    ...common,
    "Agents /agents",
    "Response /response",
    "AI /ai",
    "Account /account",
  ]);
  expect(labels("admin")).toEqual([
    ...common,
    "Agents /agents",
    "Response /response",
    "AI /ai",
    "Tokens /tokens",
    "Users /users",
    "Audit /audit",
    "Account /account",
  ]);
  expect(labels("Admin")).toEqual([...common, "Account /account"]);
});

const PAGES = [
  ["the incidents list", "incidents", () => IncidentsPage({ searchParams: Promise.resolve({}) })],
  [
    "the incident detail",
    "detail",
    () => IncidentDetailPage({ params: Promise.resolve({ id: ID }) }),
  ],
  ["the alerts list", "alerts", () => AlertsPage({ searchParams: Promise.resolve({}) })],
  ["the account page", "account", () => AccountPage()],
] as const;

test.each(PAGES)("%s reads the session first, with the session alone", async (_n, reads, page) => {
  answers("viewer", reads);
  render(await page());
  const [url] = fetchMock.mock.calls[0] ?? [];
  expect(new URL(String(url)).pathname).toBe("/v1/auth/session");
  for (const [, init] of fetchMock.mock.calls) {
    expect(new Headers(init?.headers).get("cookie")).toBe("cgsess=tok-010");
  }
});

test.each(PAGES)("%s shows the navigation by role", async (_n, reads, page) => {
  for (const role of ["viewer", "analyst", "admin"]) {
    answers(role, reads);
    render(await page());
    const nav = screen.getByRole("navigation", { name: "Main" });
    const links = within(nav)
      .getAllByRole("link")
      .map((a) => a.getAttribute("href"));
    expect(links).toEqual(
      role === "admin"
        ? [
            "/incidents",
            "/alerts",
            "/overview",
            "/coverage",
            "/playbooks",
            "/events",
            "/rules",
            "/agents",
            "/response",
            "/ai",
            "/tokens",
            "/users",
            "/audit",
            "/account",
          ]
        : role === "analyst"
          ? [
              "/incidents",
              "/alerts",
              "/overview",
              "/coverage",
              "/playbooks",
              "/events",
              "/rules",
              "/agents",
              "/response",
              "/ai",
              "/account",
            ]
          : [
              "/incidents",
              "/alerts",
              "/overview",
              "/coverage",
              "/playbooks",
              "/events",
              "/rules",
              "/account",
            ],
    );
    expect(screen.getByText(`${role}@dash010.test`)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Sign out" })).toBeInTheDocument();
    cleanup();
  }
});

test.each(PAGES)("%s sends a session the api does not hold to the login", async (_n, _r, page) => {
  answerByPath(fetchMock, { "/v1/auth/session": [401] });
  await expect(page()).rejects.toThrow("redirect /login");
  expect(fetchMock).toHaveBeenCalledTimes(1);
});

test.each(PAGES)("%s sends no Cookie header without a session", async (_n, _r, page) => {
  jar.header = "__Host-cgcsrf=csrf-010";
  answerByPath(fetchMock, { "/v1/auth/session": [401] });
  await expect(page()).rejects.toThrow("redirect /login");
  expect(new Headers(fetchMock.mock.calls[0]?.[1]?.headers).get("cookie")).toBeNull();
});

const CONTROLS = ["Change status", "Assign", "Change alert status"];

test("a viewer's incident page shows the assignee, and no triage control or download", async () => {
  answers("viewer", "detail");
  render(await IncidentDetailPage({ params: Promise.resolve({ id: ID }) }));
  expect(screen.getByTestId("incident-assignee")).toHaveTextContent("Assignee: ana@dash010.test");
  for (const name of CONTROLS) expect(screen.queryByRole("button", { name })).toBeNull();
  expect(screen.queryByRole("combobox")).toBeNull();
  expect(screen.queryByRole("navigation", { name: "Downloads" })).toBeNull();
  for (const a of screen.getAllByRole("link")) {
    expect(a.getAttribute("href")).not.toMatch(/forensic-export|report/);
  }
});

test.each(["analyst", "admin"])(
  "an %s's incident page shows the triage controls and the downloads",
  async (role) => {
    answers(role, "detail");
    render(await IncidentDetailPage({ params: Promise.resolve({ id: ID }) }));
    expect(screen.getByTestId("incident-assignee")).toHaveTextContent("Assignee: ana@dash010.test");
    for (const name of CONTROLS) expect(screen.getByRole("button", { name })).toBeInTheDocument();
    const downloads = screen.getByRole("navigation", { name: "Downloads" });
    expect(within(downloads).getByRole("link", { name: "Forensic export (JSON)" })).toHaveAttribute(
      "href",
      `/api/incidents/${ID}/forensic-export`,
    );
    expect(within(downloads).getByRole("link", { name: "Forensic report (PDF)" })).toHaveAttribute(
      "href",
      `/api/incidents/${ID}/report`,
    );
  },
);

test("the alerts page shows the status control to an analyst and an admin, not to a viewer", async () => {
  for (const role of ["viewer", "analyst", "admin"]) {
    answers(role, "alerts");
    render(await AlertsPage({ searchParams: Promise.resolve({}) }));
    const control = screen.queryByRole("button", { name: "Change alert status" });
    if (role === "viewer") expect(control).toBeNull();
    else expect(control).toBeInTheDocument();
    cleanup();
  }
});
