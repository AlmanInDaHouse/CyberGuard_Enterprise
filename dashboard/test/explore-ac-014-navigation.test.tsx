import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import EventsPage from "../app/events/page";
import { navEntries } from "../src/components/app-nav";
import { EventExplorer } from "../src/components/event-explorer";
import { answerByPath, readUrls } from "./helpers/api-routes";

// explore_ac_014 — SPEC-032 §Operational §6: every role has the "Events" entry, directly after
// *Alerts* while SPEC-033's entries are absent and directly after *Playbooks* once they are
// present, as they are now, SPEC-031's *Rules* after it; the explorer's form shows the user's
// name and domain fields to an admin and an analyst, not to a viewer. `/events` reads the session first,
// and, for an admin or an analyst, the agents' list for the picker; it runs no search until the
// form is posted or the address names one.

const jar = vi.hoisted(() => ({ header: "" }));
vi.mock("next/headers", () => ({
  cookies: async () => new RequestCookies(new Headers({ cookie: jar.header })),
  headers: async () => new Headers(),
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

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

const session = (role: string) => ({
  user_id: "33333333-3333-3333-3333-333333333333",
  email: `${role}@explore014.test`,
  role,
});

const AGENT = "22222222-2222-4222-8222-222222222222";

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  jar.header = "__Host-cgsess=tok-014; __Host-cgcsrf=csrf-014";
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("every role has the Events entry, directly after Playbooks", () => {
  const labels = (role: string) => navEntries(role).map((e) => `${e.label} ${e.href}`);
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
  // SPEC-037 §Operational §10: the orders after the agents, for whoever may order.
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
});

const NAME_FIELDS = ["User name", "User domain"];
const COMMON_FIELDS = [
  "Image",
  "Parent image",
  "Address",
  "Port",
  "Process uid",
  "Logon type",
  "User uid",
];

test.each(["admin", "analyst"])("the form shows the user's name and domain to an %s", (role) => {
  render(<EventExplorer userRole={role} />);
  for (const label of [...COMMON_FIELDS, ...NAME_FIELDS]) {
    expect(screen.getByLabelText(label), label).toBeInTheDocument();
  }
});

test("the form shows neither the user's name nor its domain to a viewer", () => {
  render(<EventExplorer userRole="viewer" />);
  for (const label of COMMON_FIELDS) expect(screen.getByLabelText(label)).toBeInTheDocument();
  for (const label of NAME_FIELDS) expect(screen.queryByLabelText(label)).toBeNull();
});

test("the form gives the range, the agent and the classes", () => {
  render(<EventExplorer userRole="viewer" />);
  const range = screen.getByLabelText("Range");
  expect(
    within(range)
      .getAllByRole("option")
      .map((o) => o.textContent),
  ).toEqual(["Last 15 minutes", "Last hour", "Last day", "Last week", "Between two times"]);
  expect(screen.getByLabelText("Agent")).toBeInTheDocument();
  for (const name of ["Process (1007)", "Network (4001)", "Logon (3002)"]) {
    expect(screen.getByRole("checkbox", { name })).toBeInTheDocument();
  }
  expect(screen.getByRole("radio", { name: "Search" })).toBeChecked();
  expect(screen.getByRole("radio", { name: "Host timeline" })).not.toBeChecked();
});

test.each(["viewer", "analyst", "admin"])(
  "/events shows the navigation with Events current to a %s, and runs no search",
  async (role) => {
    answerByPath(fetchMock, {
      "/v1/auth/session": [200, session(role)],
      "/v1/agents": [200, { items: [{ agent_id: AGENT, hostname: "ws-01" }], next_cursor: null }],
    });
    render(await EventsPage({ searchParams: Promise.resolve({}) }));
    const nav = screen.getByRole("navigation", { name: "Main" });
    const events = within(nav).getByRole("link", { name: "Events" });
    expect(events).toHaveAttribute("aria-current", "page");
    const urls = fetchMock.mock.calls.map(([u]) => String(u));
    expect(urls.filter((u) => u.includes("/events"))).toEqual([]);
    const paths = readUrls(fetchMock).map((u) => u.pathname);
    expect(paths[0]).toBe("/v1/auth/session");
    expect(paths.includes("/v1/agents")).toBe(role !== "viewer");
    if (role !== "viewer") {
      expect(document.querySelector(`option[value="${AGENT}"]`)).not.toBeNull();
    }
    for (const [, init] of fetchMock.mock.calls) {
      expect(new Headers(init?.headers).get("cookie")).toBe("cgsess=tok-014");
    }
  },
);
