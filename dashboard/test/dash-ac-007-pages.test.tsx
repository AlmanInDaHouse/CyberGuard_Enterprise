import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import type { ReactElement } from "react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import AlertsPage from "../app/alerts/page";
import IncidentDetailPage from "../app/incidents/[id]/page";
import IncidentsPage from "../app/incidents/page";
import { type Answer, answerByPath } from "./helpers/api-routes";

// dash_ac_007 and dash_ac_008, at the pages themselves — SPEC-009's second Amendment
// 2026-10-15, items 6 and 7: the incident pages read with `Cookie: cgsess=<token>` (the
// browser's `__Host-cgsess` under the api's name, SPEC-023 §Operational §7) and
// no other cookie, with no Cookie header without a session, and carry the sign-out
// button, in the navigation, after the session's read (SPEC-026 §Operational §9). Next's
// `cookies()` is the browser's cookies; `fetch` is the read API. The alerts' page, which
// SPEC-026's second phase adds, reads the same way.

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

const INCIDENT = {
  incident_id: "11111111-1111-1111-1111-111111111111",
  agent_id: "22222222-2222-2222-2222-222222222222",
  status: "open",
  title: "t",
  severity_id: 4,
  cg_mitre: { tactics: [], techniques: [] },
  window_start: "2026-06-01T00:00:00.000Z",
  assigned_to: null,
  assignee_email: null,
  created_at: "2026-06-01T00:00:00.000Z",
  updated_at: "2026-06-01T00:00:00.000Z",
  revision: "1780000000000001",
  alerts: [],
};

const ID = INCIDENT.incident_id;

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

function cookieSent(): string | null {
  return new Headers(fetchMock.mock.calls[0]?.[1]?.headers).get("cookie");
}

/** The session's user, which every signed-in page reads first (SPEC-026 §Operational §9). */
const SESSION = {
  user_id: "33333333-3333-3333-3333-333333333333",
  email: "a@b.test",
  role: "viewer",
};

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const PAGES: readonly [string, () => Promise<ReactElement>, Record<string, Answer>][] = [
  [
    "the incidents list",
    () => IncidentsPage({ searchParams: Promise.resolve({}) }),
    { "/v1/incidents": [200, { items: [], next_cursor: null }] },
  ],
  [
    "the incident detail",
    () => IncidentDetailPage({ params: Promise.resolve({ id: ID }) }),
    {
      [`/v1/incidents/${ID}`]: [200, INCIDENT],
      [`/v1/incidents/${ID}/events`]: [200, { incident_id: ID, events: [] }],
      [`/v1/incidents/${ID}/playbook-executions`]: [200, { incident_id: ID, executions: [] }],
    },
  ],
  [
    "the alerts list",
    () => AlertsPage({ searchParams: Promise.resolve({}) }),
    { "/v1/alerts": [200, { items: [], next_cursor: null }] },
  ],
];

test.each(PAGES)("%s reads with the session alone and shows sign-out", async (_n, page, reads) => {
  jar.header = "theme=dark; __Host-cgsess=tok-pages; __Host-cgcsrf=csrf-pages";
  answerByPath(fetchMock, { "/v1/auth/session": [200, SESSION], ...reads });
  render(await page());
  expect(fetchMock).toHaveBeenCalledTimes(1 + Object.keys(reads).length);
  for (const [, init] of fetchMock.mock.calls) {
    expect(new Headers(init?.headers).get("cookie")).toBe("cgsess=tok-pages");
  }
  expect(screen.getByRole("button", { name: "Sign out" })).toBeInTheDocument();
});

test.each(PAGES)("%s reads a cgsess of another shape as no session", async (_n, page) => {
  jar.header = "__Host-cgsess=a%0Ab; __Host-cgcsrf=csrf-pages";
  answerByPath(fetchMock, { "/v1/auth/session": [401] });
  await expect(page()).rejects.toThrow("redirect /login");
  expect(cookieSent()).toBeNull();
});

test.each(PAGES)("%s sends no Cookie header without a session", async (_n, page) => {
  jar.header = "theme=dark; __Host-cgcsrf=csrf-pages";
  answerByPath(fetchMock, { "/v1/auth/session": [401] });
  await expect(page()).rejects.toThrow("redirect /login");
  expect(cookieSent()).toBeNull();
});
