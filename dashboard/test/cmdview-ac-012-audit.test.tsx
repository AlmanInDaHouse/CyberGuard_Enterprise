import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import AuditPage from "../app/audit/page";
import { ALERT, session } from "./helpers/ai";
import { answerByPath } from "./helpers/api-routes";

// cmdview_ac_012, its last part (SPEC-041 §Operational §6): the audit view names the action in words
// beside its code, with the detail of §Data contracts §4.

vi.mock("next/headers", () => ({
  cookies: async () => new RequestCookies(new Headers({ cookie: "__Host-cgsess=tok-line" })),
  headers: async () => new Headers(),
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

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("cmdview_ac_012: the audit view says Reading command lines beside the action", async () => {
  answerByPath(fetchMock, {
    "/v1/auth/session": session("admin"),
    "/v1/audit-log": [
      200,
      {
        items: [
          {
            id: "1",
            occurred_at: "2026-12-29T10:00:00.000Z",
            user_id: null,
            user_email: "ana@ai.test",
            action: "command_line.read",
            target_id: ALERT,
            outcome: "ok",
            source_ip: "203.0.113.7",
            correlation_id: null,
            detail: { of: "alert", agent_id: "an-agent", events: "3", lines: "2" },
          },
        ],
        next_cursor: null,
      },
    ],
  });
  render(await AuditPage({ searchParams: Promise.resolve({}) }));
  const row = within(screen.getByTestId("audit-log-table")).getAllByRole("row")[1] as HTMLElement;
  expect(within(row).getByText("command_line.read")).toBeInTheDocument();
  expect(within(row).getByText("Reading command lines")).toBeInTheDocument();
  expect(row).toHaveTextContent(ALERT);
  for (const part of ["of=alert", "events=3", "lines=2"]) expect(row).toHaveTextContent(part);
});
