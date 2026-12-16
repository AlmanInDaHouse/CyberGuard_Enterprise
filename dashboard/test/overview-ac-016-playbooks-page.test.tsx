import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import PlaybooksPage from "../app/playbooks/page";
import type { OrgPlaybookExecution } from "../src/lib/api/overview";
import { answerByPath, readUrls } from "./helpers/api-routes";

// overview_ac_016 (SPEC-033 §Operational §4): `/playbooks`. The list, its filters and pages,
// each execution's steps with their outcome and detail, its incident's link, and a stalled run
// marked in words.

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

const INCIDENT = "11111111-1111-4111-8111-111111111111";

const COMPLETED: OrgPlaybookExecution = {
  execution_id: "0190a000-0000-7000-8000-000000000001",
  incident_id: INCIDENT,
  agent_id: "22222222-2222-4222-8222-222222222222",
  playbook_id: "pb_isolate_on_critical",
  playbook_version: 3,
  status: "completed",
  started_at: "2026-12-15T10:00:00.000Z",
  finished_at: "2026-12-15T10:00:02.000Z",
  chain_head: "a".repeat(64),
  steps: [
    {
      step_id: "isolate",
      action: "agent.isolate",
      mode: "dry_run",
      outcome: "would_do",
      detail: "would isolate the agent",
      started_at: "2026-12-15T10:00:00.000Z",
      finished_at: "2026-12-15T10:00:01.000Z",
      link: "a".repeat(64),
    },
    {
      step_id: "notify",
      action: "notify.webhook",
      mode: "live",
      outcome: "done",
      detail: "",
      started_at: "2026-12-15T10:00:01.000Z",
      finished_at: "2026-12-15T10:00:02.000Z",
      link: "a".repeat(64),
    },
  ],
  stalled: false,
};

const STALLED: OrgPlaybookExecution = {
  ...COMPLETED,
  execution_id: "0190a000-0000-7000-8000-000000000002",
  playbook_id: "pb_notify",
  playbook_version: 1,
  status: "running",
  started_at: "2026-12-16T09:00:00.000Z",
  finished_at: null,
  chain_head: null,
  steps: [],
  stalled: true,
};

const RUNNING: OrgPlaybookExecution = {
  ...STALLED,
  execution_id: "0190a000-0000-7000-8000-000000000003",
  stalled: false,
};

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

function reads(items: OrgPlaybookExecution[], next: string | null = null) {
  answerByPath(fetchMock, {
    "/v1/auth/session": [
      200,
      { user_id: "33333333-3333-4333-8333-333333333333", email: "v@pb.test", role: "viewer" },
    ],
    "/v1/playbook-executions": [200, { items, next_cursor: next }],
  });
}

const page = async (params: Record<string, string> = {}) =>
  render(await PlaybooksPage({ searchParams: Promise.resolve(params) }));

const listRead = () => readUrls(fetchMock).find((u) => u.pathname === "/v1/playbook-executions");

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  jar.header = "__Host-cgsess=tok-ov016; __Host-cgcsrf=csrf-ov016";
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("overview_ac_016 — /playbooks", () => {
  test("the list: each execution with its playbook, status, times, steps and incident link", async () => {
    reads([STALLED, COMPLETED]);
    await page();
    expect(listRead()?.search).toBe("");
    const rows = screen.getAllByTestId("org-playbook-execution");
    expect(rows).toHaveLength(2);
    const done = within(rows[1] as HTMLElement);
    expect(done.getByText("pb_isolate_on_critical v3")).toHaveAttribute("translate", "no");
    expect(rows[1]).toHaveTextContent("Completed");
    expect(done.getByRole("link", { name: /Incident/ })).toHaveAttribute(
      "href",
      `/incidents/${INCIDENT}`,
    );
    const steps = done.getAllByRole("listitem");
    expect(steps).toHaveLength(2);
    expect(steps[0]).toHaveTextContent("agent.isolate");
    expect(steps[0]).toHaveTextContent("would_do");
    expect(steps[0]).toHaveTextContent("would isolate the agent");
    expect(steps[1]).toHaveTextContent("notify.webhook");
    expect(steps[1]).toHaveTextContent("done");
    expect(rows[1]?.querySelector("time")).toHaveAttribute("translate", "no");
  });

  test("a stalled run is marked in words, a running one that has not stalled is not", async () => {
    reads([STALLED, RUNNING]);
    await page();
    const [stalled, running] = screen.getAllByTestId("org-playbook-execution");
    expect(stalled).toHaveTextContent("Stalled");
    expect(stalled).toHaveTextContent(
      "Still running more than 120 seconds after its start: its process most likely ended.",
    );
    expect(stalled).toHaveTextContent("No step recorded.");
    expect(running).toHaveTextContent("Running");
    expect(running).not.toHaveTextContent("Stalled");
  });

  test("the filters by status and playbook are sent, a value the api would refuse is not", async () => {
    reads([COMPLETED]);
    await page({ status: "failed", playbook_id: "pb_notify" });
    expect(listRead()?.searchParams.get("status")).toBe("failed");
    expect(listRead()?.searchParams.get("playbook_id")).toBe("pb_notify");
    const form = screen.getByRole("form", { name: "Filter executions" });
    expect(within(form).getByLabelText("Status")).toHaveValue("failed");
    expect(within(form).getByLabelText("Playbook")).toHaveValue("pb_notify");
    cleanup();

    fetchMock.mockReset();
    reads([COMPLETED]);
    await page({ status: "stalled", playbook_id: "PB A" });
    expect(listRead()?.search).toBe("");
  });

  test("pages: the next page by the api's cursor, the filters kept", async () => {
    reads([COMPLETED], "next-cursor");
    await page({ status: "completed" });
    const pages = within(screen.getByRole("navigation", { name: "Pages" }));
    expect(pages.getByRole("link", { name: "Next page" })).toHaveAttribute(
      "href",
      "/playbooks?status=completed&cursor=next-cursor",
    );
    cleanup();

    fetchMock.mockReset();
    reads([COMPLETED]);
    await page({ status: "completed", cursor: "next-cursor" });
    expect(listRead()?.searchParams.get("cursor")).toBe("next-cursor");
    expect(
      within(screen.getByRole("navigation", { name: "Pages" })).getByRole("link", {
        name: "First page",
      }),
    ).toHaveAttribute("href", "/playbooks?status=completed");
  });

  test("a cursor the api refuses returns to the filters' first page", async () => {
    answerByPath(fetchMock, {
      "/v1/auth/session": [200, { user_id: "u", email: "v@pb.test", role: "viewer" }],
      "/v1/playbook-executions": [400, { error: "bad_request" }],
    });
    await expect(page({ status: "failed", cursor: "forged" })).rejects.toThrow(
      "redirect /playbooks?status=failed",
    );
  });

  test("no execution", async () => {
    reads([]);
    await page();
    expect(screen.getByTestId("playbooks-empty")).toHaveTextContent("No playbook executions.");
  });
});
