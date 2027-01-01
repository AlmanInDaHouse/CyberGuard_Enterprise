import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import AgentPage from "../app/agents/[id]/page";
import AgentsPage from "../app/agents/page";
import type { AgentDetail } from "../src/lib/api/agents";
import { session } from "./helpers/ai";
import { answerByPath } from "./helpers/api-routes";
import { agentOf } from "./helpers/response";

// SPEC-042 platform_ac_005 (an agent that says another platform than it enrolled with), the page's
// half, part C: the agents' list and a host's page show the last text the agent sent and, when it is
// another platform than the one of its enrollment, that one too (§Operational §2 and §4).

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

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  jar.header = "__Host-cgsess=tok-p5; __Host-cgcsrf=csrf-p5";
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

/** The agents' list with one agent: its row. */
async function listRow(agent: AgentDetail): Promise<HTMLElement> {
  answerByPath(fetchMock, {
    "/v1/auth/session": session("analyst"),
    "/v1/agents": [200, { items: [agent], next_cursor: null }],
  });
  render(await AgentsPage({ searchParams: Promise.resolve({}) }));
  return screen.getByTestId("agent-row");
}

/** The agent's page: its facts. */
async function facts(agent: AgentDetail): Promise<HTMLElement> {
  answerByPath(fetchMock, {
    "/v1/auth/session": session("analyst"),
    [`/v1/agents/${agent.agent_id}`]: [200, agent],
    "/v1/response/orders": [200, { items: [], next_cursor: null }],
    [`/api/ai/agents/${agent.agent_id}`]: [200, { days: 7, total: 0, not_rated: {} }],
  });
  render(
    await AgentPage({
      params: Promise.resolve({ id: agent.agent_id }),
      searchParams: Promise.resolve({}),
    }),
  );
  return screen.getByRole("region", { name: "Host" });
}

describe.each([
  ["the agents' list", listRow],
  ["the agent's page", facts],
])("platform_ac_005: %s", (_, shown) => {
  test.each([
    ["windows", "linux", "enrolled as windows"],
    ["linux", "windows", "enrolled as linux"],
    // The server keeps no text of a platform that it does not know: only that it was one.
    ["other", "windows", "enrolled as another platform"],
    ["windows", "freebsd", "enrolled as windows"],
  ])("enrolled as %s and now says %s: both are shown", async (enrolled, says, words) => {
    const on = within(await shown(agentOf({ enrolled_platform: enrolled, platform: says })));
    expect(on.getByText(says)).toBeInTheDocument();
    expect(on.getByText(words)).toBeInTheDocument();
  });

  test.each([
    ["windows", "windows"],
    ["linux", "linux"],
    ["other", "freebsd"],
    // An agent that has not said one says no other.
    ["windows", null],
  ])("enrolled as %s and says %s: nothing more is said", async (enrolled, says) => {
    const on = within(await shown(agentOf({ enrolled_platform: enrolled, platform: says })));
    if (says !== null) expect(on.getByText(says)).toBeInTheDocument();
    expect(on.queryByText(/enrolled as/)).toBeNull();
  });
});
