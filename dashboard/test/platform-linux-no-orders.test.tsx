import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import AgentPage from "../app/agents/[id]/page";
import AgentsPage from "../app/agents/page";
import { HostOrders } from "../src/components/host-orders";
import type { AgentDetail } from "../src/lib/api/agents";
import { session } from "./helpers/ai";
import { answerByPath } from "./helpers/api-routes";
import { agentOf } from "./helpers/response";

// ADR-0025 §8: the agent of a Linux server takes no order in any version. The api answers
// `no_channel` for it, as for an agent of Windows too old to take one, whose words send the reader
// to upgrade it. So the pages say another thing of an agent that enrolled as `linux`: in the list,
// on its page, in a form before it is sent and in the answer.

vi.mock("next/headers", () => ({
  cookies: async () => new RequestCookies(new Headers({ cookie: "__Host-cgsess=tok-l8" })),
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

const LINUX = "The agent of a Linux server takes no orders.";
const OLD = /version cannot take orders/;

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));
const text = (el: Element) => (el.textContent ?? "").replace(/\s+/g, " ").trim();

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const server = (over: Parameters<typeof agentOf>[0] = {}) =>
  agentOf({
    hostname: "srv-1",
    platform: "linux",
    enrolled_platform: "linux",
    host_kind: "server",
    response: { status: "no_channel", isolation: null, state_changed_at: null },
    ...over,
  });

/** What the agents' list says of whether `agent` takes orders. */
async function inTheList(agent: AgentDetail): Promise<string> {
  answerByPath(fetchMock, {
    "/v1/auth/session": session("analyst"),
    "/v1/agents": [200, { items: [agent], next_cursor: null }],
  });
  render(await AgentsPage({ searchParams: Promise.resolve({}) }));
  return text(within(screen.getByTestId("agent-row")).getByTestId("takes-orders"));
}

/** The same on its page, which offers neither order. */
async function onItsPage(agent: AgentDetail): Promise<string> {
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
  const response = within(screen.getByRole("region", { name: "Response" }));
  expect(response.queryByRole("button", { name: "Isolate" })).toBeNull();
  expect(response.queryByRole("button", { name: "Release" })).toBeNull();
  return text(response.getByTestId("takes-orders"));
}

describe.each([
  ["the agents' list", inTheList],
  ["the agent's page", onItsPage],
])("%s", (_, says) => {
  test("a Linux server takes no orders, and nothing sends the reader to upgrade it", async () => {
    expect(await says(server())).toBe(`Takes no orders ${LINUX}`);
  });

  test("the platform of the enrollment decides, and not the one that the agent says", async () => {
    expect(await says(server({ platform: "windows" }))).toBe(`Takes no orders ${LINUX}`);
    cleanup();
    expect(await says(server({ enrolled_platform: "windows" }))).toMatch(OLD);
    cleanup();
    expect(await says(server({ enrolled_platform: "other", platform: "freebsd" }))).toMatch(OLD);
  });

  test("a revoked one says that it is revoked", async () => {
    const revoked = server({
      revoked_at: "2027-01-02T09:00:00.000Z",
      revocation_reason: "moved",
    });
    expect(await says(revoked)).toMatch(/revoked/);
  });
});

test("the form says it beforehand, and the answer beside the host", async () => {
  const old = agentOf({
    agent_id: "aaaaaaaa-1111-4111-8111-000000000002",
    hostname: "WS-2",
    response: { status: "no_channel", isolation: null },
  });
  render(<HostOrders hosts={[server(), old]} readAt="2026-12-25T10:00:30.000Z" />);
  fireEvent.click(screen.getByRole("button", { name: "Isolate" }));
  const [first, second] = within(screen.getByTestId("hosts-not-ready")).getAllByRole("listitem");
  expect(text(first as HTMLElement)).toBe(`srv-1: ${LINUX}`);
  expect(text(second as HTMLElement)).toMatch(OLD);

  const refused = (agent: AgentDetail) => ({
    agent_id: agent.agent_id,
    order: null,
    refused: "no_channel",
  });
  fetchMock.mockResolvedValueOnce(
    new Response(JSON.stringify({ items: [refused(server()), refused(old)] }), {
      status: 200,
    }),
  );
  const form = within(screen.getByRole("form", { name: "Isolate 2 hosts" }));
  fireEvent.change(form.getByLabelText("Reason"), {
    target: { value: "INC-4411" },
  });
  fireEvent.change(form.getByLabelText("Authenticator code"), {
    target: { value: "123456" },
  });
  fireEvent.click(form.getByRole("button", { name: "Confirm isolation" }));
  const answers = (await screen.findAllByTestId("order-answer")).map(text);
  expect(answers[0]).toBe(`srv-1: Not ordered. ${LINUX}`);
  expect(answers[1]).toMatch(OLD);
});
