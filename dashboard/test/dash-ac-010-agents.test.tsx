import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import AgentsPage from "../app/agents/page";
import type { AgentItem } from "../src/lib/api/agents";
import { type Answer, answerByPath, readUrls } from "./helpers/api-routes";

// SPEC-026 §Operational §9, phase 3: `/agents`, with its state and token filters, each agent's
// host name, platform, version, last heartbeat, certificate's end, revocation and the copy flag
// of SPEC-025, and an agent's revocation with its reason, for admins. dash_ac_010, its agents
// part: with a viewer's session no agents' page; with an analyst's, the agents' page without
// revocation; with an admin's, the revocation too.

const router = vi.hoisted(() => ({ push: vi.fn(), refresh: vi.fn() }));
const jar = vi.hoisted(() => ({ header: "" }));
vi.mock("next/headers", () => ({
  cookies: async () => new RequestCookies(new Headers({ cookie: jar.header })),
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

const ACTIVE = "aaaaaaaa-1111-4111-8111-111111111111";
const REVOKED = "bbbbbbbb-2222-4222-8222-222222222222";
const TOKEN_ID = "cccccccc-3333-4333-8333-333333333333";

/** An agent older than the response channel (SPEC-037), whose part of the page is
 *  responsedash_ac_001's. */
const NO_CHANNEL: AgentItem["response"] = {
  status: "no_channel",
  isolation: null,
  isolation_since: null,
  state_changed_at: null,
  signature_refused_at: null,
};

const AGENTS: AgentItem[] = [
  {
    agent_id: ACTIVE,
    enrolled_at: "2026-11-01T09:00:00.000Z",
    expires_at: "2027-01-30T09:00:00.000Z",
    last_seen: "2026-11-30T08:59:30.000Z",
    enrolled_by_token_id: TOKEN_ID,
    hostname: "WS-FIN-014",
    platform: "windows",
    enrolled_platform: "windows",
    agent_version: "1.2.3",
    revoked_at: null,
    revocation_reason: null,
    duplicate_signal: "interleaved_process",
    duplicate_signal_at: "2026-11-29T22:10:00.000Z",
    presence: "reporting",
    host_kind: null,
    always_on: null,
    response: NO_CHANNEL,
  },
  {
    agent_id: REVOKED,
    enrolled_at: "2026-10-01T09:00:00.000Z",
    expires_at: "2026-12-30T09:00:00.000Z",
    last_seen: null,
    enrolled_by_token_id: null,
    hostname: null,
    platform: null,
    enrolled_platform: "windows",
    agent_version: null,
    revoked_at: "2026-11-20T12:00:00.000Z",
    revocation_reason: "laptop stolen, ticket 4411",
    duplicate_signal: null,
    duplicate_signal_at: null,
    presence: "never",
    host_kind: null,
    always_on: null,
    response: NO_CHANNEL,
  },
];

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

const session = (role: string) => ({
  user_id: "33333333-3333-3333-3333-333333333333",
  email: `${role}@dash010-agents.test`,
  role,
});

function reads(
  role: string,
  agents: Answer | Answer[] = [200, { items: AGENTS, next_cursor: null }],
) {
  answerByPath(fetchMock, { "/v1/auth/session": [200, session(role)], "/v1/agents": agents });
}

type Params = { state?: string; token_id?: string; cursor?: string };
const page = async (params: Params = {}) =>
  render(await AgentsPage({ searchParams: Promise.resolve(params) }));

const row = (text: string) => {
  const tr = screen.getByText(text).closest("tr");
  if (!tr) throw new Error(`no row for ${text}`);
  return within(tr);
};

/** The handler's answer to the browser's next post. */
function posted(status: number, body?: unknown) {
  fetchMock.mockImplementationOnce(
    async () => new Response(body === undefined ? null : JSON.stringify(body), { status }),
  );
}

const lastPost = () => {
  const [url, init] = fetchMock.mock.calls.at(-1) ?? [];
  return { url: String(url), body: JSON.parse(String(init?.body)) };
};

beforeEach(() => {
  fetchMock.mockReset();
  router.push.mockReset();
  router.refresh.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  jar.header = "__Host-cgsess=tok-010a; __Host-cgcsrf=csrf-010a";
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("dash_ac_010 — the agents' page by role", () => {
  test("a viewer's request is not found and reads no agent", async () => {
    reads("viewer");
    await expect(page()).rejects.toThrow("not found");
    expect(readUrls(fetchMock).map((u) => u.pathname)).toEqual(["/v1/auth/session"]);
  });

  test("an analyst sees the agents, without revocation", async () => {
    reads("analyst");
    await page();
    expect(screen.getByRole("heading", { name: "Agents" })).toBeInTheDocument();
    expect(screen.getByText("WS-FIN-014")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Revoke" })).toBeNull();
    expect(screen.queryByRole("textbox", { name: /Reason/ })).toBeNull();
  });

  test("an admin sees the revocation of an agent not revoked, and none of a revoked one", async () => {
    reads("admin");
    await page();
    expect(row("WS-FIN-014").getByRole("button", { name: "Revoke" })).toBeInTheDocument();
    expect(row("laptop stolen, ticket 4411").queryByRole("button", { name: "Revoke" })).toBeNull();
  });

  test("the api's 403 is not found", async () => {
    reads("analyst", [403, { error: "forbidden" }]);
    await expect(page()).rejects.toThrow("not found");
  });

  test("a session the api no longer holds goes to the login", async () => {
    answerByPath(fetchMock, { "/v1/auth/session": [401] });
    await expect(page()).rejects.toThrow("redirect /login");
  });
});

describe("/agents — what each agent shows", () => {
  test("host name, platform, version, last heartbeat, certificate's end and token", async () => {
    reads("analyst");
    await page();
    const active = row("WS-FIN-014");
    expect(active.getByText("windows")).toBeInTheDocument();
    expect(active.getByText("1.2.3")).toBeInTheDocument();
    expect(active.getByText("2026-11-30")).toBeInTheDocument();
    expect(active.getByText("T08:59:30.000Z")).toBeInTheDocument();
    expect(active.getByText("2027-01-30")).toBeInTheDocument();
    expect(active.getByRole("link", { name: TOKEN_ID })).toHaveAttribute(
      "href",
      `/agents?token_id=${TOKEN_ID}`,
    );
    expect(active.getByText(ACTIVE)).toBeInTheDocument();
    expect(active.getByText("Active")).toBeInTheDocument();
  });

  test("the copy flag, with its signal and its time", async () => {
    reads("analyst");
    await page();
    const flag = row("WS-FIN-014").getByTestId("copy-flag");
    expect(flag).toHaveTextContent("Copy suspected");
    expect(flag).toHaveTextContent("interleaved_process");
    expect(flag).toHaveTextContent("2026-11-29");
    expect(row("laptop stolen, ticket 4411").queryByTestId("copy-flag")).toBeNull();
  });

  test("a revocation, with its time and its reason; an agent that sent nothing yet", async () => {
    reads("analyst");
    await page();
    const revoked = row("laptop stolen, ticket 4411");
    expect(revoked.getByText("Revoked")).toBeInTheDocument();
    expect(revoked.getByText("2026-11-20")).toBeInTheDocument();
    expect(revoked.getByText("No heartbeat")).toBeInTheDocument();
    expect(revoked.getByText(REVOKED)).toBeInTheDocument();
  });

  test("the host name, the reason and the ids are not translated", async () => {
    reads("analyst");
    await page();
    for (const text of ["WS-FIN-014", "laptop stolen, ticket 4411", ACTIVE]) {
      expect(screen.getByText(text).closest("[translate='no']")).not.toBeNull();
    }
  });

  test("no agent: the list says so", async () => {
    reads("analyst", [200, { items: [], next_cursor: null }]);
    await page();
    expect(screen.getByTestId("agents-empty")).toHaveTextContent("No agents.");
  });
});

describe("/agents — the filters and the pages", () => {
  test("the state and the token are read with the session alone", async () => {
    reads("analyst");
    await page({ state: "revoked", token_id: TOKEN_ID, cursor: "abc" });
    const [, agents] = readUrls(fetchMock);
    expect(agents?.pathname).toBe("/v1/agents");
    expect(Object.fromEntries(agents?.searchParams ?? [])).toEqual({
      state: "revoked",
      token_id: TOKEN_ID,
      cursor: "abc",
    });
    for (const [, init] of fetchMock.mock.calls) {
      expect(new Headers(init?.headers).get("cookie")).toBe("cgsess=tok-010a");
    }
    const form = screen.getByRole("form", { name: "Filter agents" });
    expect(within(form).getByLabelText("State")).toHaveValue("revoked");
    expect(within(form).getByLabelText("Token id")).toHaveValue(TOKEN_ID);
  });

  test("a state or a token id the list does not know is not sent", async () => {
    reads("analyst");
    await page({ state: "deleted", token_id: "not-a-uuid" });
    const [, agents] = readUrls(fetchMock);
    expect(agents?.search).toBe("");
  });

  test("a next page by the api's cursor, with the filters", async () => {
    reads("analyst", [200, { items: AGENTS, next_cursor: "next-1" }]);
    await page({ state: "active" });
    const pages = screen.getByRole("navigation", { name: "Pages" });
    expect(within(pages).getByRole("link", { name: "Next page" })).toHaveAttribute(
      "href",
      "/agents?state=active&cursor=next-1",
    );
  });

  test("a refused filtered read returns to the unfiltered list, a refused page to its first", async () => {
    reads("analyst", [400, { error: "bad_request" }]);
    await expect(page({ token_id: TOKEN_ID })).rejects.toThrow("redirect /agents");
    reads("analyst", [400, { error: "bad_request" }]);
    await expect(page({ state: "active", cursor: "stale" })).rejects.toThrow(
      "redirect /agents?state=active",
    );
  });
});

describe("/agents — an admin's revocation", () => {
  async function openRevocation() {
    reads("admin");
    await page();
    fetchMock.mockReset();
    fireEvent.click(row("WS-FIN-014").getByRole("button", { name: "Revoke" }));
    return row("WS-FIN-014");
  }

  test("asks for a reason, posts it to the handler and reloads the list", async () => {
    const r = await openRevocation();
    // Nothing is sent before the confirmation.
    expect(fetchMock).not.toHaveBeenCalled();
    const confirm = r.getByRole("button", { name: "Confirm revocation" });
    expect(confirm).toBeDisabled();
    fireEvent.change(r.getByRole("textbox", { name: "Reason for revoking WS-FIN-014" }), {
      target: { value: "laptop stolen, ticket 5120" },
    });
    posted(204);
    fireEvent.click(confirm);
    await vi.waitFor(() => expect(router.refresh).toHaveBeenCalled());
    expect(lastPost()).toEqual({
      url: `/api/agents/${ACTIVE}/revoke`,
      body: { reason: "laptop stolen, ticket 5120" },
    });
  });

  test("a reason of more than 500 code points is not sent; 1 to 500 are, as the api counts them", async () => {
    const r = await openRevocation();
    const reason = r.getByRole("textbox", { name: "Reason for revoking WS-FIN-014" });
    const confirm = r.getByRole("button", { name: "Confirm revocation" });
    fireEvent.change(reason, { target: { value: "x".repeat(501) } });
    expect(confirm).toBeDisabled();
    fireEvent.change(reason, { target: { value: "🔒".repeat(501) } });
    expect(confirm).toBeDisabled();
    // 500 code points outside the basic plane are 1000 UTF-16 units: taken.
    fireEvent.change(reason, { target: { value: "🔒".repeat(500) } });
    expect(confirm).toBeEnabled();
    // The api takes any reason of 1 to 500 code points, spaces alone among them.
    fireEvent.change(reason, { target: { value: " " } });
    expect(confirm).toBeEnabled();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test("cancel closes the reason without sending anything", async () => {
    const r = await openRevocation();
    fireEvent.click(r.getByRole("button", { name: "Cancel" }));
    expect(r.queryByRole("textbox", { name: /Reason/ })).toBeNull();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test.each([
    [409, "already_revoked", "The agent is already revoked; the list has been reloaded.", true],
    [404, "not_found", "The agent no longer exists.", false],
    [403, "forbidden", "The request was refused.", false],
    [503, "unavailable", "The service is unavailable; the agent was not revoked.", false],
  ])("a %i %s says why", async (status, error, message, reload) => {
    const r = await openRevocation();
    fireEvent.change(r.getByRole("textbox", { name: "Reason for revoking WS-FIN-014" }), {
      target: { value: "a reason" },
    });
    posted(status, { error });
    fireEvent.click(r.getByRole("button", { name: "Confirm revocation" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(message);
    expect(router.refresh).toHaveBeenCalledTimes(reload ? 1 : 0);
  });

  test("a session the api no longer holds goes to the login", async () => {
    const r = await openRevocation();
    fireEvent.change(r.getByRole("textbox", { name: "Reason for revoking WS-FIN-014" }), {
      target: { value: "a reason" },
    });
    posted(401, { error: "unauthorized" });
    fireEvent.click(r.getByRole("button", { name: "Confirm revocation" }));
    await vi.waitFor(() => expect(router.push).toHaveBeenCalledWith("/login"));
  });
});
