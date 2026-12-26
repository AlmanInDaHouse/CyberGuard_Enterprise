import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import AgentPage from "../app/agents/[id]/page";
import AgentsPage from "../app/agents/page";
import IncidentDetailPage from "../app/incidents/[id]/page";
import ResponsePage from "../app/response/page";
import { navEntries } from "../src/components/app-nav";
import type { AgentItem } from "../src/lib/api/agents";
import type { OrderObject } from "../src/lib/api/response";
import { type Answer, answerByPath, readUrls } from "./helpers/api-routes";
import { agentOf, orderOf } from "./helpers/response";

// responsedash_ac_001 (the hosts) — SPEC-037 §Operational §10: the states of the hosts and the
// orders show for an admin and an analyst, in words, on `/agents`, on a host's page, on an
// incident's page and on `/response`; a viewer reaches none of the three pages, and its incident's
// page shows neither the host's state nor its link and asks the api for neither.

const router = vi.hoisted(() => ({ push: vi.fn(), refresh: vi.fn() }));
const jar = vi.hoisted(() => ({ header: "" }));
vi.mock("next/headers", () => ({
  cookies: async () => new RequestCookies(new Headers({ cookie: jar.header })),
  headers: async () => new Headers(),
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

const HOST = "aaaaaaaa-1111-4111-8111-111111111111";
const id = (n: number) => `aaaaaaaa-1111-4111-8111-${String(n).padStart(12, "0")}`;

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

const session = (role: string): Answer => [
  200,
  { user_id: "33333333-3333-3333-3333-333333333333", email: `${role}@responsedash.test`, role },
];
const listed = (items: unknown[], next: string | null = null): Answer => [
  200,
  { items, next_cursor: next },
];

const text = (el: Element) => (el.textContent ?? "").replace(/\s+/g, " ");

beforeEach(() => {
  fetchMock.mockReset();
  router.push.mockReset();
  router.refresh.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  jar.header = "__Host-cgsess=tok-rd1; __Host-cgcsrf=csrf-rd1";
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

/** Every read carried the session and no other cookie. */
function sessionAlone() {
  for (const [, init] of fetchMock.mock.calls) {
    expect(new Headers(init?.headers).get("cookie")).toBe("cgsess=tok-rd1");
  }
}

describe("responsedash_ac_001 — /agents", () => {
  async function agentsPage(items: AgentItem[], role = "analyst") {
    answerByPath(fetchMock, { "/v1/auth/session": session(role), "/v1/agents": listed(items) });
    render(await AgentsPage({ searchParams: Promise.resolve({}) }));
    return screen.getAllByTestId("agent-row");
  }

  test.each([
    ["isolated", "Isolated"],
    ["partial", "Partly isolated"],
    ["released_locally", "Released on the host"],
    ["undone", "Isolation undone"],
    ["none", "Not isolated"],
    ["unknown", "Isolation unknown"],
  ])("a host whose isolation is %s says %s, in words", async (isolation, words) => {
    for (const role of ["admin", "analyst"]) {
      const [row] = await agentsPage([agentOf({ response: { isolation } })], role);
      expect(within(row as HTMLElement).getByTestId("isolation")).toHaveTextContent(words);
      cleanup();
    }
  });

  test("a host that never reported its isolation shows no state of it", async () => {
    const [row] = await agentsPage([
      agentOf({ response: { status: "no_channel", isolation: null, state_changed_at: null } }),
    ]);
    expect(within(row as HTMLElement).queryByTestId("isolation")).toBeNull();
  });

  test("each host says whether it can take orders, and why not", async () => {
    const rows = await agentsPage([
      agentOf({ agent_id: id(1), hostname: "ready" }),
      agentOf({ agent_id: id(2), hostname: "old", response: { status: "no_channel" } }),
      agentOf({ agent_id: id(3), hostname: "keyless", response: { status: "no_key" } }),
      agentOf({ agent_id: id(4), hostname: "foreign", response: { status: "other_key" } }),
      agentOf({
        agent_id: id(5),
        hostname: "gone",
        revoked_at: "2026-12-20T12:00:00.000Z",
        revocation_reason: "stolen",
        response: { isolation: "isolated" },
      }),
    ]);
    const says = rows.map((r) => text(within(r).getByTestId("takes-orders")));
    expect(says[0]).toBe("Takes orders");
    for (const other of says.slice(1)) expect(other).toMatch(/^Takes no orders/);
    expect(says[1]).toMatch(/version cannot take orders/);
    expect(says[2]).toMatch(/without .*key/);
    expect(says[3]).toMatch(/another/);
    expect(says[4]).toMatch(/revoked/);
    // A revoked host's isolation still shows: only someone on the host can lift it.
    expect(within(rows[4] as HTMLElement).getByTestId("isolation")).toHaveTextContent("Isolated");
  });

  test("each host links to its page, by its name or, without one, by its id", async () => {
    const rows = await agentsPage([
      agentOf({ agent_id: id(1), hostname: "WS-1" }),
      agentOf({ agent_id: id(2), hostname: null }),
    ]);
    expect(within(rows[0] as HTMLElement).getByRole("link", { name: "WS-1" })).toHaveAttribute(
      "href",
      `/agents/${id(1)}`,
    );
    expect(within(rows[1] as HTMLElement).getByRole("link", { name: id(2) })).toHaveAttribute(
      "href",
      `/agents/${id(2)}`,
    );
  });

  test.each(["admin", "analyst"])(
    "the rows can be selected, and the two orders are an %s's",
    async (role) => {
      const [row] = await agentsPage([agentOf()], role);
      expect(
        within(row as HTMLElement).getByRole("checkbox", { name: "Select WS-FIN-014" }),
      ).not.toBeChecked();
      expect(screen.getByRole("button", { name: "Isolate" })).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Release" })).toBeInTheDocument();
    },
  );
});

describe("responsedash_ac_001 — a host's page", () => {
  function reads(agent: Answer, orders: Answer = listed([]), role = "analyst") {
    answerByPath(fetchMock, {
      "/v1/auth/session": session(role),
      [`/v1/agents/${HOST}`]: agent,
      "/v1/response/orders": orders,
    });
  }
  const page = async (params: Record<string, string> = {}, host = HOST) =>
    render(
      await AgentPage({
        params: Promise.resolve({ id: host }),
        searchParams: Promise.resolve(params),
      }),
    );

  test("a viewer's request is not found and reads no agent and no order", async () => {
    reads([200, agentOf()], listed([]), "viewer");
    await expect(page()).rejects.toThrow("not found");
    expect(readUrls(fetchMock).map((u) => u.pathname)).toEqual(["/v1/auth/session"]);
  });

  test("an id that is no UUID is not found and reads nothing", async () => {
    reads([200, agentOf()]);
    await expect(page({}, "not-a-uuid")).rejects.toThrow("not found");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test("a host the org does not have is not found; a lost session goes to the login", async () => {
    reads([404, { error: "not_found" }]);
    await expect(page()).rejects.toThrow("not found");
    reads([401, { error: "unauthorized" }]);
    await expect(page()).rejects.toThrow("redirect /login");
  });

  test.each(["admin", "analyst"])(
    "an %s reads the host's facts, its state and its orders",
    async (role) => {
      reads(
        [
          200,
          agentOf({
            response: { isolation: "isolated", isolation_since: "2026-12-25T09:30:00.000Z" },
          }),
        ],
        listed([
          orderOf({ state: "done", outcome: "done", recorded_at: "2026-12-25T10:00:41.000Z" }),
        ]),
        role,
      );
      await page();
      expect(screen.getByRole("heading", { level: 1, name: "WS-FIN-014" })).toBeInTheDocument();
      const facts = screen.getByRole("region", { name: "Host" });
      for (const fact of [HOST, "windows", "1.1.0", "2026-12-25", "2027-03-01", "Active"]) {
        expect(facts).toHaveTextContent(fact);
      }
      const response = screen.getByRole("region", { name: "Response" });
      expect(within(response).getByTestId("isolation")).toHaveTextContent("Isolated");
      expect(text(response)).toMatch(/since 2026-12-25T09:30:00\.000Z/i);
      expect(within(response).getByTestId("takes-orders")).toHaveTextContent("Takes orders");
      expect(within(response).getByRole("button", { name: "Isolate" })).toBeEnabled();
      expect(within(response).getByRole("button", { name: "Release" })).toBeEnabled();
      const orders = within(screen.getByRole("region", { name: "Orders" })).getAllByTestId(
        "order-row",
      );
      expect(orders).toHaveLength(1);
      expect(orders[0]).toHaveTextContent("Isolate");
      expect(orders[0]).toHaveTextContent("Done");
      expect(orders[0]).toHaveTextContent("files encrypted, INC-4411");
      expect(orders[0]).toHaveTextContent("ana@responsedash.test");
      const read = readUrls(fetchMock).find((u) => u.pathname === "/v1/response/orders");
      expect(Object.fromEntries(read?.searchParams ?? [])).toEqual({ agent_id: HOST });
      sessionAlone();
    },
  );

  test("the history's next page keeps the host, by the api's cursor", async () => {
    reads([200, agentOf()], listed([orderOf()], "next-1"));
    await page({ cursor: "here" });
    const read = readUrls(fetchMock).find((u) => u.pathname === "/v1/response/orders");
    expect(read?.searchParams.get("cursor")).toBe("here");
    const pages = within(screen.getByRole("navigation", { name: "Pages" }));
    expect(pages.getByRole("link", { name: "First page" })).toHaveAttribute(
      "href",
      `/agents/${HOST}`,
    );
    expect(pages.getByRole("link", { name: "Next page" })).toHaveAttribute(
      "href",
      `/agents/${HOST}?cursor=next-1`,
    );
    reads([200, agentOf()], [400, { error: "bad_request" }]);
    await expect(page({ cursor: "stale" })).rejects.toThrow(`redirect /agents/${HOST}`);
  });

  test("a host with no order says so; orders the api could not answer do not hide the host", async () => {
    reads([200, agentOf()]);
    await page();
    expect(screen.getByRole("region", { name: "Orders" })).toHaveTextContent("No orders.");
    cleanup();
    reads([200, agentOf()], [503, { error: "unavailable" }]);
    await page();
    expect(screen.getByRole("region", { name: "Orders" })).toHaveTextContent("could not be read");
    expect(screen.getByRole("region", { name: "Response" })).toBeInTheDocument();
  });

  test("a command with a bad signature that reached the agent is warned of, with its time", async () => {
    reads([200, agentOf({ response: { signature_refused_at: "2026-12-24T22:10:00.000Z" } })]);
    await page();
    const warning = screen.getByTestId("signature-refused");
    expect(text(warning)).toMatch(/signature/);
    expect(warning).toHaveTextContent("2026-12-24T22:10:00.000Z");
    cleanup();
    reads([200, agentOf()]);
    await page();
    expect(screen.queryByTestId("signature-refused")).toBeNull();
  });

  test.each([
    ["released_locally", /on the host/],
    ["undone", /5 minutes/],
    ["partial", /filters.*, or WSL is not off.*2 minutes/],
    ["unknown", /could not/],
  ])("the page explains the state %s", async (isolation, words) => {
    reads([200, agentOf({ response: { isolation } })]);
    await page();
    expect(text(screen.getByTestId("isolation-note"))).toMatch(words);
  });

  test("a host that takes no order says why in place of the two orders", async () => {
    reads([200, agentOf({ response: { status: "no_key" } })]);
    await page();
    const response = screen.getByRole("region", { name: "Response" });
    expect(within(response).getByTestId("takes-orders")).toHaveTextContent("Takes no orders");
    expect(within(response).queryByRole("button")).toBeNull();
  });

  // A revoked agent is refused by the server, so no order releases it (SPEC-037 §Operational §9).
  test("an isolated host that takes no order says how it is released on the host", async () => {
    const isolated = agentOf({ response: { isolation: "isolated" } });
    reads([200, { ...isolated, revoked_at: "2026-12-24T12:00:00.000Z" }]);
    await page();
    expect(text(screen.getByRole("region", { name: "Response" }))).toMatch(
      /only be released on the host.*administrator.*cg-agent[.]exe --release-isolation/,
    );
    cleanup();
    reads([200, isolated]);
    await page();
    expect(text(screen.getByRole("region", { name: "Response" }))).not.toMatch(/release-isolation/);
  });

  test("the page is read again every 30 seconds, so that an outcome shows", async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
    reads([200, agentOf()]);
    await page();
    vi.advanceTimersByTime(30_000);
    expect(router.refresh).toHaveBeenCalledTimes(1);
  });
});

describe("responsedash_ac_001 — /response", () => {
  const page = async (params: Record<string, string> = {}) =>
    render(await ResponsePage({ searchParams: Promise.resolve(params) }));
  const reads = (orders: Answer, role = "analyst") =>
    answerByPath(fetchMock, { "/v1/auth/session": session(role), "/v1/response/orders": orders });

  test("a viewer's request is not found and reads no order", async () => {
    reads(listed([orderOf()]), "viewer");
    await expect(page()).rejects.toThrow("not found");
    expect(readUrls(fetchMock).map((u) => u.pathname)).toEqual(["/v1/auth/session"]);
  });

  test.each(["admin", "analyst"])("an %s reads the org's orders", async (role) => {
    const kill = orderOf({
      command_id: "0195f000-0000-7000-8000-000000000002",
      action: "kill",
      target: {
        event_id: "55555555-5555-4555-8555-555555555501",
        pid: 4312,
        image_path: "C:/Users/Public/locker.exe",
      },
      state: "not_found",
      outcome: "not_found",
      recorded_at: "2026-12-25T10:01:00.000Z",
    });
    reads(listed([kill, orderOf()]), role);
    await page();
    expect(screen.getByRole("heading", { level: 1, name: "Response" })).toBeInTheDocument();
    const rows = screen.getAllByTestId("order-row");
    expect(rows).toHaveLength(2);
    expect(rows[0]).toHaveTextContent("End process");
    expect(rows[0]).toHaveTextContent("4312");
    expect(within(rows[0] as HTMLElement).getByText("C:/Users/Public/locker.exe")).toHaveAttribute(
      "translate",
      "no",
    );
    expect(rows[0]).toHaveTextContent("Process not found");
    expect(rows[1]).toHaveTextContent("Isolate");
    expect(rows[1]).toHaveTextContent("Waiting for the host");
    for (const row of rows) {
      expect(within(row).getByRole("link", { name: "WS-FIN-014" })).toHaveAttribute(
        "href",
        `/agents/${HOST}`,
      );
      expect(within(row).getByText("ana@responsedash.test")).toHaveAttribute("translate", "no");
      expect(within(row).getByText("files encrypted, INC-4411")).toHaveAttribute("translate", "no");
    }
    sessionAlone();
  });

  const STATES: [string, Partial<OrderObject>, RegExp][] = [
    ["pending", {}, /Waiting for the host.*2026-12-25T10:15:10/],
    ["sent", { first_sent_at: "2026-12-25T10:00:20.000Z" }, /Sent to the host/],
    ["expired", {}, /Expired.*never reached the host/],
    [
      "expired",
      { first_sent_at: "2026-12-25T10:00:20.000Z" },
      /Expired.*may still have carried it out/,
    ],
    ["done", { outcome: "done" }, /Done/],
    ["already", { outcome: "already" }, /Already so/],
    ["not_found", { action: "kill", outcome: "not_found" }, /Process not found/],
    ["protected", { action: "kill", outcome: "protected" }, /Protected process/],
    ["denied", { action: "kill", outcome: "denied" }, /Refused by Windows/],
    ["interrupted", { outcome: "interrupted" }, /Interrupted.*stopped/],
    ["failed", { outcome: "failed", outcome_detail: "no_address" }, /Failed.*address/],
    [
      "failed",
      { outcome: "failed", outcome_detail: "filtering_platform" },
      /Failed.*Windows.*filters/,
    ],
    [
      "failed",
      { outcome: "failed", outcome_detail: "server_unreachable" },
      /Failed.*5 minutes.*lifted/,
    ],
    ["failed", { outcome: "failed", outcome_detail: "still_ending" }, /Failed.*5 seconds/],
    ["failed", { outcome: "failed", outcome_detail: "state_not_written" }, /Failed.*record/],
    ["failed", { outcome: "failed", outcome_detail: "not_installed" }, /Failed.*console/],
    ["failed", { outcome: "failed", outcome_detail: "windows_error" }, /Failed.*error/],
    [
      "refused",
      { outcome: "refused", outcome_step: "signature" },
      /Refused by the agent.*signature/,
    ],
    ["refused", { outcome: "refused", outcome_step: "agent" }, /Refused by the agent.*another/],
    ["refused", { outcome: "refused", outcome_step: "time" }, /Refused by the agent.*clock/],
    ["refused", { outcome: "refused", outcome_step: "replay" }, /Refused by the agent.*again/],
    ["refused", { outcome: "refused", outcome_step: "form" }, /Refused by the agent.*form/],
  ];

  test.each(STATES)("an order that is %s (%j) says so in words", async (state, over, words) => {
    reads(listed([orderOf({ state: state as OrderObject["state"], ...over })]));
    await page();
    expect(text(screen.getByTestId("order-state"))).toMatch(words);
  });

  test("the filters are read with the session alone and stay in the pages", async () => {
    reads(listed([orderOf()], "next-1"));
    await page({ agent_id: HOST, action: "isolate", state: "expired", cursor: "here" });
    const [, read] = readUrls(fetchMock);
    expect(Object.fromEntries(read?.searchParams ?? [])).toEqual({
      agent_id: HOST,
      action: "isolate",
      state: "expired",
      cursor: "here",
    });
    const form = within(screen.getByRole("form", { name: "Filter orders" }));
    expect(form.getByLabelText("Agent id")).toHaveValue(HOST);
    expect(form.getByLabelText("Order")).toHaveValue("isolate");
    expect(form.getByLabelText("State")).toHaveValue("expired");
    expect(
      within(form.getByLabelText("State"))
        .getAllByRole("option")
        .map((o) => o.getAttribute("value")),
    ).toEqual([
      "",
      "pending",
      "sent",
      "expired",
      "done",
      "already",
      "not_found",
      "protected",
      "denied",
      "failed",
      "interrupted",
      "refused",
    ]);
    expect(
      within(screen.getByRole("navigation", { name: "Pages" })).getByRole("link", {
        name: "Next page",
      }),
    ).toHaveAttribute(
      "href",
      `/response?agent_id=${HOST}&action=isolate&state=expired&cursor=next-1`,
    );
  });

  test("a filter the list does not know is not sent; a refused page returns to its first", async () => {
    reads(listed([]));
    await page({ agent_id: "x", action: "reboot", state: "open" });
    expect(readUrls(fetchMock)[1]?.search).toBe("");
    expect(screen.getByTestId("orders-empty")).toHaveTextContent("No orders.");
    reads([400, { error: "bad_request" }]);
    await expect(page({ state: "done", cursor: "stale" })).rejects.toThrow(
      "redirect /response?state=done",
    );
  });

  test("the orders are read again every 30 seconds while the page is open", async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
    reads(listed([]));
    await page();
    vi.advanceTimersByTime(30_000);
    expect(router.refresh).toHaveBeenCalledTimes(1);
  });

  test("the navigation has the entry for an admin and an analyst alone, after the agents'", () => {
    for (const role of ["admin", "analyst"]) {
      const hrefs = navEntries(role).map((e) => e.href);
      expect(hrefs[hrefs.indexOf("/agents") + 1]).toBe("/response");
    }
    expect(navEntries("viewer").map((e) => e.href)).not.toContain("/response");
  });
});

describe("responsedash_ac_001 — an incident's page", () => {
  const INCIDENT = "11111111-1111-4111-8111-111111111111";
  const incident = {
    incident_id: INCIDENT,
    agent_id: HOST,
    status: "open",
    title: "Office spawned a script host",
    severity_id: 4,
    cg_mitre: { tactics: [], techniques: [] },
    window_start: "2026-12-25T10:00:00.000Z",
    assigned_to: null,
    assignee_email: null,
    created_at: "2026-12-25T10:00:00.000Z",
    updated_at: "2026-12-25T10:00:00.000Z",
    revision: "1",
    alerts: [
      {
        alert_id: "44444444-4444-4444-8444-444444444444",
        title: "Office spawned a script host",
        severity_id: 4,
        status: "new",
        rule_id: "rule.office_spawns_script_host",
        cg_mitre: null,
        event_time: "2026-12-25T10:00:00.000Z",
        final_score: 0.9,
        revision: "1",
      },
    ],
  };

  function reads(role: string, agent: Answer) {
    answerByPath(fetchMock, {
      "/v1/auth/session": session(role),
      [`/v1/incidents/${INCIDENT}`]: [200, incident],
      [`/v1/incidents/${INCIDENT}/events`]: [
        200,
        { incident_id: INCIDENT, events: [], missing_cited_events: 0 },
      ],
      [`/v1/incidents/${INCIDENT}/playbook-executions`]: [
        200,
        { incident_id: INCIDENT, executions: [] },
      ],
      "/v1/users/assignable": listed([]),
      "/v1/events/timeline": listed([]),
      [`/v1/agents/${HOST}`]: agent,
    });
  }
  const page = async (tab?: string) =>
    render(
      await IncidentDetailPage({
        params: Promise.resolve({ id: INCIDENT }),
        searchParams: Promise.resolve(tab === undefined ? {} : { tab }),
      }),
    );
  const agentReads = () => readUrls(fetchMock).filter((u) => u.pathname.startsWith("/v1/agents"));

  test.each([
    ["admin", undefined],
    ["analyst", undefined],
    ["admin", "timeline"],
    ["analyst", "timeline"],
  ])("an %s sees the host's state and the link to its page (tab %s)", async (role, tab) => {
    reads(role, [200, agentOf({ response: { isolation: "isolated" } })]);
    await page(tab);
    const host = within(screen.getByRole("region", { name: "Host" }));
    expect(host.getByRole("link", { name: "WS-FIN-014" })).toHaveAttribute(
      "href",
      `/agents/${HOST}`,
    );
    expect(host.getByTestId("isolation")).toHaveTextContent("Isolated");
    expect(host.getByTestId("takes-orders")).toHaveTextContent("Takes orders");
    expect(agentReads()).toHaveLength(1);
    sessionAlone();
  });

  test.each([undefined, "timeline"])(
    "a viewer sees neither, and neither is asked for (tab %s)",
    async (tab) => {
      reads("viewer", [200, agentOf({ response: { isolation: "isolated" } })]);
      await page(tab);
      expect(screen.queryByRole("region", { name: "Host" })).toBeNull();
      expect(screen.queryByText("WS-FIN-014")).toBeNull();
      for (const a of screen.getAllByRole("link")) {
        expect(a.getAttribute("href")).not.toMatch(/^[/]agents/);
      }
      expect(agentReads()).toEqual([]);
    },
  );

  test.each([undefined, "timeline"])(
    "a host the api could not answer is said, the incident shown (tab %s)",
    async (tab) => {
      for (const answer of [
        [503, { error: "unavailable" }],
        [404, { error: "not_found" }],
      ] as const) {
        reads("analyst", [...answer]);
        await page(tab);
        const host = screen.getByRole("region", { name: "Host" });
        expect(host).toHaveTextContent("could not be read");
        expect(screen.getAllByText("Office spawned a script host").length).toBeGreaterThan(0);
        cleanup();
      }
      reads("analyst", [401, { error: "unauthorized" }]);
      await expect(page(tab)).rejects.toThrow("redirect /login");
    },
  );
});
