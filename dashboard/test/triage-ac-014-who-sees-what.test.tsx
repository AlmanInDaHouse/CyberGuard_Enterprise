import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import AiPage from "../app/ai/page";
import AlertPage from "../app/alerts/[id]/page";
import IncidentDetailPage from "../app/incidents/[id]/page";
import { navEntries } from "../src/components/app-nav";
import { EventExplorer } from "../src/components/event-explorer";
import type { AiState } from "../src/lib/api/ai";
import {
  AGENT,
  ALERT,
  INCIDENT,
  OTHER_AGENT,
  READY,
  aiOf,
  aiOff,
  alertOf,
  eventId,
  eventOf,
  notRated,
  posted,
  rated,
  session,
} from "./helpers/ai";
import { type Answer, answerByPath, readUrls } from "./helpers/api-routes";

// triage_ac_014, its part in the dashboard (SPEC-039 §Operational §10 and §11): every role sees the
// mark on an alert, on an incident's events and timeline and in the explorer; the page *AI*, its
// counts and the copy are an analyst's and an admin's. The page and the admin's form name the
// evaluation's date, model and figures, and say when the model in use is another. The copy shows the
// two texts as text, and whose event the names are from when it is another.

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

const ANOTHER = "This model is not the one that was evaluated";
const REQUEST = "77777777-7777-4777-8777-777777777777";
const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

beforeEach(() => {
  fetchMock.mockReset();
  router.push.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  jar.header = "__Host-cgsess=tok-014; __Host-cgcsrf=csrf-014";
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const incidentReads = (role: string): Record<string, Answer> => ({
  "/v1/auth/session": session(role),
  [`/v1/incidents/${INCIDENT}`]: [
    200,
    {
      incident_id: INCIDENT,
      agent_id: AGENT,
      status: "open",
      title: "Scheduled task created by a script",
      severity_id: 4,
      cg_mitre: null,
      window_start: "2026-12-26T10:00:00.000Z",
      assigned_to: null,
      assignee_email: null,
      created_at: "2026-12-26T10:00:00.000Z",
      updated_at: "2026-12-26T10:00:00.000Z",
      revision: "1780000000000001",
      alerts: [alertOf([1])],
    },
  ],
  [`/v1/incidents/${INCIDENT}/events`]: [
    200,
    {
      incident_id: INCIDENT,
      events: [eventOf(1, { event_time: "2026-12-26T10:00:01.000Z" })],
      missing_cited_events: 0,
    },
  ],
  [`/v1/incidents/${INCIDENT}/playbook-executions`]: [
    200,
    { incident_id: INCIDENT, executions: [] },
  ],
  "/v1/users/assignable": [200, { items: [], next_cursor: null }],
  "/v1/events/timeline": [200, { items: [eventOf(1), eventOf(2)], next_cursor: null }],
});

describe("triage_ac_014 — the mark, every role's", () => {
  const marks: Answer = [200, { marks: [rated(1, "medium", 0.5), notRated(2, "unavailable")] }];

  async function shows(where: string, role: string) {
    const incident = (tab?: string) =>
      IncidentDetailPage({
        params: Promise.resolve({ id: INCIDENT }),
        searchParams: Promise.resolve(tab === undefined ? {} : { tab }),
      });
    if (where === "an alert's page") {
      answerByPath(fetchMock, {
        "/v1/auth/session": session(role),
        [`/v1/alerts/${ALERT}`]: [200, alertOf([1])],
        "/api/ai/marks": marks,
      });
      render(await AlertPage({ params: Promise.resolve({ id: ALERT }) }));
      return;
    }
    if (where === "the explorer") {
      answerByPath(fetchMock, {
        "/api/events/search": [200, { items: [eventOf(1), eventOf(2)], next_cursor: null }],
        "/api/ai/marks": marks,
      });
      render(<EventExplorer userRole={role} />);
      fireEvent.click(screen.getByRole("button", { name: "Search" }));
      return;
    }
    answerByPath(fetchMock, { ...incidentReads(role), "/api/ai/marks": marks });
    render(await incident(where === "an incident's timeline" ? "timeline" : undefined));
  }

  test.each(
    ["an alert's page", "an incident's events", "an incident's timeline", "the explorer"].flatMap(
      (where) => ["viewer", "analyst", "admin"].map((role) => [where, role] as const),
    ),
  )(
    "triage_ac_014 (the mark): %s shows it to a %s, and its copy to no viewer",
    async (where, role) => {
      await shows(where, role);
      const label = await screen.findByText("AI: medium");
      const mark = label.closest("[data-testid=ai-mark]") as HTMLElement;
      expect(mark).toHaveTextContent("Generated by AI");
      expect(mark).toHaveTextContent("0.50");
      expect(mark).toHaveTextContent("Does it make a program start again by itself?");
      expect(mark).toHaveTextContent("clef-flash-1");
      expect(mark).toHaveTextContent("2026-12-26T10:00:40.000Z");
      const copies = screen.queryAllByRole("button", { name: /what was sent/i });
      expect(copies).toHaveLength(role === "viewer" ? 0 : 1);
    },
  );
});

describe("triage_ac_014 — the page AI", () => {
  const ai = (role: string, state: AiState) => {
    answerByPath(fetchMock, {
      "/v1/auth/session": session(role),
      "/v1/ai": [200, role === "admin" ? state : { ...state, admin: null }],
    });
    return AiPage();
  };

  test("triage_ac_014 (the menu): the entry is an analyst's and an admin's", () => {
    const has = (role: string) =>
      navEntries(role).some((e) => e.href === "/ai" && e.label === "AI");
    expect([has("viewer"), has("analyst"), has("admin")]).toEqual([false, true, true]);
  });

  test("triage_ac_014 (a viewer): the page is not found and reads nothing of the AI", async () => {
    await expect(ai("viewer", aiOf())).rejects.toThrow("not found");
    expect(readUrls(fetchMock).map((u) => u.pathname)).toEqual(["/v1/auth/session"]);
  });

  test.each(["analyst", "admin"])(
    "triage_ac_014 (the evaluation): an %s reads its date, its model and its figures",
    async (role) => {
      render(await ai(role, aiOf()));
      const evaluation = screen.getByRole("region", { name: "Evaluation" });
      expect(evaluation).toHaveTextContent("2027-01-15");
      expect(evaluation).toHaveTextContent("clef-flash-1");
      // Each figure with the whole it is of, and beside it what was not sent.
      expect(evaluation).toHaveTextContent(
        /attacks.*medium or high.*38 of 40 \(95%\).*counted as missed: 1\./i,
      );
      expect(evaluation).toHaveTextContent(/ordinary hours.*high.*4 of 1,200 \(0\.3%\)/i);
      expect(evaluation).toHaveTextContent(/30 of 1,200 \(2\.5%\).*besides these: 25\./i);
      expect(evaluation).toHaveTextContent(/deceive.*1 of 38 \(2\.6%\).*with that text: 0\./i);
      expect(document.body).not.toHaveTextContent(ANOTHER);
      const adminParts = ["Spending", "Price"].map((name) =>
        screen.queryByRole("region", { name }),
      );
      expect(adminParts.every((p) => (p !== null) === (role === "admin"))).toBe(true);
      expect(screen.queryByRole("button", { name: "Turn the triage off" }) !== null).toBe(
        role === "admin",
      );
    },
  );

  test("triage_ac_014 (the form): it names the evaluation, and says when the model in use is another", async () => {
    render(await ai("admin", aiOff()));
    const form = () => screen.getByRole("form", { name: "Turn the triage on" });
    expect(form()).toHaveTextContent("2027-01-15");
    expect(form()).toHaveTextContent("clef-flash-1");
    expect(form()).toHaveTextContent("38 of 40 (95%)");
    expect(document.body).not.toHaveTextContent(ANOTHER);
    cleanup();

    render(await ai("admin", aiOff({ model_is_the_evaluated: false })));
    expect(form()).toHaveTextContent(ANOTHER);
    expect(screen.getByRole("region", { name: "Evaluation" })).toHaveTextContent(ANOTHER);
    cleanup();

    render(await ai("analyst", aiOf({ model_is_the_evaluated: false })));
    expect(screen.getByRole("region", { name: "Evaluation" })).toHaveTextContent(ANOTHER);
  });
});

describe("triage_ac_014 — the copy", () => {
  const ready = READY;
  const READ_AT = "2026-12-26T11:00:40.000Z";
  // The day alone is another: what waits, waits in real time.
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"], now: new Date(READ_AT) });
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  /** Open the copy of the first event of a search, the api answering each read in turn. */
  async function open(ask: Answer, ...copies: Answer[]) {
    answerByPath(fetchMock, {
      "/api/events/search": [200, { items: [eventOf(1)], next_cursor: null }],
      "/api/ai/marks": [200, { marks: [rated(1, "high", 0.9)] }],
      "/api/ai/copies": ask,
      ...(copies.length > 0 ? { [`/api/ai/copies/${REQUEST}`]: copies } : {}),
    });
    render(<EventExplorer userRole="analyst" />);
    fireEvent.click(screen.getByRole("button", { name: "Search" }));
    fireEvent.click(await screen.findByRole("button", { name: /what was sent/i }));
  }
  const accepted: Answer = [202, { request_id: REQUEST }];

  test("triage_ac_014 (the copy): it asks, waits, and shows both texts, the recipient, the model, the date and the end", async () => {
    await open(accepted, [200, { state: "waiting" }], [200, ready]);
    expect(await screen.findByRole("status")).toHaveTextContent(/wait/i);
    const copy = await screen.findByTestId("ai-copy", undefined, { timeout: 5000 });
    expect(posted(fetchMock, "/api/ai/copies")).toEqual([
      { agent_id: AGENT, event_id: eventId(1) },
    ]);
    expect(within(copy).getByLabelText("The text that was sent").textContent).toBe(ready.text);
    expect(within(copy).getByLabelText("The same text with the names back").textContent).toBe(
      ready.named_text,
    );
    expect(copy).toHaveTextContent("https://clef.endpoints.kepler.ai.cloud.ovh.net/v1/rate");
    expect(copy).toHaveTextContent("clef-flash-1");
    expect(copy).toHaveTextContent("2026-12-26T10:00:39.000Z");
    expect(copy).toHaveTextContent("2026-12-26T12:00:00.000Z");
    expect(copy).not.toHaveTextContent(/another event/);
    // Read once ready, and no more: each read is a row of the audit log.
    const read = () =>
      fetchMock.mock.calls.filter(([u]) => String(u) === `/api/ai/copies/${REQUEST}`).length;
    expect(read()).toBe(2);
    await new Promise((r) => setTimeout(r, 1200));
    expect(read()).toBe(2);
  });

  test("triage_ac_014 (another event's names): the copy says whose they are, with the computer and the time", async () => {
    await open(accepted, [
      200,
      {
        ...ready,
        same_event: false,
        event: {
          agent_id: OTHER_AGENT,
          event_id: eventId(9),
          computer: "WS-HR-002",
          time: "2026-12-20T08:30:00.000Z",
        },
      },
    ]);
    const copy = await screen.findByTestId("ai-copy", undefined, { timeout: 5000 });
    expect(copy).toHaveTextContent(/another event/);
    expect(copy).toHaveTextContent("WS-HR-002");
    expect(copy).toHaveTextContent("2026-12-20T08:30:00.000Z");
  });

  test("triage_ac_014 (a name with markup): it is shown as text, with no link, image or markup", async () => {
    const named = [
      "computer: <b>WS</b><img src=x alt=y>",
      '<a href="https://example.test/">open</a> [link](https://example.test/)',
      "https://example.test/ <script>window.ran = 1</script>",
    ].join("\n");
    await open(accepted, [
      200,
      {
        ...ready,
        named_text: named,
        same_event: false,
        event: { ...ready.event, computer: "<i>WS</i>" },
      },
    ]);
    const copy = await screen.findByTestId("ai-copy", undefined, { timeout: 5000 });
    expect(within(copy).getByLabelText("The same text with the names back").textContent).toBe(
      named,
    );
    expect(copy).toHaveTextContent("<i>WS</i>");
    expect(copy.querySelector("a, img, b, i, script")).toBeNull();
    expect((window as { ran?: number }).ran).toBeUndefined();
  });

  test.each<[string, Answer, Answer[], RegExp]>([
    ["the 31st of an hour", accepted, [[200, { state: "refused", reason: "too_many" }]], /30/],
    ["no text", accepted, [[200, { state: "refused", reason: "no_text" }]], /no text/i],
    ["gone", accepted, [[404, { error: "not_found" }]], /gone/i],
    ["the AI's part does not answer", [503, { error: "ai_unavailable" }], [], /does not answer/i],
    ["a role that may not", [403, { error: "forbidden" }], [], /refused/i],
  ])("triage_ac_014 (refused): %s is said in words", async (_name, ask, copies, words) => {
    await open(ask, ...copies);
    expect(await screen.findByRole("alert", undefined, { timeout: 5000 })).toHaveTextContent(words);
    expect(screen.queryByTestId("ai-copy")).toBeNull();
  });

  test("triage_ac_014 (nothing left): an event whose text was never sent offers no copy", async () => {
    answerByPath(fetchMock, {
      "/api/events/search": [200, { items: [eventOf(1)], next_cursor: null }],
      "/api/ai/marks": [200, { marks: [notRated(1, "cut")] }],
    });
    render(<EventExplorer userRole="analyst" />);
    fireEvent.click(screen.getByRole("button", { name: "Search" }));
    await screen.findByText("AI: not rated");
    expect(screen.queryByRole("button", { name: /what was sent/i })).toBeNull();
  });

  test.each([
    ["right", 0],
    ["two hours ahead", 2],
    ["two hours behind", -2],
  ])(
    "triage_ac_014 (its hour): with the browser's clock %s, both texts leave the page at the copy's end, and the page says so",
    async (_name, hours) => {
      const browser = (server: string) => new Date(Date.parse(server) + hours * 3_600_000);
      vi.setSystemTime(browser(READ_AT));
      await open(accepted);
      const answers = fetchMock.getMockImplementation() as typeof fetchMock;
      fetchMock.mockImplementation(async (url: URL | string, init?: RequestInit) => {
        if (String(url) !== `/api/ai/copies/${REQUEST}`) return answers(url, init);
        const headers = { date: new Date(READ_AT).toUTCString() };
        return new Response(JSON.stringify(ready), { status: 200, headers });
      });
      await screen.findByTestId("ai-copy", undefined, { timeout: 5000 });
      vi.setSystemTime(browser("2026-12-26T11:59:59.000Z"));
      await new Promise((r) => setTimeout(r, 1200));
      expect(screen.getByTestId("ai-copy")).toHaveTextContent("timesheets.exe");

      vi.setSystemTime(browser(ready.kept_until));
      expect(await screen.findByRole("alert", undefined, { timeout: 5000 })).toHaveTextContent(
        /This copy is gone/,
      );
      expect(screen.queryByTestId("ai-copy")).toBeNull();
      expect(document.body.textContent).not.toContain("timesheets.exe");
      expect(document.body.textContent).not.toContain("WS-FIN-014");
    },
  );

  test("triage_ac_014 (closed): the copy leaves the page when it is closed", async () => {
    await open(accepted, [200, ready]);
    await screen.findByTestId("ai-copy", undefined, { timeout: 5000 });
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    await waitFor(() => expect(screen.queryByTestId("ai-copy")).toBeNull());
    expect(document.body.textContent).not.toContain("timesheets.exe");
  });
});
