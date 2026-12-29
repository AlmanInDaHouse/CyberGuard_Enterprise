import "@testing-library/jest-dom/vitest";
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import type { ReactElement } from "react";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import AlertPage from "../app/alerts/[id]/page";
import IncidentDetailPage from "../app/incidents/[id]/page";
import { EventExplorer } from "../src/components/event-explorer";
import { ALERT, INCIDENT, OTHER_AGENT, eventId, eventOf } from "./helpers/ai";
import { type Answer, answerByPath } from "./helpers/api-routes";
import {
  ALERT_LINES,
  EVENT_TIME,
  INCIDENT_LINES,
  NOTHING_TO_SHOW,
  NOT_STARTS,
  RULE,
  alertReads,
  eventLine,
  incidentReads,
  lineOf,
  linesAsked,
  listOf,
} from "./helpers/command-lines";

// cmdview_ac_010 (SPEC-041 §Operational §6): a viewer has no button on any page. For an analyst or an
// admin, opening a page asks for no line, one click asks once, and a change of status asks no more.
// The alert of a rule of another class and that of a built-in rule have no button. *Hide* takes the
// text out of the document.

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

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

beforeEach(() => {
  fetchMock.mockReset();
  router.push.mockReset();
  router.refresh.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  jar.header = "__Host-cgsess=tok-line; __Host-cgcsrf=csrf-line";
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const TEXT = "tool.exe --first marked-word";
const buttons = (name: RegExp = /command lines?/i) => screen.queryAllByRole("button", { name });
const settled = () => act(() => new Promise((r) => setTimeout(r, 30)));

const alertPage = () => AlertPage({ params: Promise.resolve({ id: ALERT }) });
const incidentPage = (tab?: string) =>
  IncidentDetailPage({
    params: Promise.resolve({ id: INCIDENT }),
    searchParams: Promise.resolve(tab === undefined ? {} : { tab }),
  });

type Where = "an alert" | "an incident's events" | "an incident's timeline" | "the explorer";
const PAGES: Where[] = [
  "an alert",
  "an incident's events",
  "an incident's timeline",
  "the explorer",
];
/** What each page's button asks for. */
const ASKED: Record<Where, string> = {
  "an alert": ALERT_LINES,
  "an incident's events": INCIDENT_LINES,
  "an incident's timeline": eventLine(1),
  "the explorer": eventLine(1),
};

/** Open a page with one process start among other events, and give its element. */
async function open(where: Where, role: string): Promise<ReactElement> {
  const events = [eventOf(1), ...NOT_STARTS];
  const lines: Record<string, Answer> = {
    [ALERT_LINES]: listOf([lineOf(1, TEXT)]),
    [INCIDENT_LINES]: listOf([lineOf(1, TEXT)]),
    [eventLine(1)]: [200, lineOf(1, TEXT)],
  };
  if (where === "an alert") {
    answerByPath(fetchMock, { ...alertReads(role, [1]), ...lines });
    return alertPage();
  }
  if (where === "the explorer") {
    answerByPath(fetchMock, {
      "/api/events/search": [200, { items: events, next_cursor: null }],
      "/api/ai/marks": [200, { marks: [] }],
      ...lines,
    });
    return <EventExplorer userRole={role} />;
  }
  answerByPath(fetchMock, { ...incidentReads(role, events), ...lines });
  return incidentPage(where === "an incident's timeline" ? "timeline" : undefined);
}

async function show(where: Where, role: string) {
  const page = render(await open(where, role));
  if (where === "the explorer") {
    fireEvent.click(screen.getByRole("button", { name: "Search" }));
    await screen.findAllByTestId("explorer-row");
  }
  await settled();
  return page;
}

describe("cmdview_ac_010 — who is offered it", () => {
  test.each(PAGES)("cmdview_ac_010: a viewer has no button on %s, and none asks", async (where) => {
    await show(where, "viewer");
    expect(screen.getAllByText(/program|rule names/i).length).toBeGreaterThan(0);
    expect(buttons()).toHaveLength(0);
    expect(document.body).not.toHaveTextContent(/command line/i);
    expect(linesAsked(fetchMock)).toEqual([]);
  });

  test.each(PAGES.flatMap((where) => ["analyst", "admin"].map((role) => [where, role] as const)))(
    "cmdview_ac_010: %s asks for no line when an %s opens it, and once for a click",
    async (where, role) => {
      await show(where, role);
      expect(linesAsked(fetchMock)).toEqual([]);
      expect(document.body).not.toHaveTextContent("marked-word");
      const [button, ...more] = buttons(/^Show command line/);
      expect(more).toHaveLength(0);
      fireEvent.click(button as HTMLElement);
      expect(await screen.findByText(TEXT)).toBeInTheDocument();
      await settled();
      const asked = linesAsked(fetchMock);
      expect(asked).toHaveLength(1);
      expect(asked[0]?.split("?")[0]).toBe(ASKED[where]);
    },
  );

  test.each(PAGES)("cmdview_ac_010: Hide takes the text out of %s", async (where) => {
    await show(where, "analyst");
    fireEvent.click(buttons(/^Show command line/)[0] as HTMLElement);
    await screen.findByText(TEXT);
    fireEvent.click(buttons(/^Hide command line/)[0] as HTMLElement);
    expect(document.documentElement.outerHTML).not.toContain("marked-word");
    await settled();
    expect(document.documentElement.outerHTML).not.toContain("marked-word");
    expect(linesAsked(fetchMock)).toHaveLength(1);
    // Each look is a request of its own: the page kept nothing.
    fireEvent.click(buttons(/^Show command line/)[0] as HTMLElement);
    await screen.findByText(TEXT);
    expect(linesAsked(fetchMock)).toHaveLength(2);
  });

  test("cmdview_ac_010: a second click while the first is answered asks no more", async () => {
    await show("an alert", "analyst");
    const button = buttons(/^Show command lines/)[0] as HTMLElement;
    fireEvent.click(button);
    fireEvent.click(button);
    await screen.findByText(TEXT);
    expect(linesAsked(fetchMock)).toHaveLength(1);
  });
});

describe("cmdview_ac_010 — a change of status", () => {
  test.each([
    ["an alert", /^Change alert status/, `/api/alerts/${ALERT}/status`],
    ["an incident's events", /^Change status/, `/api/incidents/${INCIDENT}/status`],
  ] as const)(
    "cmdview_ac_010: on %s it asks for no line, before one is shown and after",
    async (where, name, path) => {
      const page = await show(where, "analyst");
      const change = async () => {
        const answers = fetchMock.getMockImplementation() as typeof fetch;
        fetchMock.mockImplementation(async (url, init) =>
          String(url) === path ? Response.json({ ok: true }) : answers(url, init),
        );
        fireEvent.click(screen.getAllByRole("button", { name })[0] as HTMLElement);
        await vi.waitFor(() => expect(router.refresh).toHaveBeenCalled());
        router.refresh.mockReset();
        // What Next does then: the page's server reads again, and the page keeps its state.
        page.rerender(where === "an alert" ? await alertPage() : await incidentPage());
        await settled();
      };
      await change();
      expect(linesAsked(fetchMock)).toEqual([]);
      fireEvent.click(buttons(/^Show command lines/)[0] as HTMLElement);
      await screen.findByText(TEXT);
      await change();
      expect(linesAsked(fetchMock)).toHaveLength(1);
      expect(screen.getByText(TEXT)).toBeInTheDocument();
    },
  );
});

describe("cmdview_ac_010 — an alert's rule", () => {
  const offered = async (ruleId: string | null, rule?: Answer) => {
    answerByPath(fetchMock, alertReads("analyst", [1], ruleId, rule));
    render(await alertPage());
    await settled();
    expect(linesAsked(fetchMock)).toEqual([]);
    return buttons().length;
  };

  test.each([
    ["a connection's", 4001],
    ["a logon's", 3002],
  ])("cmdview_ac_010: the alert of %s rule has no button", async (_name, class_uid) => {
    expect(await offered(RULE.rule_id, [200, { ...RULE, class_uid }])).toBe(0);
  });

  test("cmdview_ac_010: the alert of a built-in rule has no button", async () => {
    expect(await offered("cg.agent_silent")).toBe(0);
  });

  test.each<[string, string | null, Answer | undefined]>([
    ["is a process's", RULE.rule_id, [200, RULE]],
    ["could not be read", RULE.rule_id, [503, { error: "unavailable" }]],
    ["is no longer in the catalog", RULE.rule_id, [404, { error: "not_found" }]],
    ["is not named", null, undefined],
  ])("cmdview_ac_010: the alert whose rule %s has the button", async (_name, ruleId, rule) => {
    expect(await offered(ruleId, rule)).toBe(1);
  });
});

describe("cmdview_ac_010 — what is asked", () => {
  test("cmdview_ac_010: in the explorer each process start has its button, and no other row", async () => {
    answerByPath(fetchMock, {
      "/api/events/search": [
        200,
        { items: [eventOf(1), ...NOT_STARTS, eventOf(2)], next_cursor: null },
      ],
      "/api/ai/marks": [200, { marks: [] }],
      [eventLine(2)]: [200, lineOf(2, TEXT)],
    });
    render(<EventExplorer userRole="analyst" />);
    fireEvent.click(screen.getByRole("button", { name: "Search" }));
    const rows = await screen.findAllByTestId("explorer-row");
    const of = (row: HTMLElement) =>
      within(row).queryAllByRole("button", { name: /command line/i }).length;
    expect(rows.map(of)).toEqual([1, 0, 0, 0, 1]);

    fireEvent.click(
      screen.getByRole("button", { name: "Show command line of program-2.exe, PID 4102" }),
    );
    await screen.findByText(TEXT);
    expect(rows[4]).toHaveTextContent(TEXT);
    expect(rows[0]).not.toHaveTextContent(TEXT);
    // The agent and the time of the row besides its id, as the api takes them, and nothing else.
    const asked = new URL(linesAsked(fetchMock)[0] as string, "https://soc.example");
    expect(asked.pathname).toBe(eventLine(2));
    expect([...asked.searchParams]).toEqual([
      ["agent_id", eventOf(2).agent_id],
      ["event_time", EVENT_TIME],
    ]);
  });

  test("cmdview_ac_010: an incident's lines stand each in the row of its event", async () => {
    const other = { ...eventOf(1), agent_id: OTHER_AGENT, process_name: "another.exe" };
    answerByPath(fetchMock, {
      ...incidentReads("analyst", [eventOf(1), other, ...NOT_STARTS, eventOf(2)]),
      [INCIDENT_LINES]: listOf([lineOf(1, "first.exe --a"), lineOf(2, "second.exe --b")]),
    });
    render(await incidentPage());
    expect(buttons()).toHaveLength(1);
    fireEvent.click(buttons()[0] as HTMLElement);
    await screen.findByText("first.exe --a");
    const rows = screen.getAllByTestId("event-row");
    expect(rows[0]).toHaveTextContent("first.exe --a");
    // Another agent's event with a cited id: its line is not the incident's agent's.
    expect(rows[1]).toHaveTextContent(NOTHING_TO_SHOW);
    expect(rows[1]).not.toHaveTextContent("first.exe --a");
    for (const row of rows.slice(2, 5)) expect(row).not.toHaveTextContent(NOTHING_TO_SHOW);
    expect(rows[5]).toHaveTextContent("second.exe --b");
  });

  test("cmdview_ac_010: an incident with no process start has no button", async () => {
    answerByPath(fetchMock, incidentReads("analyst", NOT_STARTS));
    render(await incidentPage());
    expect(screen.getAllByTestId("event-row")).toHaveLength(NOT_STARTS.length);
    expect(buttons()).toHaveLength(0);
  });

  test("cmdview_ac_010: an event that came after the lines were read is not said to have none", async () => {
    const reads = incidentReads("analyst", [eventOf(1)]);
    answerByPath(fetchMock, { ...reads, [INCIDENT_LINES]: listOf([lineOf(1, TEXT)]) });
    const page = render(await incidentPage());
    fireEvent.click(buttons()[0] as HTMLElement);
    await screen.findByText(TEXT);
    answerByPath(fetchMock, incidentReads("analyst", [eventOf(1), eventOf(2)]));
    page.rerender(await incidentPage());
    const row = screen.getAllByTestId("event-row")[1];
    expect(row).toHaveTextContent(eventOf(2).process_name as string);
    expect(row).not.toHaveTextContent(NOTHING_TO_SHOW);
    expect(row).toHaveTextContent(/after the command lines were read/i);
    expect(eventId(2)).not.toBe(eventId(1));
  });

  test("cmdview_ac_010: a page read again for a viewer, the role taken away, shows no line", async () => {
    const page = await show("an alert", "analyst");
    fireEvent.click(buttons()[0] as HTMLElement);
    await screen.findByText(TEXT);
    answerByPath(fetchMock, alertReads("viewer", [1]));
    page.rerender(await alertPage());
    expect(buttons()).toHaveLength(0);
    expect(document.documentElement.outerHTML).not.toContain("marked-word");

    // The role given back: the page kept nothing, so a look is a press, a request and an audit row.
    answerByPath(fetchMock, {
      ...alertReads("analyst", [1]),
      [ALERT_LINES]: listOf([lineOf(1, TEXT)]),
    });
    page.rerender(await alertPage());
    await settled();
    expect(document.documentElement.outerHTML).not.toContain("marked-word");
    expect(linesAsked(fetchMock)).toHaveLength(1);
    fireEvent.click(buttons(/^Show command lines/)[0] as HTMLElement);
    await screen.findByText(TEXT);
    expect(linesAsked(fetchMock)).toHaveLength(2);
  });

  test("cmdview_ac_010: an answer that comes once the role is taken away is dropped", async () => {
    let answer: (res: Response) => void = () => undefined;
    const page = await show("an alert", "analyst");
    const api = fetchMock.getMockImplementation() as typeof fetch;
    fetchMock.mockImplementation(async (url, init) =>
      String(url) === ALERT_LINES
        ? new Promise<Response>((r) => {
            answer = r;
          })
        : api(url, init),
    );
    fireEvent.click(buttons()[0] as HTMLElement);
    await settled();
    answerByPath(fetchMock, alertReads("viewer", [1]));
    page.rerender(await alertPage());
    answer(Response.json({ items: [lineOf(1, TEXT)], more: false }));
    await settled();
    expect(document.documentElement.outerHTML).not.toContain("marked-word");
    answerByPath(fetchMock, alertReads("analyst", [1]));
    page.rerender(await alertPage());
    await settled();
    expect(document.documentElement.outerHTML).not.toContain("marked-word");
    expect(buttons(/^Show command lines/)).toHaveLength(1);
  });

  test("cmdview_ac_010: without a session the page goes to the login", async () => {
    answerByPath(fetchMock, {
      ...alertReads("analyst", [1]),
      [ALERT_LINES]: [401, { error: "unauthorized" }],
    });
    render(await alertPage());
    fireEvent.click(buttons()[0] as HTMLElement);
    await vi.waitFor(() => expect(router.push).toHaveBeenCalledWith("/login"));
  });
});
