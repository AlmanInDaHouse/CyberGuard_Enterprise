import "@testing-library/jest-dom/vitest";
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import AlertPage from "../app/alerts/[id]/page";
import IncidentDetailPage from "../app/incidents/[id]/page";
import { EventExplorer } from "../src/components/event-explorer";
import type { CommandLine } from "../src/lib/api/command-lines";
import { HOSTILE_LINES, type HostileLine, TYPED_MARK } from "./fixtures/hostile-lines";
import { ALERT, INCIDENT, eventId, eventOf } from "./helpers/ai";
import { type Answer, answerByPath } from "./helpers/api-routes";
import {
  ALERT_LINES,
  INCIDENT_LINES,
  NOTHING_TO_SHOW,
  NOT_STARTS,
  alertReads,
  eventLine,
  incidentReads,
  lineOf,
  listOf,
} from "./helpers/command-lines";

// cmdview_ac_011 (SPEC-041 §Operational §6): the text of a line is shown as text. From a file of
// hostile lines, the page gains no element or link of their making, each character of categories C
// and Z but the space, each that is ignored by default and the blank Braille pattern show as their
// code in a mark of their own, the text is whole, and the clipboard receives a text equal to the api's. A typed mark is not announced as something hidden. Each state,
// `more` and an incident's note on the evidence have their words.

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
const writeText = vi.fn(async (_text: string) => undefined);

beforeEach(() => {
  fetchMock.mockReset();
  writeText.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
  jar.header = "__Host-cgsess=tok-line; __Host-cgcsrf=csrf-line";
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const HIDDEN = /something in this line was hidden/i;
const CUT = /its end may be missing/i;
const CONSOLE = /whoever started the program wrote this.*do not paste it in a console/i;
const EVIDENCE = /in neither the forensic export nor the report/i;

const showButton = () => screen.findByRole("button", { name: /^Show command line/ });

/** The explorer with event 1 alone, whose line was asked for; `answer` is the api's. */
async function explorer(answer: Answer) {
  answerByPath(fetchMock, {
    "/api/events/search": [200, { items: [eventOf(1)], next_cursor: null }],
    "/api/ai/marks": [200, { marks: [] }],
    [eventLine(1)]: answer,
  });
  render(<EventExplorer userRole="analyst" />);
  fireEvent.click(screen.getByRole("button", { name: "Search" }));
  fireEvent.click(await showButton());
}
async function lineShown(line: CommandLine): Promise<HTMLElement> {
  await explorer([200, line]);
  return screen.findByTestId("command-line");
}

/** The elements that a line is made of, by what the page puts there itself. */
function check(view: HTMLElement, { line, shown, codes }: HostileLine) {
  const text = within(view).getByRole("figure", { name: "Command line" });
  // Whole, in the order of its characters, with each code where its character was.
  expect(text.textContent).toBe(shown);
  const marks = within(text).queryAllByTestId("character-code");
  expect(marks.map((m) => m.textContent)).toEqual(codes);
  // Nothing in it but the page's own frame and those marks.
  const own = [...text.querySelectorAll("*")].filter((e) => !marks.includes(e as HTMLElement));
  expect(own.map((e) => e.tagName)).toEqual(["PRE", "BDO"]);
  expect(text.querySelector("bdo")).toHaveAttribute("dir", "ltr");
  expect(view.querySelector("a, img, script, b, svg, iframe, object, form")).toBeNull();
  // No attribute carries it: neither a class nor a title.
  for (const e of [view, ...view.querySelectorAll("*")]) {
    for (const { name, value } of e.attributes) {
      expect(value.includes(line), `${e.tagName} ${name}`).toBe(false);
    }
  }
}

describe("cmdview_ac_011 — a hostile line", () => {
  test("cmdview_ac_011: the file holds each kind of line that the criterion names", () => {
    expect(HOSTILE_LINES.map((l) => l.name)).toEqual(
      expect.arrayContaining([
        "markup",
        "an address",
        "bidirectional characters",
        "control characters",
        "invisible characters",
        "invisible characters of other categories",
        "the blank Braille pattern",
        "1024 units with no blank",
      ]),
    );
    const long = HOSTILE_LINES.find((l) => l.name === "1024 units with no blank");
    expect(long?.line).toHaveLength(1024);
    expect(long?.line).not.toMatch(/\s/);
  });

  test.each(HOSTILE_LINES.map((l) => [l.name, l] as const))(
    "cmdview_ac_011: %s is shown as text, whole, and copied as it came",
    async (_name, hostile) => {
      const view = await lineShown(lineOf(1, hostile.line));
      check(view, hostile);
      fireEvent.click(within(view).getByRole("button", { name: "Copy" }));
      await within(view).findByText("Copied.");
      expect(writeText).toHaveBeenCalledTimes(1);
      expect(writeText.mock.calls[0]?.[0] === hostile.line).toBe(true);
      expect((window as { ran?: number }).ran).toBeUndefined();
    },
  );

  test("cmdview_ac_011: on an alert and on an incident every one of them is text too", async () => {
    const events = HOSTILE_LINES.map((_l, i) => i + 1);
    const answer = listOf(HOSTILE_LINES.map((l, i) => lineOf(i + 1, l.line)));
    const links = () => document.querySelectorAll("a, img, script, b, iframe").length;
    const all = async (page: () => Promise<React.ReactElement>) => {
      render(await page());
      const before = links();
      fireEvent.click(await showButton());
      const views = await screen.findAllByTestId("command-line");
      expect(views).toHaveLength(HOSTILE_LINES.length);
      for (const [i, view] of views.entries()) check(view, HOSTILE_LINES[i] as HostileLine);
      expect(links()).toBe(before);
      expect((window as { ran?: number }).ran).toBeUndefined();
      cleanup();
    };
    answerByPath(fetchMock, { ...alertReads("analyst", events), [ALERT_LINES]: answer });
    await all(() => AlertPage({ params: Promise.resolve({ id: ALERT }) }));
    answerByPath(fetchMock, {
      ...incidentReads(
        "analyst",
        events.map((n) => eventOf(n)),
      ),
      [INCIDENT_LINES]: answer,
    });
    await all(() =>
      IncidentDetailPage({
        params: Promise.resolve({ id: INCIDENT }),
        searchParams: Promise.resolve({}),
      }),
    );
  });

  test("cmdview_ac_011: the text wraps and is not cut", async () => {
    const view = await lineShown(lineOf(1, "tool.exe --a"));
    const text = within(view).getByRole("figure", { name: "Command line" });
    const pre = text.querySelector("pre") as HTMLElement;
    expect(pre).toHaveClass("whitespace-pre-wrap", "break-all");
    expect(view.innerHTML).not.toMatch(/truncate|line-clamp|text-ellipsis|max-h-|overflow-hidden/);
    // A browser's translation would write it anew.
    expect(pre).toHaveAttribute("translate", "no");
  });
});

describe("cmdview_ac_011 — Copy", () => {
  test("cmdview_ac_011: beside it the page says who wrote the text and what not to do with it", async () => {
    const view = await lineShown(lineOf(1, "tool.exe --a"));
    expect(within(view).getByRole("button", { name: "Copy" }).parentElement).toHaveTextContent(
      CONSOLE,
    );
    expect(writeText).not.toHaveBeenCalled();
  });

  test.each<[string, unknown]>([
    ["refuses", { writeText: () => Promise.reject(new DOMException("no", "NotAllowedError")) }],
    ["has no clipboard", undefined],
  ])(
    "cmdview_ac_011: when the browser %s, the page says that nothing was copied",
    async (_n, value) => {
      Object.defineProperty(navigator, "clipboard", { value, configurable: true });
      const view = await lineShown(lineOf(1, "tool.exe --a"));
      fireEvent.click(within(view).getByRole("button", { name: "Copy" }));
      expect(await within(view).findByText(/did not let the page copy it/i)).toBeInTheDocument();
      expect(within(view).queryByText("Copied.")).toBeNull();
    },
  );
});

describe("cmdview_ac_011 — the words beside a line", () => {
  test("cmdview_ac_011: a typed mark is not announced as hidden, and the marker true is", async () => {
    const typed = await lineShown(lineOf(1, TYPED_MARK));
    expect(typed).toHaveTextContent(TYPED_MARK);
    expect(typed).not.toHaveTextContent(HIDDEN);
    expect(typed).not.toHaveTextContent(CUT);
    cleanup();
    const hidden = await lineShown(lineOf(1, TYPED_MARK, { redacted: true }));
    expect(hidden).toHaveTextContent(HIDDEN);
    expect(hidden).not.toHaveTextContent(CUT);
    cleanup();
    const cut = await lineShown(lineOf(1, "tool.exe --a", { possibly_truncated: true }));
    expect(cut).toHaveTextContent(CUT);
    expect(cut).not.toHaveTextContent(HIDDEN);
    // Beside the text and not in it.
    const text = within(cut).getByRole("figure", { name: "Command line" });
    expect(text.textContent).toBe("tool.exe --a");
  });

  test.each<[string, Answer, RegExp]>([
    [
      "the agent had no record of it",
      [200, lineOf(1, null, { state: "unknown" })],
      /not known: the agent had no record of it/i,
    ],
    [
      "it was empty, or its days have passed",
      [200, lineOf(1, null, { state: "empty" })],
      /empty when the program started, or its 365 days have passed/i,
    ],
    [
      "no command line, or no longer kept",
      [404, { error: "not_found" }],
      /^No command line, or no longer kept\.$/,
    ],
  ])("cmdview_ac_011: %s, in words and with no Copy", async (_name, answer, words) => {
    await explorer(answer);
    expect(await screen.findByText(words)).toBeInTheDocument();
    expect(screen.queryByTestId("command-line")).toBeNull();
    expect(screen.queryByRole("button", { name: "Copy" })).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.getByRole("button", { name: /^Hide command line/ })).toBeInTheDocument();
  });

  test("cmdview_ac_011: an alert whose events have no line says so once", async () => {
    answerByPath(fetchMock, { ...alertReads("analyst", [1, 2]), [ALERT_LINES]: listOf([]) });
    render(await AlertPage({ params: Promise.resolve({ id: ALERT }) }));
    fireEvent.click(await showButton());
    expect(await screen.findAllByText(NOTHING_TO_SHOW)).toHaveLength(1);
  });

  test("cmdview_ac_011: of an alert's events, the one with no line has its words", async () => {
    answerByPath(fetchMock, {
      ...alertReads("analyst", [1, 2, 3]),
      [ALERT_LINES]: listOf([lineOf(1, "tool.exe --a"), lineOf(3, null, { state: "unknown" })]),
    });
    render(await AlertPage({ params: Promise.resolve({ id: ALERT }) }));
    fireEvent.click(await showButton());
    await screen.findByText("tool.exe --a");
    expect(screen.getAllByText(NOTHING_TO_SHOW)).toHaveLength(1);
    expect(screen.getByText(eventId(2)).parentElement).toHaveTextContent(NOTHING_TO_SHOW);
    expect(screen.getByText(eventId(3)).parentElement).toHaveTextContent(/not known/i);
  });

  test("cmdview_ac_011: the first of more, and an event past them is not said to have none", async () => {
    const events = [eventOf(1), eventOf(2), eventOf(3)];
    answerByPath(fetchMock, {
      ...incidentReads("analyst", events),
      [INCIDENT_LINES]: listOf([lineOf(1, "tool.exe --a"), lineOf(2, "tool.exe --b")], true),
    });
    const page = () =>
      IncidentDetailPage({
        params: Promise.resolve({ id: INCIDENT }),
        searchParams: Promise.resolve({}),
      });
    render(await page());
    fireEvent.click(await showButton());
    expect(
      await screen.findByText(
        "The first 2 are shown, and there are more: read the others one by one in the Timeline tab.",
      ),
    ).toBeVisible();
    const last = screen.getAllByTestId("event-row")[2];
    expect(last).toHaveTextContent(/not among the first/i);
    expect(last).not.toHaveTextContent(NOTHING_TO_SHOW);
    cleanup();

    answerByPath(fetchMock, {
      ...incidentReads("analyst", events),
      [INCIDENT_LINES]: listOf([lineOf(1, "tool.exe --a")]),
    });
    render(await page());
    fireEvent.click(await showButton());
    await screen.findByText("tool.exe --a");
    expect(document.body).not.toHaveTextContent(/there are more/i);
  });

  test("cmdview_ac_011: on an alert, the rest of more are read in the explorer", async () => {
    answerByPath(fetchMock, {
      ...alertReads("analyst", [1, 2]),
      [ALERT_LINES]: listOf([lineOf(1, "tool.exe --a")], true),
    });
    render(await AlertPage({ params: Promise.resolve({ id: ALERT }) }));
    fireEvent.click(await showButton());
    expect(
      await screen.findByText(
        "The first 1 are shown, and there are more: read the others one by one in the explorer, the page Events.",
      ),
    ).toBeVisible();
  });

  test("cmdview_ac_011: an incident says, in both tabs, that lines are in no export and no report", async () => {
    for (const tab of ["overview", "timeline"]) {
      answerByPath(fetchMock, {
        ...incidentReads("analyst", [eventOf(1), ...NOT_STARTS]),
        [INCIDENT_LINES]: listOf([lineOf(1, "tool.exe --a")]),
        [eventLine(1)]: [200, lineOf(1, "tool.exe --a")],
      });
      render(
        await IncidentDetailPage({
          params: Promise.resolve({ id: INCIDENT }),
          searchParams: Promise.resolve({ tab }),
        }),
      );
      fireEvent.click(await showButton());
      await screen.findByText("tool.exe --a");
      expect(screen.getAllByText(EVIDENCE), tab).toHaveLength(1);
      cleanup();
    }
    // The explorer is no incident's page.
    await lineShown(lineOf(1, "tool.exe --a"));
    expect(document.body).not.toHaveTextContent(EVIDENCE);
  });
});

describe("cmdview_ac_011 — an answer that is no line", () => {
  const notRead = /could not be read/i;
  test.each<[string, Answer, RegExp]>([
    ["the 61st in a minute", [429, { error: "rate_limited" }], /60 .*in a minute.*wait a minute/i],
    ["a store that cannot answer", [503, { error: "unavailable" }], /cannot be read now/i],
    ["a role that may not", [403, { error: "forbidden" }], /refused/i],
    ["a parameter refused", [400, { error: "bad_request" }], /refused/i],
    ["an answer of another form", [200, { items: [] }], notRead],
    ["a state that is not one", [200, lineOf(1, "x", { state: "other" as "line" })], notRead],
    ["a line with no text", [200, lineOf(1, null)], notRead],
    [
      "a marker that is not one",
      [200, lineOf(1, "x", { redacted: "no" as unknown as boolean })],
      notRead,
    ],
  ])("cmdview_ac_011: %s is said in words, and can be asked again", async (_n, answer, words) => {
    await explorer(answer);
    expect(await screen.findByRole("alert")).toHaveTextContent(words);
    expect(screen.queryByTestId("command-line")).toBeNull();
    expect(await showButton()).toBeEnabled();
  });

  test("cmdview_ac_011: a list with one item that is no line is not shown as if that event had none", async () => {
    answerByPath(fetchMock, {
      ...alertReads("analyst", [1, 2]),
      [ALERT_LINES]: [200, { items: [lineOf(1, "tool.exe --a"), { event_id: 7 }], more: false }],
    });
    render(await AlertPage({ params: Promise.resolve({ id: ALERT }) }));
    fireEvent.click(await showButton());
    expect(await screen.findByRole("alert")).toHaveTextContent(notRead);
    expect(document.body).not.toHaveTextContent(NOTHING_TO_SHOW);
  });

  test("cmdview_ac_011: the dashboard not answering is said in words", async () => {
    await explorer([200, lineOf(1, "tool.exe --a")]);
    await screen.findByText("tool.exe --a");
    cleanup();
    fetchMock.mockImplementation(async (url) => {
      if (String(url).includes("command-line")) throw new TypeError("fetch failed");
      return Response.json({ items: [eventOf(1)], marks: [], next_cursor: null });
    });
    render(<EventExplorer userRole="analyst" />);
    fireEvent.click(screen.getByRole("button", { name: "Search" }));
    const button = await showButton();
    await act(async () => fireEvent.click(button));
    expect(await screen.findByRole("alert")).toHaveTextContent(/did not answer/i);
  });
});
