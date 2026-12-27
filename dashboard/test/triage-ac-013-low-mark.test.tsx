import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import AlertPage from "../app/alerts/[id]/page";
import AlertsPage from "../app/alerts/page";
import type { AiMark } from "../src/lib/api/ai";
import type { AlertDetail } from "../src/lib/api/detection";
import { ALERT, alertOf, eventId, notRated, posted, rated, session, waiting } from "./helpers/ai";
import { answerByPath } from "./helpers/api-routes";

// triage_ac_013, its part in the dashboard (SPEC-039 §Data contracts §4, §Operational §11): beside
// an alert's low mark the page says that it changes nothing, and the alert's severity, place and
// colour are those it has without the mark. An alert reads low only when every one of its events was
// rated low, and one with no source event has no mark.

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

const STANDS = "A low mark changes nothing: the rule raised this alert, and it stands.";
const SECOND = "44444444-4444-4444-8444-000000000002";

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

function reads(alerts: AlertDetail[], marks: AiMark[] | null) {
  answerByPath(fetchMock, {
    "/v1/auth/session": session("viewer"),
    "/v1/alerts": [200, { items: alerts, next_cursor: null }],
    ...Object.fromEntries(alerts.map((a) => [`/v1/alerts/${a.alert_id}`, [200, a]])),
    "/api/ai/marks": marks === null ? [503, { error: "ai_unavailable" }] : [200, { marks }],
  });
}
const list = async () => render(await AlertsPage({ searchParams: Promise.resolve({}) }));
const page = async () => render(await AlertPage({ params: Promise.resolve({ id: ALERT }) }));

/** Until the browser's request for the marks was answered. */
const asked = () => vi.waitFor(() => expect(posted(fetchMock, "/api/ai/marks")).toHaveLength(1));

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  jar.header = "__Host-cgsess=tok-013; __Host-cgcsrf=csrf-013";
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

/** What the alerts' list shows of each alert but its mark: its cells, and the rail's colour. */
const rows = () =>
  screen.getAllByTestId("alert-row").map((row) => ({
    title: within(row).getByRole("link").textContent,
    severity: (row.firstElementChild as HTMLElement).outerHTML,
    status: (row.children[1] as HTMLElement).outerHTML,
    className: row.className,
  }));

describe("triage_ac_013 — a low mark hides nothing", () => {
  const alerts = [
    alertOf([1, 2], { title: "First" }),
    alertOf([3], { alert_id: SECOND, title: "Second", severity_id: 2 }),
  ];

  test("triage_ac_013 (the alerts' list): the sentence is beside the low mark, and the alert keeps its place, its severity and its colour", async () => {
    reads(alerts, null);
    await list();
    await asked();
    const without = rows();
    cleanup();

    fetchMock.mockReset();
    reads(alerts, [rated(1, "low", 0.1), rated(2, "low", 0.2), rated(3, "high", 0.9)]);
    await list();
    await screen.findByText("AI: high");
    expect(rows()).toEqual(without);
    const [first, second] = screen.getAllByTestId("alert-row") as [HTMLElement, HTMLElement];
    expect(within(first).getByText("AI: low")).toBeInTheDocument();
    expect(within(first).getByText(STANDS)).toBeInTheDocument();
    expect(within(second).queryByText(STANDS)).toBeNull();
  });

  test("triage_ac_013 (an alert's page): the sentence is beside the low mark, and the severity does not change", async () => {
    reads([alertOf([1])], [rated(1, "low", 0.12)]);
    await page();
    const rail = () =>
      (document.querySelector("header.cg-rail") as HTMLElement).getAttribute("style");
    const before = rail();
    const mark = await screen.findByTestId("ai-mark");
    expect(mark).toHaveTextContent("AI: low");
    expect(screen.getByText(STANDS)).toBeInTheDocument();
    expect(rail()).toBe(before);
    expect(screen.getByRole("heading", { level: 1 }).parentElement).toHaveTextContent("4High");
  });

  test.each([
    ["not rated", [rated(1, "low", 0.1), notRated(2, "cut")], "AI: not rated"],
    ["waiting", [rated(1, "low", 0.1), waiting(2)], "AI: waiting"],
    ["with no row", [rated(1, "low", 0.1)], null],
  ])(
    "triage_ac_013 (not low): an alert with one event rated low and another %s does not read low",
    async (_name, marks, label) => {
      reads([alertOf([1, 2])], marks);
      await list();
      await asked();
      if (label !== null) expect(await screen.findByText(label)).toBeInTheDocument();
      await new Promise((r) => setTimeout(r, 20));
      expect(screen.queryByText("AI: low")).toBeNull();
      expect(screen.queryByText(STANDS)).toBeNull();
      if (label === null) expect(screen.queryByTestId("ai-mark")).toBeNull();
    },
  );

  test.each(["cg.agent_silent", "cg.agent_stopped"])(
    "triage_ac_013 (no source event): an alert of %s has no mark and asks for none",
    async (rule) => {
      const silent = alertOf([], { rule_id: rule, title: "Agent silent" });
      reads([silent, alertOf([3], { alert_id: SECOND })], [rated(3, "low", 0.1)]);
      await list();
      await screen.findByText("AI: low");
      expect(posted(fetchMock, "/api/ai/marks")).toEqual([
        { pairs: [`22222222-2222-4222-8222-222222222222.${eventId(3)}`] },
      ]);
      const [row] = screen.getAllByTestId("alert-row") as [HTMLElement];
      expect(within(row).queryByTestId("ai-mark")).toBeNull();
      cleanup();

      fetchMock.mockReset();
      reads([silent], []);
      await page();
      await new Promise((r) => setTimeout(r, 20));
      expect(posted(fetchMock, "/api/ai/marks")).toEqual([]);
      expect(screen.queryByTestId("ai-mark")).toBeNull();
    },
  );

  test("triage_ac_013 (no filter, no order): the alerts' page offers neither by the mark", async () => {
    reads(alerts, [rated(3, "high", 0.9)]);
    await list();
    await screen.findByText("AI: high");
    const filters = screen.getByRole("form", { name: "Filter alerts" });
    expect(filters.textContent).not.toMatch(/AI/);
    const table = screen.getByTestId("alerts-table");
    for (const head of within(table).getAllByRole("columnheader")) {
      expect(within(head).queryByRole("button")).toBeNull();
      expect(within(head).queryByRole("link")).toBeNull();
    }
  });
});
