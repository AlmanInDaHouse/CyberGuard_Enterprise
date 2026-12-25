import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import OverviewPage from "../app/overview/page";
import type { Overview } from "../src/lib/api/overview";
import { answerByPath, readUrls } from "./helpers/api-routes";

// overview_ac_014 (SPEC-033 §Operational §4): `/overview`, from a fixture: each KPI shown; each
// chart's figures also in its table; the period choices request their dates; the report's link
// carries the period shown; rule ids and times carry `translate="no"`.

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

const times = (incidents: number, mean: number | null, median: number | null) => ({
  incidents,
  mean_seconds: mean,
  median_seconds: median,
  pending: 4,
  unrecorded: 1,
});

const OVERVIEW: Overview = {
  period: { from: "2026-12-14", to: "2026-12-16", days: 3 },
  generated_at: "2026-12-16T09:30:00.123Z",
  alerts: {
    total: 17,
    suppressed: 5,
    per_day: [
      { day: "2026-12-14", count: 9, suppressed: 2 },
      { day: "2026-12-15", count: 0, suppressed: 0 },
      { day: "2026-12-16", count: 8, suppressed: 3 },
    ],
    by_severity: [0, 1, 2, 3, 4, 5, 6].map((severity_id) => ({
      severity_id,
      count: severity_id === 4 ? 11 : severity_id === 5 ? 6 : 0,
    })),
  },
  incidents: {
    opened: 7,
    by_severity: [0, 1, 2, 3, 4, 5, 6].map((severity_id) => ({
      severity_id,
      count: severity_id === 3 ? 2 : severity_id === 6 ? 5 : 0,
    })),
    by_status: [
      { status: "open", count: 4 },
      { status: "acknowledged", count: 1 },
      { status: "investigating", count: 0 },
      { status: "contained", count: 0 },
      { status: "resolved", count: 2 },
      { status: "false_positive", count: 0 },
    ],
    backlog: [
      { status: "open", count: 13 },
      { status: "acknowledged", count: 2 },
      { status: "investigating", count: 1 },
      { status: "contained", count: 0 },
    ],
    time_to_acknowledge: times(3, 754, 300),
    time_to_close: times(2, 7260, 7260),
  },
  top_rules: [
    {
      rule_id: "rule.office_spawns_script_host",
      title: "Office Application Spawns a Script Host",
      alerts: 9,
      suppressed: 2,
      last_alert_at: "2026-12-16T08:00:00.000Z",
    },
    {
      rule_id: "rule.not_in_catalog",
      title: null,
      alerts: 1,
      suppressed: 0,
      last_alert_at: "2026-12-14T01:00:00.000Z",
    },
    // A built-in rule, which the catalog does not hold (SPEC-036 Amendment 2026-12-25 §5).
    {
      rule_id: "cg.agent_silent",
      title: null,
      alerts: 1,
      suppressed: 0,
      last_alert_at: "2026-12-14T00:30:00.000Z",
    },
  ],
  agents: {
    active: 41,
    silent: 3,
    silent_announced: 2,
    stale_minutes: 15,
    release_version: "1.2.3",
    versions: { current: 37, older: 2, newer: 0, unknown: 2 },
  },
  playbooks: { started: 12, completed: 9, failed: 1, running: 2, stalled: 1 },
};

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

function reads(overview: Overview = OVERVIEW) {
  answerByPath(fetchMock, {
    "/v1/auth/session": [
      200,
      { user_id: "33333333-3333-4333-8333-333333333333", email: "v@ov.test", role: "viewer" },
    ],
    "/v1/overview": [200, overview],
  });
}

const page = async (params: Record<string, string> = {}) =>
  render(await OverviewPage({ searchParams: Promise.resolve(params) }));

const overviewRead = () => readUrls(fetchMock).find((u) => u.pathname === "/v1/overview");

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date("2026-12-16T10:00:00.000Z"));
  jar.header = "__Host-cgsess=tok-ov014; __Host-cgcsrf=csrf-ov014";
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("overview_ac_014 — the KPIs", () => {
  test("each KPI of the answer is shown", async () => {
    reads();
    await page();
    const kpi = (name: string) => screen.getByTestId(`kpi-${name}`);
    expect(kpi("alerts")).toHaveTextContent("17");
    expect(kpi("alerts")).toHaveTextContent("5 suppressed");
    expect(kpi("incidents")).toHaveTextContent("7");
    expect(kpi("backlog")).toHaveTextContent("16");
    expect(kpi("time-to-acknowledge")).toHaveTextContent("12 min 34 s");
    expect(kpi("time-to-acknowledge")).toHaveTextContent("median 5 min");
    expect(kpi("time-to-acknowledge")).toHaveTextContent("3 incidents");
    expect(kpi("time-to-close")).toHaveTextContent("2 h 1 min");
    expect(kpi("agents")).toHaveTextContent("41");
    expect(kpi("agents")).toHaveTextContent("3 silent, 2 of them shut down or asleep");
    expect(kpi("playbooks")).toHaveTextContent("12");
    expect(kpi("playbooks")).toHaveTextContent("1 stalled");

    const statuses = within(screen.getByRole("table", { name: "Incidents by status" }));
    expect(statuses.getByRole("row", { name: /Open 4/ })).toBeInTheDocument();
    expect(statuses.getByRole("row", { name: /Resolved 2/ })).toBeInTheDocument();
    const backlog = within(screen.getByRole("table", { name: "Backlog" }));
    expect(backlog.getByRole("row", { name: /Open 13/ })).toBeInTheDocument();

    const times = within(screen.getByRole("table", { name: "Triage times" }));
    const ack = times.getByRole("row", { name: /Time to acknowledge/ });
    expect(ack).toHaveTextContent("3");
    expect(ack).toHaveTextContent("4");
    expect(ack).toHaveTextContent("1");

    const agents = within(screen.getByRole("table", { name: "Agents" }));
    for (const [label, value] of [
      ["Active", "41"],
      ["Silent", "3"],
      ["Of them, shut down or asleep", "2"],
      ["Current", "37"],
      ["Older", "2"],
      ["Newer", "0"],
      ["Unknown version", "2"],
    ]) {
      expect(
        agents.getByRole("row", { name: new RegExp(`^${label} ${value}`) }),
      ).toBeInTheDocument();
    }
    expect(screen.getByText("1.2.3")).toHaveAttribute("translate", "no");

    const playbooks = within(screen.getByRole("table", { name: "Playbook executions" }));
    for (const [label, value] of [
      ["Started", "12"],
      ["Completed", "9"],
      ["Failed", "1"],
      ["Running", "2"],
      ["Stalled", "1"],
    ]) {
      expect(playbooks.getByRole("row", { name: `${label} ${value}` })).toBeInTheDocument();
    }

    const top = within(screen.getByRole("table", { name: "Top rules" }));
    const rows = top.getAllByRole("row").slice(1);
    expect(rows).toHaveLength(3);
    expect(rows[0]).toHaveTextContent("Office Application Spawns a Script Host");
    expect(rows[0]).toHaveTextContent("9");
    expect(rows[1]).toHaveTextContent("Not in the catalog");
    // silentdash_ac_001: named as the server names it, with no link to a page no rule has.
    expect(rows[2]).toHaveTextContent("Agent stopped reporting");
    expect(rows[2]).toHaveTextContent("Built into the server");
    expect(within(rows[2] as HTMLElement).queryByRole("link")).toBeNull();
  });

  test("with no release version, the versions say so", async () => {
    reads({
      ...OVERVIEW,
      agents: { ...OVERVIEW.agents, release_version: null, versions: null },
    });
    await page();
    expect(screen.getByTestId("agents-versions")).toHaveTextContent(
      "The server has no release version: the agents' versions are not compared.",
    );
  });
});

describe("overview_ac_014 — the charts and their tables", () => {
  test("the alerts per day: a bar per day, and its figures in its table", async () => {
    reads();
    await page();
    const chart = screen.getByRole("img", { name: "Alerts per day" });
    expect(chart.tagName.toLowerCase()).toBe("svg");
    expect(chart.querySelectorAll("[data-bar]")).toHaveLength(3);
    const table = within(screen.getByRole("table", { name: "Alerts per day" }));
    const rows = table.getAllByRole("row").slice(1);
    expect(rows.map((r) => r.textContent)).toEqual([
      "2026-12-1492",
      "2026-12-1500",
      "2026-12-1683",
    ]);
  });

  test("the incidents by severity: a bar per severity, and its figures in its table", async () => {
    reads();
    await page();
    const chart = screen.getByRole("img", { name: "Incidents by severity" });
    expect(chart.querySelectorAll("[data-bar]")).toHaveLength(7);
    const table = within(screen.getByRole("table", { name: "Incidents by severity" }));
    const rows = table.getAllByRole("row").slice(1);
    expect(rows).toHaveLength(7);
    expect(rows[3]).toHaveTextContent("3Medium2");
    expect(rows[6]).toHaveTextContent("6Fatal5");
  });

  test("the alerts by severity are in a table", async () => {
    reads();
    await page();
    const table = within(screen.getByRole("table", { name: "Alerts by severity" }));
    const rows = table.getAllByRole("row").slice(1);
    expect(rows[4]).toHaveTextContent("4High11");
  });
});

describe("overview_ac_014 — the period, the threshold and the report", () => {
  test("without a period, the api's default is read, and the page shows the period answered", async () => {
    reads();
    await page();
    const url = overviewRead();
    expect(url?.searchParams.has("from")).toBe(false);
    expect(url?.searchParams.has("to")).toBe(false);
    expect(screen.getByTestId("overview-period")).toHaveTextContent("2026-12-14 to 2026-12-16");
  });

  test("the period choices link to their dates, which the page requests", async () => {
    reads();
    await page();
    const choices = within(screen.getByRole("navigation", { name: "Period" }));
    const href = (name: string) => choices.getByRole("link", { name }).getAttribute("href");
    expect(href("Last 7 days")).toBe("/overview?from=2026-12-10&to=2026-12-16&stale_minutes=15");
    expect(href("Last 30 days")).toBe("/overview?from=2026-11-17&to=2026-12-16&stale_minutes=15");
    expect(href("Last 90 days")).toBe("/overview?from=2026-09-18&to=2026-12-16&stale_minutes=15");
    cleanup();

    fetchMock.mockReset();
    reads();
    await page({ from: "2026-12-10", to: "2026-12-16", stale_minutes: "15" });
    const url = overviewRead();
    expect(url?.searchParams.get("from")).toBe("2026-12-10");
    expect(url?.searchParams.get("to")).toBe("2026-12-16");
    expect(url?.searchParams.get("stale_minutes")).toBe("15");
  });

  test("two dates of a form request them, and a malformed one is not sent", async () => {
    reads();
    await page({ from: "2026-12-01", to: "2026-12-05" });
    expect(overviewRead()?.search).toBe("?from=2026-12-01&to=2026-12-05");
    const form = screen.getByRole("form", { name: "Choose a period" });
    expect(within(form).getByLabelText("From")).toHaveAttribute("name", "from");
    expect(within(form).getByLabelText("To")).toHaveAttribute("name", "to");
    cleanup();

    fetchMock.mockReset();
    reads();
    await page({ from: "2026-12-01", to: "yesterday" });
    expect(overviewRead()?.search).toBe("");
  });

  test("the silence threshold's choices keep the period", async () => {
    reads({ ...OVERVIEW, agents: { ...OVERVIEW.agents, stale_minutes: 60 } });
    await page({ from: "2026-12-14", to: "2026-12-16", stale_minutes: "60" });
    expect(overviewRead()?.searchParams.get("stale_minutes")).toBe("60");
    const choices = within(screen.getByRole("navigation", { name: "Silence threshold" }));
    const href = (name: string) => choices.getByRole("link", { name }).getAttribute("href");
    expect(href("15 minutes")).toBe("/overview?from=2026-12-14&to=2026-12-16&stale_minutes=15");
    expect(href("1 hour")).toBe("/overview?from=2026-12-14&to=2026-12-16&stale_minutes=60");
    expect(href("1 day")).toBe("/overview?from=2026-12-14&to=2026-12-16&stale_minutes=1440");
    expect(choices.getByRole("link", { name: "1 hour" })).toHaveAttribute("aria-current", "true");
  });

  test("the report's link carries the period shown", async () => {
    reads();
    await page();
    expect(screen.getByRole("link", { name: "Period report (PDF)" })).toHaveAttribute(
      "href",
      "/api/reports/period?from=2026-12-14&to=2026-12-16",
    );
  });

  test("a period the api refuses returns to the default", async () => {
    answerByPath(fetchMock, {
      "/v1/auth/session": [200, { user_id: "u", email: "v@ov.test", role: "viewer" }],
      "/v1/overview": [400, { error: "bad_request" }],
    });
    await expect(page({ from: "2026-12-16", to: "2026-12-01" })).rejects.toThrow(
      "redirect /overview",
    );
  });
});

describe("overview_ac_014 — machine data is not translated", () => {
  test("rule ids and times carry translate=no", async () => {
    reads();
    await page();
    const top = within(screen.getByRole("table", { name: "Top rules" }));
    expect(top.getByText("rule.office_spawns_script_host")).toHaveAttribute("translate", "no");
    expect(top.getByText("rule.not_in_catalog")).toHaveAttribute("translate", "no");
    for (const time of document.querySelectorAll("time")) {
      expect(time).toHaveAttribute("translate", "no");
    }
    expect(document.querySelector('time[datetime="2026-12-16T09:30:00.123Z"]')).not.toBeNull();
    expect(document.querySelector('time[datetime="2026-12-16T08:00:00.000Z"]')).not.toBeNull();
    const days = within(screen.getByRole("table", { name: "Alerts per day" }));
    expect(days.getByText("2026-12-14")).toHaveAttribute("translate", "no");
  });
});
