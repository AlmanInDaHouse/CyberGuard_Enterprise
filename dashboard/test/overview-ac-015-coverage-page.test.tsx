import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import CoveragePage from "../app/coverage/page";
import type { Coverage } from "../src/lib/api/overview";
import { answerByPath, readUrls } from "./helpers/api-routes";

// overview_ac_015 (SPEC-033 §Operational §4): `/coverage`. Fourteen tactic columns in order; a
// disabled rule reads "Disabled" and a fired one "Fired", in words; the alerts of rules not
// loaded; the note; with `catalog: null`, the page says that ingest loaded no rule at its last
// start.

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

const TACTICS = [
  "reconnaissance",
  "resource-development",
  "initial-access",
  "execution",
  "persistence",
  "privilege-escalation",
  "defense-evasion",
  "credential-access",
  "discovery",
  "lateral-movement",
  "collection",
  "command-and-control",
  "exfiltration",
  "impact",
];

const RULE_A = {
  rule_id: "rule.office_spawns_script_host",
  title: "Office Application Spawns a Script Host",
  level: "high",
  severity_id: 4,
  category: "process_creation",
  class_uid: 1007,
  tactics: ["execution", "initial-access"],
  techniques: ["T1059.001", "T1566.001"],
  enabled: true,
  alerts_30d: 12,
  suppressed_30d: 3,
  last_alert_at: "2026-12-15T08:00:00.000Z",
};
const RULE_B = {
  ...RULE_A,
  rule_id: "rule.exec_from_startup_folder",
  title: "Execution from a Startup Folder",
  level: "medium",
  severity_id: 3,
  tactics: ["persistence"],
  techniques: ["T1547.001"],
  enabled: false,
  alerts_30d: 0,
  suppressed_30d: 0,
  last_alert_at: null,
};

const COVERAGE: Coverage = {
  catalog: { rules: 2, loaded_at: "2026-12-16T06:00:00.000Z" },
  window_days: 30,
  rules: [RULE_B, RULE_A],
  tactics: TACTICS.map((tactic) => ({
    tactic,
    rule_ids:
      tactic === "execution" || tactic === "initial-access"
        ? [RULE_A.rule_id]
        : tactic === "persistence"
          ? [RULE_B.rule_id]
          : [],
    covered: tactic === "execution" || tactic === "initial-access",
    fired: tactic === "execution" || tactic === "initial-access",
  })),
  techniques: [
    { technique: "T1059.001", rule_ids: [RULE_A.rule_id], covered: true, fired: true },
    { technique: "T1547.001", rule_ids: [RULE_B.rule_id], covered: false, fired: false },
    { technique: "T1566.001", rule_ids: [RULE_A.rule_id], covered: true, fired: true },
  ],
  not_loaded: [
    {
      rule_id: "rule.retired_rule",
      title: "A retired rule",
      alerts_30d: 4,
      suppressed_30d: 1,
      last_alert_at: "2026-12-01T00:00:00.000Z",
    },
    {
      rule_id: "rule.operator_rule",
      title: null,
      alerts_30d: 2,
      suppressed_30d: 0,
      last_alert_at: "2026-12-02T00:00:00.000Z",
    },
  ],
  summary: {
    tactics_covered: 2,
    techniques_covered: 2,
    rules: 2,
    rules_enabled: 1,
    rules_fired: 1,
  },
};

const NOTE =
  "A technique listed under coverage means a rule names it, not that every procedure of it is detected.";

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

function reads(coverage: Coverage = COVERAGE) {
  answerByPath(fetchMock, {
    "/v1/auth/session": [
      200,
      { user_id: "33333333-3333-4333-8333-333333333333", email: "v@cov.test", role: "viewer" },
    ],
    "/v1/overview/coverage": [200, coverage],
  });
}

const page = async () => render(await CoveragePage());

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  jar.header = "__Host-cgsess=tok-ov015; __Host-cgcsrf=csrf-ov015";
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("overview_ac_015 — /coverage", () => {
  test("reads the coverage with the session alone", async () => {
    reads();
    await page();
    expect(readUrls(fetchMock).map((u) => u.pathname)).toEqual([
      "/v1/auth/session",
      "/v1/overview/coverage",
    ]);
    for (const [, init] of fetchMock.mock.calls) {
      expect(new Headers(init?.headers).get("cookie")).toBe("cgsess=tok-ov015");
    }
  });

  test("the summary", async () => {
    reads();
    await page();
    const summary = screen.getByTestId("coverage-summary");
    expect(summary).toHaveTextContent("2 of 14 tactics covered");
    expect(summary).toHaveTextContent("2 techniques covered");
    expect(summary).toHaveTextContent("2 rules loaded, 1 enabled, 1 fired in 30 days");
  });

  test("fourteen tactic columns in ATT&CK's order, each with the loaded rules that name it", async () => {
    reads();
    await page();
    const columns = screen.getAllByTestId("tactic-column");
    expect(columns).toHaveLength(14);
    expect(columns.map((c) => c.getAttribute("data-tactic"))).toEqual(TACTICS);
    const execution = within(columns[3] as HTMLElement);
    expect(execution.getByText("execution")).toHaveAttribute("translate", "no");
    expect(execution.getByText(RULE_A.rule_id)).toHaveAttribute("translate", "no");
    expect(columns[3]).toHaveTextContent("High");
    expect(columns[3]).toHaveTextContent("T1059.001");
    expect(columns[3]).toHaveTextContent("Covered");
    const persistence = columns[4] as HTMLElement;
    expect(persistence).toHaveTextContent(RULE_B.rule_id);
    expect(persistence).toHaveTextContent("Not covered");
    expect(columns[0]).toHaveTextContent("No loaded rule");
  });

  test("a disabled rule reads Disabled and a fired one Fired, in words", async () => {
    reads();
    await page();
    const table = within(screen.getByRole("table", { name: "Rules" }));
    const rows = table.getAllByRole("row").slice(1);
    expect(rows).toHaveLength(2);
    const b = rows.find((r) => r.textContent?.includes(RULE_B.rule_id)) as HTMLElement;
    const a = rows.find((r) => r.textContent?.includes(RULE_A.rule_id)) as HTMLElement;
    expect(b).toHaveTextContent("Disabled");
    expect(b).not.toHaveTextContent("Fired");
    expect(a).toHaveTextContent("Enabled");
    expect(a).toHaveTextContent("Fired");
    expect(a).toHaveTextContent("12");
    expect(within(a).getByText(RULE_A.rule_id)).toHaveAttribute("translate", "no");
    expect(a.querySelector("time")).toHaveAttribute("dateTime", RULE_A.last_alert_at);
    // The tactic columns say it too.
    const persistence = screen.getAllByTestId("tactic-column")[4] as HTMLElement;
    expect(persistence).toHaveTextContent("Disabled");
    const execution = screen.getAllByTestId("tactic-column")[3] as HTMLElement;
    expect(execution).toHaveTextContent("Fired");
  });

  test("the techniques table", async () => {
    reads();
    await page();
    const table = within(screen.getByRole("table", { name: "Techniques" }));
    const rows = table.getAllByRole("row").slice(1);
    expect(rows.map((r) => r.querySelector("[translate=no]")?.textContent)).toEqual([
      "T1059.001",
      "T1547.001",
      "T1566.001",
    ]);
    expect(rows[1]).toHaveTextContent("Not covered");
    expect(rows[0]).toHaveTextContent("Fired");
  });

  test("the alerts of rules not loaded", async () => {
    reads();
    await page();
    const table = within(screen.getByRole("table", { name: "Alerts of rules not loaded" }));
    const rows = table.getAllByRole("row").slice(1);
    expect(rows).toHaveLength(2);
    expect(rows[0]).toHaveTextContent("rule.retired_rule");
    expect(rows[0]).toHaveTextContent("A retired rule");
    expect(rows[0]).toHaveTextContent("4");
    expect(rows[1]).toHaveTextContent("Not in the catalog");
  });

  test("the note", async () => {
    reads();
    await page();
    expect(screen.getByTestId("coverage-note")).toHaveTextContent(NOTE);
  });

  test("with catalog null, the page says that ingest loaded no rule at its last start", async () => {
    reads({
      ...COVERAGE,
      catalog: null,
      rules: [],
      techniques: [],
      tactics: TACTICS.map((tactic) => ({ tactic, rule_ids: [], covered: false, fired: false })),
      summary: {
        tactics_covered: 0,
        techniques_covered: 0,
        rules: 0,
        rules_enabled: 0,
        rules_fired: 0,
      },
    });
    await page();
    expect(screen.getByTestId("coverage-no-catalog")).toHaveTextContent(
      "Ingest loaded no rule at its last start.",
    );
    expect(screen.getByRole("table", { name: "Alerts of rules not loaded" })).toBeInTheDocument();
  });

  test("a session the api does not hold goes to the login", async () => {
    answerByPath(fetchMock, { "/v1/auth/session": [401] });
    await expect(page()).rejects.toThrow("redirect /login");
  });
});
