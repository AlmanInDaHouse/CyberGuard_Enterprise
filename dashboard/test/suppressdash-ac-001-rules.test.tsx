import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import RulesPage from "../app/rules/page";
import { navEntries } from "../src/components/app-nav";
import type { RuleObject } from "../src/lib/api/detection";
import { answerByPath, readUrls } from "./helpers/api-routes";

// suppressdash_ac_001 (SPEC-031 §Operational §7): every role's navigation shows *Rules*; `/rules`
// shows each loaded rule's title, id, level, category, tactics, techniques, state, two 30-day
// counts and active suppressions. The state control is an admin's alone; a disable asks for a
// reason and states that detection stops for the rule in the org and that the events received
// while it is disabled are never evaluated by it.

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

const ENABLED: RuleObject = {
  rule_id: "rule.office_spawns_script_host",
  title: "Office Application Spawns a Script Host",
  level: "high",
  severity_id: 4,
  category: "process_creation",
  class_uid: 1007,
  cg_mitre: { tactics: ["execution", "initial-access"], techniques: ["T1059.001", "T1566.001"] },
  loaded: true,
  enabled: true,
  state: null,
  alerts_30d: 12,
  suppressed_30d: 3,
  active_suppressions: 2,
};

const DISABLED: RuleObject = {
  ...ENABLED,
  rule_id: "rule.exec_from_startup_folder",
  title: "Execution from a Startup Folder",
  level: "medium",
  severity_id: 3,
  cg_mitre: { tactics: ["persistence"], techniques: ["T1547.001"] },
  enabled: false,
  state: {
    enabled: false,
    reason: "imaging scripts",
    changed_at: "2026-12-14T09:00:00.000Z",
    changed_by_email: "admin@rules.test",
  },
  alerts_30d: 0,
  suppressed_30d: 0,
  active_suppressions: 0,
};

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

const session = (role: string) => ({
  user_id: "33333333-3333-4333-8333-333333333333",
  email: `${role}@rules.test`,
  role,
});

function reads(role: string, next: string | null = null) {
  answerByPath(fetchMock, {
    "/v1/auth/session": [200, session(role)],
    "/v1/rules": [200, { items: [ENABLED, DISABLED], next_cursor: next }],
  });
}

const page = async (params: Record<string, string> = {}) =>
  render(await RulesPage({ searchParams: Promise.resolve(params) }));

beforeEach(() => {
  fetchMock.mockReset();
  router.push.mockReset();
  router.refresh.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  jar.header = "__Host-cgsess=tok-sd001; __Host-cgcsrf=csrf-sd001";
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("suppressdash_ac_001 — the navigation", () => {
  test.each(["admin", "analyst", "viewer"])("a %s's navigation shows Rules", (role) => {
    expect(navEntries(role)).toContainEqual({ href: "/rules", label: "Rules" });
  });
});

describe("suppressdash_ac_001 — /rules", () => {
  test("each rule's title, id, level, category, tactics, techniques, state, counts and active suppressions", async () => {
    reads("viewer");
    await page();
    expect(readUrls(fetchMock).map((u) => u.pathname)).toEqual(["/v1/auth/session", "/v1/rules"]);
    const rows = screen.getAllByTestId("rule-row");
    expect(rows).toHaveLength(2);
    const first = within(rows[0] as HTMLElement);
    expect(first.getByRole("link", { name: ENABLED.title })).toHaveAttribute(
      "href",
      `/rules/${ENABLED.rule_id}`,
    );
    for (const text of [
      ENABLED.rule_id,
      "High",
      "process_creation",
      "execution",
      "initial-access",
      "T1059.001",
      "T1566.001",
      "Enabled",
    ]) {
      expect(first.getByText(text)).toBeInTheDocument();
    }
    expect(first.getByTestId("alerts-30d")).toHaveTextContent("12");
    expect(first.getByTestId("suppressed-30d")).toHaveTextContent("3");
    expect(first.getByTestId("active-suppressions")).toHaveTextContent("2");
    const second = within(rows[1] as HTMLElement);
    expect(second.getByText("Disabled")).toBeInTheDocument();
    expect(second.getByText("imaging scripts")).toBeInTheDocument();
  });

  test.each(["analyst", "viewer"])("a %s has no state control", async (role) => {
    reads(role);
    await page();
    expect(screen.queryByRole("button", { name: /disable/i })).toBeNull();
    expect(screen.queryByRole("button", { name: /enable/i })).toBeNull();
  });

  test("an admin's disable asks for a reason and states what it stops", async () => {
    reads("admin");
    await page();
    const row = within(screen.getAllByTestId("rule-row")[0] as HTMLElement);
    expect(
      within(screen.getAllByTestId("rule-row")[1] as HTMLElement).getByRole("button", {
        name: "Enable",
      }),
    ).toBeInTheDocument();
    fireEvent.click(row.getByRole("button", { name: "Disable" }));
    const warning = row.getByTestId("disable-warning");
    expect(warning).toHaveTextContent("Detection stops for this rule in the org");
    expect(warning).toHaveTextContent(
      "the events received while it is disabled are never evaluated by it",
    );
    const confirm = row.getByRole("button", { name: "Confirm disable" });
    expect(confirm).toBeDisabled();
    fireEvent.change(row.getByLabelText(`Reason for disabling ${ENABLED.title}`), {
      target: { value: "no Office in this org" },
    });
    expect(confirm).toBeEnabled();
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ ...ENABLED, enabled: false }), { status: 200 }),
    );
    fireEvent.click(confirm);
    await waitFor(() => expect(router.refresh).toHaveBeenCalled());
    const posted = fetchMock.mock.calls.find(([url]) => String(url).includes("/api/rules/"));
    expect(String(posted?.[0])).toBe(`/api/rules/${ENABLED.rule_id}/state`);
    expect(JSON.parse(String(posted?.[1]?.body))).toEqual({
      enabled: false,
      reason: "no Office in this org",
    });
  });

  test("the list pages by the api's cursor", async () => {
    reads("viewer", "bmV4dA");
    await page();
    expect(screen.getByRole("link", { name: "Next page" })).toHaveAttribute(
      "href",
      "/rules?cursor=bmV4dA",
    );
  });
});
