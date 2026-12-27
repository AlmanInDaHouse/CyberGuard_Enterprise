import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import AlertPage from "../app/alerts/[id]/page";
import AlertsPage from "../app/alerts/page";
import type { AlertDetail, RuleObject, SuppressionObject } from "../src/lib/api/detection";
import { answerByPath, readUrls } from "./helpers/api-routes";

// suppressdash_ac_003 (SPEC-031 §Operational §7): an alert's page shows its matched attributes
// and its suppression; an admin's *Suppress similar alerts* form is prefilled with every matched
// attribute and the agent, checked, and with none checked asks for the confirmation; no other role
// sees the form, and a viewer sees no user name. `/alerts` hides a suppressed alert by default,
// and its filter shows it with its badge; each alert's title links to its page.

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

const ALERT = "44444444-4444-4444-8444-444444444444";
const AGENT = "22222222-2222-4222-8222-222222222222";
const SUPPRESSION = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const IMAGE = "C:/Tools/inventory.exe";
const PARENT = "C:/Windows/explorer.exe";
const SID = "S-1-5-21-3623811015-3361044348-30300820-1013";

const RULE: RuleObject = {
  rule_id: "rule.office_spawns_script_host",
  title: "Office Application Spawns a Script Host",
  level: "high",
  severity_id: 4,
  category: "process_creation",
  class_uid: 1007,
  cg_mitre: { tactics: ["execution"], techniques: ["T1059.001"] },
  loaded: true,
  enabled: true,
  state: null,
  alerts_30d: 4,
  suppressed_30d: 1,
  active_suppressions: 1,
};
const LOGON_RULE: RuleObject = {
  ...RULE,
  rule_id: "rule.logon_failures",
  title: "Repeated logon failures",
  category: "authentication",
  class_uid: 3002,
};

const SUPPRESSED: SuppressionObject = {
  suppression_id: SUPPRESSION,
  rule_id: RULE.rule_id,
  rule_title: RULE.title,
  conditions: { agent_id: AGENT, image: IMAGE },
  withheld: [],
  reason: "the inventory tool",
  created_at: "2026-12-10T08:00:00.000Z",
  created_by_email: "ana@alerts.test",
  expires_at: "2027-01-09T08:00:00.000Z",
  revoked_at: null,
  revoked_by_email: null,
  state: "active",
  alerts_suppressed: 1,
};

const alertOf = (over: Partial<AlertDetail> = {}): AlertDetail => ({
  alert_id: ALERT,
  title: RULE.title,
  severity_id: 4,
  status: "new",
  rule_id: RULE.rule_id,
  cg_mitre: { tactics: ["execution"], techniques: ["T1059.001"] },
  event_time: "2026-12-15T10:00:01.000Z",
  final_score: 0.9,
  revision: "1780000000000002",
  suppression_id: null,
  agent_id: AGENT,
  source_events: ["55555555-5555-4555-8555-555555555555"],
  match_fields: { image: IMAGE, parent_image: PARENT },
  user_name: null,
  withheld: [],
  suppression: null,
  ...over,
});

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

const session = (role: string) => ({
  user_id: "33333333-3333-4333-8333-333333333333",
  email: `${role}@alerts.test`,
  role,
});

function reads(role: string, alert: AlertDetail = alertOf(), rule: RuleObject = RULE) {
  answerByPath(fetchMock, {
    "/v1/auth/session": [200, session(role)],
    [`/v1/alerts/${ALERT}`]: [200, alert],
    [`/v1/rules/${rule.rule_id}`]: [200, rule],
  });
}

const page = async () => render(await AlertPage({ params: Promise.resolve({ id: ALERT }) }));

beforeEach(() => {
  fetchMock.mockReset();
  router.push.mockReset();
  router.refresh.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  jar.header = "__Host-cgsess=tok-sd003; __Host-cgcsrf=csrf-sd003";
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("suppressdash_ac_003 — an alert's page", () => {
  test("it shows the matched attributes and the suppression, with a link to its rule", async () => {
    reads("viewer", alertOf({ suppression_id: SUPPRESSION, suppression: SUPPRESSED }));
    await page();
    const attributes = within(screen.getByTestId("matched-attributes"));
    expect(attributes.getByText(IMAGE)).toBeInTheDocument();
    expect(attributes.getByText(PARENT)).toBeInTheDocument();
    expect(attributes.getByText(AGENT)).toBeInTheDocument();
    const suppression = within(screen.getByTestId("alert-suppression"));
    expect(suppression.getByText("the inventory tool")).toBeInTheDocument();
    expect(suppression.getByRole("link", { name: RULE.title })).toHaveAttribute(
      "href",
      `/rules/${RULE.rule_id}`,
    );
    expect(screen.queryByRole("form", { name: "Suppress similar alerts" })).toBeNull();
  });

  test("an admin's form is prefilled with every matched attribute and the agent, checked", async () => {
    reads("admin");
    await page();
    const form = within(screen.getByRole("form", { name: "Suppress similar alerts" }));
    for (const [label, value] of [
      ["Agent", AGENT],
      ["Image", IMAGE],
      ["Parent image", PARENT],
    ] as const) {
      expect(form.getByRole("checkbox", { name: label })).toBeChecked();
      expect(form.getByRole("textbox", { name: `${label} value` })).toHaveValue(value);
    }
    expect(form.getByRole("spinbutton", { name: "Days" })).toHaveValue(30);
    expect(form.getByTestId("suppress-note")).toHaveTextContent(
      "The alert shown is unchanged; the suppression applies from the next detection cycle.",
    );
  });

  test("with every condition unchecked, the form asks for the confirmation before it posts", async () => {
    reads("admin");
    await page();
    const form = within(screen.getByRole("form", { name: "Suppress similar alerts" }));
    for (const label of ["Agent", "Image", "Parent image"]) {
      fireEvent.click(form.getByRole("checkbox", { name: label }));
    }
    fireEvent.change(form.getByRole("textbox", { name: "Reason" }), {
      target: { value: "the whole rule is noise here" },
    });
    fireEvent.click(form.getByRole("button", { name: "Suppress" }));
    expect(form.getByTestId("suppress-everything")).toHaveTextContent(
      "Every alert of this rule in the org will be suppressed",
    );
    expect(fetchMock.mock.calls.some(([url]) => String(url).startsWith("/api/"))).toBe(false);
    fetchMock.mockResolvedValueOnce(new Response(JSON.stringify(SUPPRESSED), { status: 201 }));
    fireEvent.click(form.getByRole("button", { name: "Suppress every alert of the rule" }));
    await waitFor(() => expect(router.refresh).toHaveBeenCalled());
    const posted = fetchMock.mock.calls.find(([url]) => String(url).startsWith("/api/"));
    expect(String(posted?.[0])).toBe("/api/suppressions");
    expect(JSON.parse(String(posted?.[1]?.body))).toEqual({
      rule_id: RULE.rule_id,
      conditions: {},
      days: 30,
      reason: "the whole rule is noise here",
    });
  });

  test("a checked form posts its conditions, an address widened to a network", async () => {
    reads(
      "admin",
      alertOf({
        rule_id: LOGON_RULE.rule_id,
        match_fields: { user_uid: SID, src_ip: "10.1.2.3" },
        user_name: "alice",
      }),
      LOGON_RULE,
    );
    await page();
    const form = within(screen.getByRole("form", { name: "Suppress similar alerts" }));
    expect(form.getByRole("textbox", { name: "User name value" })).toHaveValue("alice");
    fireEvent.change(form.getByRole("textbox", { name: "Source address value" }), {
      target: { value: "10.1.2.0/24" },
    });
    fireEvent.change(form.getByRole("textbox", { name: "Reason" }), {
      target: { value: "the backup account" },
    });
    fetchMock.mockResolvedValueOnce(new Response(JSON.stringify(SUPPRESSED), { status: 201 }));
    fireEvent.click(form.getByRole("button", { name: "Suppress" }));
    await waitFor(() => expect(router.refresh).toHaveBeenCalled());
    const posted = fetchMock.mock.calls.find(([url]) => String(url).startsWith("/api/"));
    expect(JSON.parse(String(posted?.[1]?.body))).toEqual({
      rule_id: LOGON_RULE.rule_id,
      conditions: { agent_id: AGENT, src_ip: "10.1.2.0/24", user_name: "alice" },
      days: 30,
      reason: "the backup account",
    });
  });

  test("an analyst has the status control and no form", async () => {
    reads("analyst");
    await page();
    expect(screen.getByRole("combobox", { name: "New status of the alert" })).toBeInTheDocument();
    expect(screen.queryByRole("form", { name: "Suppress similar alerts" })).toBeNull();
  });

  test("a viewer sees the SID and no user name", async () => {
    reads(
      "viewer",
      alertOf({
        rule_id: LOGON_RULE.rule_id,
        match_fields: { user_uid: SID, src_ip: "10.1.2.3" },
        user_name: null,
        withheld: ["user_name"],
      }),
      LOGON_RULE,
    );
    await page();
    const attributes = within(screen.getByTestId("matched-attributes"));
    expect(attributes.getByText(SID)).toBeInTheDocument();
    expect(attributes.getByText("withheld")).toBeInTheDocument();
    expect(screen.queryByRole("form", { name: "Suppress similar alerts" })).toBeNull();
    expect(screen.queryByRole("combobox", { name: "New status of the alert" })).toBeNull();
  });

  test("when the rule cannot be read, the page says so, and a viewer's user name stays withheld", async () => {
    answerByPath(fetchMock, {
      "/v1/auth/session": [200, session("viewer")],
      [`/v1/alerts/${ALERT}`]: [
        200,
        alertOf({
          rule_id: LOGON_RULE.rule_id,
          match_fields: { user_uid: SID, src_ip: "10.1.2.3" },
          user_name: null,
          withheld: ["user_name"],
        }),
      ],
      [`/v1/rules/${LOGON_RULE.rule_id}`]: [503, { error: "unavailable" }],
    });
    await page();
    const attributes = within(screen.getByTestId("matched-attributes"));
    expect(attributes.getByText(SID)).toBeInTheDocument();
    expect(attributes.getByText("withheld")).toBeInTheDocument();
    expect(screen.getByTestId("rule-unavailable")).toHaveTextContent(
      "The alert's rule could not be read.",
    );
  });

  test("when the rule cannot be read, an admin has no form, and the page says why", async () => {
    answerByPath(fetchMock, {
      "/v1/auth/session": [200, session("admin")],
      [`/v1/alerts/${ALERT}`]: [200, alertOf()],
      [`/v1/rules/${RULE.rule_id}`]: [503, { error: "unavailable" }],
    });
    await page();
    expect(screen.queryByRole("form", { name: "Suppress similar alerts" })).toBeNull();
    expect(screen.getByTestId("rule-unavailable")).toHaveTextContent(
      "The alert's rule could not be read.",
    );
    // A rule the catalog does not hold is no failure: no form, and nothing to say.
    cleanup();
    fetchMock.mockReset();
    answerByPath(fetchMock, {
      "/v1/auth/session": [200, session("admin")],
      [`/v1/alerts/${ALERT}`]: [200, alertOf()],
      [`/v1/rules/${RULE.rule_id}`]: [404, { error: "not_found" }],
    });
    await page();
    expect(screen.queryByRole("form", { name: "Suppress similar alerts" })).toBeNull();
    expect(screen.queryByTestId("rule-unavailable")).toBeNull();
  });

  test("another org's alert is not found", async () => {
    answerByPath(fetchMock, {
      "/v1/auth/session": [200, session("admin")],
      [`/v1/alerts/${ALERT}`]: [404, { error: "not_found" }],
    });
    await expect(page()).rejects.toThrow("not found");
  });
});

describe("suppressdash_ac_003 — /alerts", () => {
  const listItem = (over: Record<string, unknown>) => ({
    alert_id: ALERT,
    title: RULE.title,
    severity_id: 4,
    status: "new",
    rule_id: RULE.rule_id,
    cg_mitre: null,
    event_time: "2026-12-15T10:00:01.000Z",
    final_score: 0.9,
    revision: "1",
    suppression_id: null,
    agent_id: AGENT,
    source_events: [],
    ...over,
  });

  test("hides a suppressed alert by default; the filter shows it with its badge; each title links to its page", async () => {
    answerByPath(fetchMock, {
      "/v1/auth/session": [200, session("viewer")],
      "/v1/alerts": [200, { items: [listItem({})], next_cursor: null }],
    });
    render(await AlertsPage({ searchParams: Promise.resolve({}) }));
    const first = readUrls(fetchMock).find((u) => u.pathname === "/v1/alerts");
    expect(first?.searchParams.get("suppressed") ?? "exclude").toBe("exclude");
    expect(screen.getByRole("link", { name: RULE.title })).toHaveAttribute(
      "href",
      `/alerts/${ALERT}`,
    );
    expect(screen.queryByTestId("suppressed-badge")).toBeNull();
    cleanup();

    fetchMock.mockReset();
    const marked = "66666666-6666-4666-8666-666666666666";
    answerByPath(fetchMock, {
      "/v1/auth/session": [200, session("viewer")],
      "/v1/alerts": [
        200,
        {
          items: [listItem({}), listItem({ alert_id: marked, suppression_id: SUPPRESSION })],
          next_cursor: null,
        },
      ],
    });
    render(await AlertsPage({ searchParams: Promise.resolve({ suppressed: "include" }) }));
    const second = readUrls(fetchMock).find((u) => u.pathname === "/v1/alerts");
    expect(second?.searchParams.get("suppressed")).toBe("include");
    const rows = screen.getAllByTestId("alert-row");
    expect(within(rows[0] as HTMLElement).queryByTestId("suppressed-badge")).toBeNull();
    expect(within(rows[1] as HTMLElement).getByTestId("suppressed-badge")).toHaveTextContent(
      "Suppressed",
    );
    expect(screen.getByRole("combobox", { name: "Suppressed" })).toHaveValue("include");
  });
});
