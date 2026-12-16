import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import RulePage from "../app/rules/[id]/page";
import type { RuleObject, SuppressionObject } from "../src/lib/api/detection";
import { answerByPath, readUrls } from "./helpers/api-routes";

// suppressdash_ac_002 (SPEC-031 §Operational §7): a rule's page lists its suppressions, filtered
// by state, each with its conditions, reason, author, expiry and count. An admin has each active
// suppression's expiry and revocation controls and a *New suppression* form that offers the
// conditions of the rule's class alone; an analyst and a viewer have none. A viewer sees a
// `user_name` condition as withheld.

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

const PROCESS_RULE: RuleObject = {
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
  suppressed_30d: 9,
  active_suppressions: 1,
};

const LOGON_RULE: RuleObject = {
  ...PROCESS_RULE,
  rule_id: "rule.logon_failures",
  title: "Repeated logon failures",
  category: "authentication",
  class_uid: 3002,
};

const NETWORK_RULE: RuleObject = {
  ...PROCESS_RULE,
  rule_id: "rule.lolbin_or_script_host_outbound_public",
  title: "Proxy Binary or Script Host Reaches a Public Address",
  category: "network_connection",
  class_uid: 4001,
};

const AGENT = "22222222-2222-4222-8222-222222222222";
const ACTIVE = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const REVOKED = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

const suppression = (over: Partial<SuppressionObject>): SuppressionObject => ({
  suppression_id: ACTIVE,
  rule_id: PROCESS_RULE.rule_id,
  rule_title: PROCESS_RULE.title,
  conditions: { agent_id: AGENT, image: "C:/Tools/inventory.exe" },
  withheld: [],
  reason: "the inventory tool, ticket 7781",
  created_at: "2026-12-10T08:00:00.000Z",
  created_by_email: "ana@rules.test",
  expires_at: "2027-01-09T08:00:00.000Z",
  revoked_at: null,
  revoked_by_email: null,
  state: "active",
  alerts_suppressed: 9,
  ...over,
});

const LIST = [
  suppression({}),
  suppression({
    suppression_id: REVOKED,
    conditions: {},
    reason: "too broad",
    state: "revoked",
    revoked_at: "2026-12-11T08:00:00.000Z",
    revoked_by_email: "ana@rules.test",
    alerts_suppressed: 0,
  }),
];

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

const session = (role: string) => ({
  user_id: "33333333-3333-4333-8333-333333333333",
  email: `${role}@rules.test`,
  role,
});

function reads(role: string, rule: RuleObject = PROCESS_RULE, items = LIST) {
  answerByPath(fetchMock, {
    "/v1/auth/session": [200, session(role)],
    [`/v1/rules/${rule.rule_id}`]: [200, rule],
    "/v1/suppressions": [200, { items, next_cursor: null }],
  });
}

const page = async (id = PROCESS_RULE.rule_id, params: Record<string, string> = {}) =>
  render(
    await RulePage({ params: Promise.resolve({ id }), searchParams: Promise.resolve(params) }),
  );

beforeEach(() => {
  fetchMock.mockReset();
  router.push.mockReset();
  router.refresh.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  jar.header = "__Host-cgsess=tok-sd002; __Host-cgcsrf=csrf-sd002";
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("suppressdash_ac_002 — a rule's page", () => {
  test("it lists the rule's suppressions with their conditions, reason, author, expiry and count", async () => {
    reads("viewer");
    await page();
    expect(screen.getByRole("heading", { name: PROCESS_RULE.title })).toBeInTheDocument();
    const suppressions = readUrls(fetchMock).find((u) => u.pathname === "/v1/suppressions");
    expect(suppressions?.searchParams.get("rule_id")).toBe(PROCESS_RULE.rule_id);
    const rows = screen.getAllByTestId("suppression-row");
    expect(rows).toHaveLength(2);
    const active = within(rows[0] as HTMLElement);
    expect(active.getByText(AGENT)).toBeInTheDocument();
    expect(active.getByText("C:/Tools/inventory.exe")).toBeInTheDocument();
    expect(active.getByText("the inventory tool, ticket 7781")).toBeInTheDocument();
    expect(active.getByText("ana@rules.test")).toBeInTheDocument();
    expect(active.getByTestId("suppression-expiry")).toBeInTheDocument();
    expect(active.getByTestId("suppression-count")).toHaveTextContent("9");
    expect(
      within(rows[1] as HTMLElement).getByText("No conditions: every alert of the rule"),
    ).toBeInTheDocument();
  });

  test("the state filter is sent to the api", async () => {
    reads("viewer");
    await page(PROCESS_RULE.rule_id, { state: "revoked" });
    const read = readUrls(fetchMock).find((u) => u.pathname === "/v1/suppressions");
    expect(read?.searchParams.get("state")).toBe("revoked");
  });

  test("an admin has the expiry and revocation controls of an active suppression, and the form with the class's conditions alone", async () => {
    reads("admin");
    await page();
    const rows = screen.getAllByTestId("suppression-row");
    const active = within(rows[0] as HTMLElement);
    expect(active.getByRole("button", { name: "Change expiry" })).toBeInTheDocument();
    expect(active.getByRole("button", { name: "Revoke" })).toBeInTheDocument();
    const revoked = within(rows[1] as HTMLElement);
    expect(revoked.queryByRole("button", { name: "Change expiry" })).toBeNull();
    expect(revoked.queryByRole("button", { name: "Revoke" })).toBeNull();

    const form = within(screen.getByRole("form", { name: "New suppression" }));
    for (const label of ["Agent", "Image", "Parent image"]) {
      expect(form.getByRole("checkbox", { name: label })).toBeInTheDocument();
    }
    for (const label of ["Source address", "Destination address", "User name"]) {
      expect(form.queryByRole("checkbox", { name: label })).toBeNull();
    }
  });

  test("a logon rule's form offers the agent, the source address and the user name", async () => {
    reads("admin", LOGON_RULE, []);
    await page(LOGON_RULE.rule_id);
    const form = within(screen.getByRole("form", { name: "New suppression" }));
    for (const label of ["Agent", "Source address", "User name"]) {
      expect(form.getByRole("checkbox", { name: label })).toBeInTheDocument();
    }
    for (const label of ["Image", "Parent image", "Destination address"]) {
      expect(form.queryByRole("checkbox", { name: label })).toBeNull();
    }
  });

  // SPEC-034 §Operational §2: a connection's rule takes `image`, its actor's.
  test("a network rule's form offers the agent, the image and both addresses", async () => {
    reads("admin", NETWORK_RULE, []);
    await page(NETWORK_RULE.rule_id);
    const form = within(screen.getByRole("form", { name: "New suppression" }));
    for (const label of ["Agent", "Image", "Source address", "Destination address"]) {
      expect(form.getByRole("checkbox", { name: label })).toBeInTheDocument();
    }
    for (const label of ["Parent image", "User name"]) {
      expect(form.queryByRole("checkbox", { name: label })).toBeNull();
    }
  });

  test("an admin's revocation posts to the handler and reloads", async () => {
    reads("admin");
    await page();
    const active = within(screen.getAllByTestId("suppression-row")[0] as HTMLElement);
    fireEvent.click(active.getByRole("button", { name: "Revoke" }));
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));
    fireEvent.click(active.getByRole("button", { name: "Confirm revocation" }));
    await waitFor(() => expect(router.refresh).toHaveBeenCalled());
    const posted = fetchMock.mock.calls.find(([url]) => String(url).startsWith("/api/"));
    expect(String(posted?.[0])).toBe(`/api/suppressions/${ACTIVE}/revoke`);
  });

  test.each(["analyst", "viewer"])("a %s has no control and no form", async (role) => {
    reads(role);
    await page();
    expect(screen.queryByRole("button", { name: "Change expiry" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Revoke" })).toBeNull();
    expect(screen.queryByRole("form", { name: "New suppression" })).toBeNull();
  });

  test("a viewer sees a user_name condition as withheld", async () => {
    reads("viewer", LOGON_RULE, [
      suppression({
        rule_id: LOGON_RULE.rule_id,
        conditions: { src_ip: "192.0.2.0/24", user_name: null },
        withheld: ["user_name"],
      }),
    ]);
    await page(LOGON_RULE.rule_id);
    const row = within(screen.getByTestId("suppression-row"));
    expect(row.getByText("192.0.2.0/24")).toBeInTheDocument();
    expect(row.getByText("withheld")).toBeInTheDocument();
  });

  test("a rule the catalog does not hold is not found", async () => {
    answerByPath(fetchMock, {
      "/v1/auth/session": [200, session("viewer")],
      "/v1/rules/rule.unknown": [404, { error: "not_found" }],
      "/v1/suppressions": [200, { items: [], next_cursor: null }],
    });
    await expect(page("rule.unknown")).rejects.toThrow("not found");
  });
});
