import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import AuditPage from "../app/audit/page";
import type { AuditLogItem, TriageHistoryItem } from "../src/lib/api/audit";
import { type Answer, answerByPath, readUrls } from "./helpers/api-routes";

// SPEC-026 §Operational §9, phase 4: `/audit`, for admins — `audit_log` and the triage history,
// each a view of its own with its filters and its pages, each read forwarding the session cookie
// alone and `X-Forwarded-For`, as the reads that record a source address do (§9). dash_ac_010's
// last part: with an admin's session, the audit view's entry and page; with another role's, none.

const jar = vi.hoisted(() => ({ header: "", forwarded: "" as string | null }));
vi.mock("next/headers", () => ({
  cookies: async () => new RequestCookies(new Headers({ cookie: jar.header })),
  headers: async () =>
    new Headers(jar.forwarded === null ? {} : { "x-forwarded-for": jar.forwarded }),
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

const ANALYST_ID = "77777777-7777-4777-8777-777777777777";
const INCIDENT_ID = "88888888-8888-4888-8888-888888888888";

const LOG: AuditLogItem[] = [
  {
    id: "1042",
    occurred_at: "2026-11-30T10:15:00.000Z",
    user_id: ANALYST_ID,
    user_email: "ana@dash010-audit.test",
    action: "incident.status.change",
    target_id: INCIDENT_ID,
    outcome: "ok",
    source_ip: "203.0.113.7",
    correlation_id: "99999999-9999-4999-8999-999999999999",
    detail: { from: "open", to: "resolved" },
  },
  {
    id: "1041",
    occurred_at: "2026-11-30T10:14:00.000Z",
    user_id: null,
    user_email: null,
    action: "auth.login.fail",
    target_id: null,
    outcome: "denied",
    source_ip: null,
    correlation_id: null,
    detail: null,
  },
];

const HISTORY: TriageHistoryItem[] = [
  {
    history_id: "51",
    object_kind: "incident",
    object_id: INCIDENT_ID,
    field: "assigned_to",
    old_value: null,
    new_value: ANALYST_ID,
    changed_at: "2026-11-30T10:10:00.000Z",
    changed_by_role: "cg_api",
    old_email: null,
    new_email: "ana@dash010-audit.test",
  },
];

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

const session = (role: string) => ({
  user_id: "33333333-3333-3333-3333-333333333333",
  email: `${role}@dash010-audit.test`,
  role,
});

function reads(
  role: string,
  routes: Record<string, Answer> = {
    "/v1/audit-log": [200, { items: LOG, next_cursor: null }],
    "/v1/triage-history": [200, { items: HISTORY, next_cursor: null }],
  },
) {
  answerByPath(fetchMock, { "/v1/auth/session": [200, session(role)], ...routes });
}

type Params = Record<string, string>;
const page = async (params: Params = {}) =>
  render(await AuditPage({ searchParams: Promise.resolve(params) }));

const sentTo = (pathname: string) => {
  const i = readUrls(fetchMock).findIndex((u) => u.pathname === pathname);
  if (i < 0) throw new Error(`no read of ${pathname}`);
  const [url, init] = fetchMock.mock.calls[i] ?? [];
  return { url: new URL(String(url)), headers: new Headers(init?.headers) };
};

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  jar.header = "__Host-cgsess=tok-010au; __Host-cgcsrf=csrf-010au";
  jar.forwarded = "198.51.100.4, 10.0.0.2";
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("dash_ac_010 — the audit view by role", () => {
  test.each(["analyst", "viewer"])(
    "an %s's request is not found and reads no row",
    async (role) => {
      reads(role);
      await expect(page()).rejects.toThrow("not found");
      expect(readUrls(fetchMock).map((u) => u.pathname)).toEqual(["/v1/auth/session"]);
    },
  );

  test("an admin's shows the audit log by default", async () => {
    reads("admin");
    await page();
    expect(screen.getByRole("heading", { name: "Audit" })).toBeInTheDocument();
    expect(screen.getByTestId("audit-log-table")).toBeInTheDocument();
    expect(screen.queryByTestId("triage-history-table")).toBeNull();
    expect(readUrls(fetchMock).map((u) => u.pathname)).toEqual([
      "/v1/auth/session",
      "/v1/audit-log",
    ]);
  });

  test("the api's 403 is not found; a session it no longer holds goes to the login", async () => {
    reads("admin", { "/v1/audit-log": [403, { error: "forbidden" }] });
    await expect(page()).rejects.toThrow("not found");
    answerByPath(fetchMock, { "/v1/auth/session": [401] });
    await expect(page()).rejects.toThrow("redirect /login");
  });
});

describe("/audit — the reads", () => {
  test("the audit log's read sends the session alone and X-Forwarded-For", async () => {
    reads("admin");
    await page();
    const { headers } = sentTo("/v1/audit-log");
    expect(headers.get("cookie")).toBe("cgsess=tok-010au");
    expect(headers.get("x-forwarded-for")).toBe("198.51.100.4, 10.0.0.2");
    expect(new Headers(fetchMock.mock.calls[0]?.[1]?.headers).get("x-forwarded-for")).toBeNull();
  });

  test("the triage history's read too; none when the request carries none", async () => {
    reads("admin");
    await page({ view: "triage" });
    expect(sentTo("/v1/triage-history").headers.get("x-forwarded-for")).toBe(
      "198.51.100.4, 10.0.0.2",
    );
    cleanup();
    fetchMock.mockReset();
    jar.forwarded = null;
    reads("admin");
    await page();
    expect(sentTo("/v1/audit-log").headers.has("x-forwarded-for")).toBe(false);
  });

  test("the audit log's filters are sent as the api reads them", async () => {
    reads("admin");
    await page({
      action: "incident.status.change",
      user_id: ANALYST_ID,
      outcome: "denied",
      since: "2026-11-01T00:00:00Z",
      until: "2026-12-01T00:00:00.000Z",
      cursor: "c1",
    });
    expect(Object.fromEntries(sentTo("/v1/audit-log").url.searchParams)).toEqual({
      action: "incident.status.change",
      user_id: ANALYST_ID,
      outcome: "denied",
      since: "2026-11-01T00:00:00Z",
      until: "2026-12-01T00:00:00.000Z",
      cursor: "c1",
    });
    const form = screen.getByRole("form", { name: "Filter the audit log" });
    expect(within(form).getByLabelText("Action")).toHaveValue("incident.status.change");
    expect(within(form).getByLabelText("Outcome")).toHaveValue("denied");
  });

  test("a filter the view does not know is not sent", async () => {
    reads("admin");
    await page({
      action: "Not An Action",
      user_id: "nope",
      outcome: "maybe",
      since: "yesterday",
      until: "2026-12-01",
    });
    expect(sentTo("/v1/audit-log").url.search).toBe("");
  });

  test("the triage history's filters are sent as the api reads them", async () => {
    reads("admin");
    await page({ view: "triage", object_kind: "incident", object_id: INCIDENT_ID, cursor: "c2" });
    expect(Object.fromEntries(sentTo("/v1/triage-history").url.searchParams)).toEqual({
      object_kind: "incident",
      object_id: INCIDENT_ID,
      cursor: "c2",
    });
    expect(screen.getByTestId("triage-history-table")).toBeInTheDocument();
    expect(readUrls(fetchMock).map((u) => u.pathname)).not.toContain("/v1/audit-log");
  });

  test("a refused read returns to the view's unfiltered first page", async () => {
    reads("admin", { "/v1/audit-log": [400, { error: "bad_request" }] });
    await expect(page({ action: "x.y", cursor: "stale" })).rejects.toThrow("redirect /audit");
    reads("admin", { "/v1/triage-history": [400, { error: "bad_request" }] });
    await expect(page({ view: "triage", cursor: "stale" })).rejects.toThrow(
      "redirect /audit?view=triage",
    );
  });

  test("a read the api could not record is said, and shows no row", async () => {
    reads("admin", { "/v1/audit-log": [503, { error: "unavailable" }] });
    await page();
    expect(screen.getByRole("alert")).toHaveTextContent(
      "The audit view is unavailable: its read could not be recorded.",
    );
    expect(screen.queryByTestId("audit-log-table")).toBeNull();
  });
});

describe("/audit — what it shows", () => {
  test("the views as tabs, the current one marked", async () => {
    reads("admin");
    await page({ view: "triage" });
    const tabs = screen.getByRole("navigation", { name: "Audit views" });
    expect(within(tabs).getByRole("link", { name: "Audit log" })).toHaveAttribute("href", "/audit");
    const triage = within(tabs).getByRole("link", { name: "Triage history" });
    expect(triage).toHaveAttribute("href", "/audit?view=triage");
    expect(triage).toHaveAttribute("aria-current", "page");
  });

  test("each audit row's time, user, action, target, outcome, address and detail", async () => {
    reads("admin");
    await page();
    const row = within(screen.getByText("incident.status.change").closest("tr") as HTMLElement);
    expect(row.getByText("ana@dash010-audit.test")).toBeInTheDocument();
    expect(row.getByText(INCIDENT_ID)).toBeInTheDocument();
    expect(row.getByText("Ok")).toBeInTheDocument();
    expect(row.getByText("203.0.113.7")).toBeInTheDocument();
    expect(row.getByText("from=open")).toBeInTheDocument();
    expect(row.getByText("to=resolved")).toBeInTheDocument();
    expect(row.getByText("T10:15:00.000Z")).toBeInTheDocument();
    const none = within(screen.getByText("auth.login.fail").closest("tr") as HTMLElement);
    expect(none.getByText("Denied")).toBeInTheDocument();
    for (const text of ["incident.status.change", "ana@dash010-audit.test", "203.0.113.7"]) {
      expect(screen.getByText(text).closest("[translate='no']")).not.toBeNull();
    }
  });

  test("each history row's object, field, values with the assignees' emails, and role", async () => {
    reads("admin");
    await page({ view: "triage" });
    const row = within(screen.getByText("assigned_to").closest("tr") as HTMLElement);
    expect(row.getByRole("link", { name: INCIDENT_ID })).toHaveAttribute(
      "href",
      `/incidents/${INCIDENT_ID}`,
    );
    expect(row.getByText("ana@dash010-audit.test")).toBeInTheDocument();
    expect(row.getByText("cg_api")).toBeInTheDocument();
    expect(row.getByText("none")).toBeInTheDocument();
  });

  test("a next page by the api's cursor, with the view and its filters", async () => {
    reads("admin", {
      "/v1/audit-log": [200, { items: LOG, next_cursor: "n1" }],
      "/v1/triage-history": [200, { items: HISTORY, next_cursor: "n2" }],
    });
    await page({ outcome: "ok" });
    expect(
      within(screen.getByRole("navigation", { name: "Pages" })).getByRole("link", {
        name: "Next page",
      }),
    ).toHaveAttribute("href", "/audit?outcome=ok&cursor=n1");
    cleanup();
    reads("admin", {
      "/v1/audit-log": [200, { items: LOG, next_cursor: "n1" }],
      "/v1/triage-history": [200, { items: HISTORY, next_cursor: "n2" }],
    });
    await page({ view: "triage", object_kind: "alert" });
    expect(
      within(screen.getByRole("navigation", { name: "Pages" })).getByRole("link", {
        name: "Next page",
      }),
    ).toHaveAttribute("href", "/audit?view=triage&object_kind=alert&cursor=n2");
  });

  test("no row: the view says so", async () => {
    reads("admin", { "/v1/audit-log": [200, { items: [], next_cursor: null }] });
    await page();
    expect(screen.getByTestId("audit-empty")).toHaveTextContent("No rows.");
  });
});
