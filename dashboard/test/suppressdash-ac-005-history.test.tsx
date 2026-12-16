import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import AuditPage from "../app/audit/page";
import type { DetectionHistoryItem } from "../src/lib/api/detection";
import { type Answer, answerByPath, readUrls } from "./helpers/api-routes";

// suppressdash_ac_005 (SPEC-031 §Operational §7): `/audit` gains a third view for admins, the
// controls' history, with its filters and its pages; its read forwards the session cookie alone
// and `X-Forwarded-For`, as the audit view's reads do; no other role reaches it.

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

const SUPPRESSION = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const HISTORY: DetectionHistoryItem[] = [
  {
    history_id: "12",
    object_kind: "rule",
    object_id: "rule.office_spawns_script_host",
    field: "enabled",
    old_value: "true",
    new_value: "false",
    reason: "no Office in this org",
    changed_at: "2026-12-15T10:15:00.000Z",
    changed_by_role: "cg_api",
  },
  {
    history_id: "11",
    object_kind: "suppression",
    object_id: SUPPRESSION,
    field: "created",
    old_value: null,
    new_value: "2027-01-14T10:00:00.000000Z",
    reason: null,
    changed_at: "2026-12-15T10:00:00.000Z",
    changed_by_role: "cg_api",
  },
];

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

const session = (role: string) => ({
  user_id: "33333333-3333-4333-8333-333333333333",
  email: `${role}@sd005.test`,
  role,
});

function reads(role: string, routes: Record<string, Answer> = {}) {
  answerByPath(fetchMock, {
    "/v1/auth/session": [200, session(role)],
    "/v1/detection-history": [200, { items: HISTORY, next_cursor: "bmV4dA" }],
    ...routes,
  });
}

const page = async (params: Record<string, string> = {}) =>
  render(await AuditPage({ searchParams: Promise.resolve(params) }));

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  jar.header = "__Host-cgsess=tok-sd005; __Host-cgcsrf=csrf-sd005";
  jar.forwarded = "198.51.100.4, 10.0.0.2";
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("suppressdash_ac_005 — the controls' history", () => {
  test("an admin's third view shows the history, with its filters and pages", async () => {
    reads("admin");
    await page({
      view: "detection",
      object_kind: "suppression",
      object_id: SUPPRESSION,
      since: "2026-12-01T00:00:00Z",
    });
    const tabs = within(screen.getByRole("navigation", { name: "Audit views" }));
    expect(tabs.getByRole("link", { name: "Detection controls" })).toHaveAttribute(
      "aria-current",
      "page",
    );
    const table = within(screen.getByTestId("detection-history-table"));
    expect(table.getByText("no Office in this org")).toBeInTheDocument();
    expect(table.getByRole("link", { name: "rule.office_spawns_script_host" })).toHaveAttribute(
      "href",
      "/rules/rule.office_spawns_script_host",
    );
    expect(table.getByText(SUPPRESSION)).toBeInTheDocument();
    expect(table.getAllByText("cg_api")).toHaveLength(2);

    const read = readUrls(fetchMock).find((u) => u.pathname === "/v1/detection-history");
    expect(read?.searchParams.get("object_kind")).toBe("suppression");
    expect(read?.searchParams.get("object_id")).toBe(SUPPRESSION);
    expect(read?.searchParams.get("since")).toBe("2026-12-01T00:00:00Z");
    const i = readUrls(fetchMock).findIndex((u) => u.pathname === "/v1/detection-history");
    const headers = new Headers(fetchMock.mock.calls[i]?.[1]?.headers);
    expect(headers.get("cookie")).toBe("cgsess=tok-sd005");
    expect(headers.get("x-forwarded-for")).toBe("198.51.100.4, 10.0.0.2");

    const filter = within(
      screen.getByRole("form", { name: "Filter the detection controls' history" }),
    );
    expect(filter.getByRole("combobox", { name: "Object" })).toHaveValue("suppression");
    const next = screen.getByRole("link", { name: "Next page" });
    const href = new URL(next.getAttribute("href") ?? "", "https://soc.example");
    expect(href.searchParams.get("view")).toBe("detection");
    expect(href.searchParams.get("cursor")).toBe("bmV4dA");
    expect(href.searchParams.get("object_kind")).toBe("suppression");
  });

  test("a filter the api would refuse is not sent", async () => {
    reads("admin");
    await page({ view: "detection", object_kind: "incident", object_id: "x y" });
    const read = readUrls(fetchMock).find((u) => u.pathname === "/v1/detection-history");
    expect(read?.searchParams.has("object_kind")).toBe(false);
    expect(read?.searchParams.has("object_id")).toBe(false);
  });

  test.each(["analyst", "viewer"])("a %s does not reach it, and reads nothing", async (role) => {
    reads(role);
    await expect(page({ view: "detection" })).rejects.toThrow("not found");
    expect(readUrls(fetchMock).map((u) => u.pathname)).toEqual(["/v1/auth/session"]);
  });

  test("the api's 503 shows that the view is unavailable", async () => {
    reads("admin", { "/v1/detection-history": [503, { error: "unavailable" }] });
    await page({ view: "detection" });
    expect(screen.getByRole("alert")).toHaveTextContent("The audit view is unavailable");
  });
});
