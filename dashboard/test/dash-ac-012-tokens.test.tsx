import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import TokensPage from "../app/tokens/page";
import { TokensAdmin } from "../src/components/tokens-admin";
import type { TokenItem } from "../src/lib/api/tokens";
import { type Answer, answerByPath, readUrls } from "./helpers/api-routes";

// SPEC-026 §Operational §9, phase 3: `/tokens`, for admins — the list, a new token for one use or
// several shown once with a warning that it will not be shown again, its withdrawal, and the
// agents it enrolled. dash_ac_012, its token half: a new token is shown on the page that issued
// it and nowhere else, and a reload does not show it.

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

const ACTIVE = "dddddddd-4444-4444-8444-444444444444";
const WITHDRAWN = "eeeeeeee-5555-4555-8555-555555555555";
const NEW_ID = "ffffffff-6666-4666-8666-666666666666";
const TOKEN = "dG9rZW4tZm9yLWRhc2gtYWMtMDEyLW9ubHktdGVzdA";

const TOKENS: TokenItem[] = [
  {
    token_id: ACTIVE,
    max_uses: 50,
    uses: 3,
    issued_at: "2026-11-30T08:00:00.000Z",
    expires_at: "2026-12-07T08:00:00.000Z",
    withdrawn_at: null,
    state: "active",
  },
  {
    token_id: WITHDRAWN,
    max_uses: 1,
    uses: 0,
    issued_at: "2026-11-29T08:00:00.000Z",
    expires_at: "2026-11-29T08:15:00.000Z",
    withdrawn_at: "2026-11-29T08:05:00.000Z",
    state: "withdrawn",
  },
];

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

function answer(status: number, body?: unknown) {
  fetchMock.mockResolvedValueOnce(
    new Response(body === undefined ? null : JSON.stringify(body), { status }),
  );
}

const setItem = vi.spyOn(Storage.prototype, "setItem");
const pushState = vi.spyOn(window.history, "pushState");
const replaceState = vi.spyOn(window.history, "replaceState");

/** The token is nowhere but the view: not in the address or the history, the browser's cookies
 *  or storage, a navigation of the router, or a request's URL. */
function tokenNowhereElse() {
  expect(window.location.href).not.toContain(TOKEN);
  expect(document.cookie).not.toContain(TOKEN);
  expect(setItem).not.toHaveBeenCalled();
  expect(JSON.stringify(Object.entries(sessionStorage))).not.toContain(TOKEN);
  expect(JSON.stringify(Object.entries(localStorage))).not.toContain(TOKEN);
  for (const spy of [pushState, replaceState, router.push]) {
    for (const args of spy.mock.calls) expect(JSON.stringify(args)).not.toContain(TOKEN);
  }
  for (const [url] of fetchMock.mock.calls) expect(String(url)).not.toContain(TOKEN);
}

beforeEach(() => {
  fetchMock.mockReset();
  router.push.mockReset();
  router.refresh.mockReset();
  setItem.mockClear();
  vi.stubGlobal("fetch", fetchMock);
  window.history.replaceState(null, "", "/tokens");
  pushState.mockClear();
  replaceState.mockClear();
  jar.header = "__Host-cgsess=tok-012t; __Host-cgcsrf=csrf-012t";
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const admin = (items: TokenItem[] = TOKENS) =>
  render(<TokensAdmin page={{ items, next_cursor: null }} cursor={undefined} />);

const row = (tokenId: string) => {
  const tr = screen.getByText(tokenId).closest("tr");
  if (!tr) throw new Error(`no row for ${tokenId}`);
  return within(tr);
};

const lastCall = () => {
  const [url, init] = fetchMock.mock.calls.at(-1) ?? [];
  return {
    url: String(url),
    body: init?.body === undefined ? undefined : JSON.parse(String(init.body)),
  };
};

const ISSUED = {
  token_id: NEW_ID,
  token: TOKEN,
  max_uses: 1,
  expires_at: "2026-11-30T09:15:00.000Z",
};

describe("dash_ac_012 — a token, shown once", () => {
  test("a new token is shown on the page that issued it, with its warning, and nowhere else", async () => {
    answer(201, ISSUED);
    const view = admin();
    fireEvent.click(screen.getByRole("button", { name: "Issue token" }));

    const shown = await screen.findByLabelText("Enrollment token");
    expect(shown).toHaveValue(TOKEN);
    expect(screen.getByText(/will not be shown again/)).toBeInTheDocument();
    expect(screen.getByText(/one use/)).toBeInTheDocument();
    expect(lastCall()).toEqual({ url: "/api/enrollment-tokens", body: { uses: 1 } });
    expect(router.refresh).toHaveBeenCalled();
    tokenNowhereElse();

    // The list the server renders again after the issue keeps it.
    view.rerender(
      <TokensAdmin page={{ items: [...TOKENS], next_cursor: null }} cursor={undefined} />,
    );
    expect(screen.getByLabelText("Enrollment token")).toHaveValue(TOKEN);

    // Done: it is gone.
    fireEvent.click(screen.getByRole("button", { name: "Done" }));
    expect(screen.queryByLabelText("Enrollment token")).toBeNull();
    expect(document.body.innerHTML).not.toContain(TOKEN);
  });

  test("a reload does not show it", async () => {
    answer(201, ISSUED);
    admin();
    fireEvent.click(screen.getByRole("button", { name: "Issue token" }));
    await screen.findByLabelText("Enrollment token");
    cleanup();
    admin();
    expect(screen.queryByLabelText("Enrollment token")).toBeNull();
    expect(document.body.innerHTML).not.toContain(TOKEN);
    tokenNowhereElse();
  });

  test("the list shows no token, only its id", () => {
    admin();
    expect(screen.queryByLabelText("Enrollment token")).toBeNull();
    expect(screen.getByText(ACTIVE)).toBeInTheDocument();
  });
});

describe("/tokens — the controls", () => {
  test("a token for several uses posts its uses and hours", async () => {
    answer(201, { ...ISSUED, max_uses: 50, expires_at: "2026-12-07T09:00:00.000Z" });
    admin();
    fireEvent.click(screen.getByRole("radio", { name: "Several uses" }));
    fireEvent.change(screen.getByLabelText("Uses"), { target: { value: "50" } });
    fireEvent.change(screen.getByLabelText("Hours"), { target: { value: "168" } });
    fireEvent.click(screen.getByRole("button", { name: "Issue token" }));
    expect(await screen.findByLabelText("Enrollment token")).toHaveValue(TOKEN);
    expect(screen.getByText(/50 uses/)).toBeInTheDocument();
    expect(lastCall()).toEqual({ url: "/api/enrollment-tokens", body: { uses: 50, hours: 168 } });
  });

  test.each([
    ["1", "24"],
    ["1001", "24"],
    ["50", "0"],
    ["50", "169"],
    ["5.5", "24"],
    ["", "24"],
  ])("%s uses for %s hours is not sent", (uses, hours) => {
    admin();
    fireEvent.click(screen.getByRole("radio", { name: "Several uses" }));
    fireEvent.change(screen.getByLabelText("Uses"), { target: { value: uses } });
    fireEvent.change(screen.getByLabelText("Hours"), { target: { value: hours } });
    const issue = screen.getByRole("button", { name: "Issue token" });
    expect(issue).toBeDisabled();
    fireEvent.click(issue);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test("each token's state, uses and times; the agents it enrolled", () => {
    admin();
    const active = row(ACTIVE);
    expect(active.getByText("Active")).toBeInTheDocument();
    expect(active.getByText("3 / 50")).toBeInTheDocument();
    expect(active.getByText("2026-12-07")).toBeInTheDocument();
    expect(active.getByRole("link", { name: "Agents enrolled" })).toHaveAttribute(
      "href",
      `/agents?token_id=${ACTIVE}`,
    );
    const withdrawn = row(WITHDRAWN);
    expect(withdrawn.getByText("Withdrawn")).toBeInTheDocument();
    expect(withdrawn.getByText("T08:05:00.000Z")).toBeInTheDocument();
  });

  test("a withdrawal posts to its handler and reloads the list; a withdrawn token has none", async () => {
    admin();
    expect(row(WITHDRAWN).queryByRole("button", { name: "Withdraw" })).toBeNull();
    answer(204);
    fireEvent.click(row(ACTIVE).getByRole("button", { name: "Withdraw" }));
    await vi.waitFor(() => expect(router.refresh).toHaveBeenCalled());
    expect(lastCall()).toEqual({ url: `/api/enrollment-tokens/${ACTIVE}/withdraw`, body: {} });
  });

  test.each([
    [409, "already_withdrawn", "The token is already withdrawn", true],
    [404, "not_found", "The token no longer exists", false],
    [503, "unavailable", "The service is unavailable", false],
  ])("a withdrawal's %i %s says why", async (status, error, message, reload) => {
    admin();
    answer(status, { error });
    fireEvent.click(row(ACTIVE).getByRole("button", { name: "Withdraw" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(message);
    expect(router.refresh).toHaveBeenCalledTimes(reload ? 1 : 0);
  });

  test("an issue whose answer cannot be read says so, and shows no token", async () => {
    admin();
    answer(201, { token_id: NEW_ID, max_uses: 1 });
    fireEvent.click(screen.getByRole("button", { name: "Issue token" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "A token was issued but its answer could not be read",
    );
    expect(screen.queryByLabelText("Enrollment token")).toBeNull();
    expect(router.refresh).toHaveBeenCalled();
  });

  test("an issue's refusal says why, and shows no token", async () => {
    admin();
    answer(403, { error: "forbidden" });
    fireEvent.click(screen.getByRole("button", { name: "Issue token" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("The request was refused");
    expect(screen.queryByLabelText("Enrollment token")).toBeNull();
  });

  test("a session the api no longer holds goes to the login", async () => {
    admin();
    answer(401, { error: "unauthorized" });
    fireEvent.click(screen.getByRole("button", { name: "Issue token" }));
    await vi.waitFor(() => expect(router.push).toHaveBeenCalledWith("/login"));
  });

  test("no token: the list says so", () => {
    admin([]);
    expect(screen.getByTestId("tokens-empty")).toHaveTextContent("No tokens.");
  });
});

describe("/tokens — the page", () => {
  const session = (role: string) => ({
    user_id: "33333333-3333-3333-3333-333333333333",
    email: `${role}@dash012-tokens.test`,
    role,
  });
  function reads(role: string, tokens: Answer = [200, { items: TOKENS, next_cursor: null }]) {
    answerByPath(fetchMock, {
      "/v1/auth/session": [200, session(role)],
      "/v1/enrollment-tokens": tokens,
    });
  }
  const page = async (cursor?: string) =>
    render(await TokensPage({ searchParams: Promise.resolve(cursor ? { cursor } : {}) }));

  test("an admin's reads the list with the session alone, by its cursor", async () => {
    reads("admin");
    await page("abc");
    expect(screen.getByRole("heading", { name: "Enrollment tokens" })).toBeInTheDocument();
    const urls = readUrls(fetchMock);
    expect(urls.map((u) => `${u.pathname}${u.search}`)).toEqual([
      "/v1/auth/session",
      "/v1/enrollment-tokens?cursor=abc",
    ]);
    for (const [, init] of fetchMock.mock.calls) {
      expect(new Headers(init?.headers).get("cookie")).toBe("cgsess=tok-012t");
    }
  });

  test.each(["analyst", "viewer"])(
    "an %s's request is not found and reads no token",
    async (role) => {
      reads(role);
      await expect(page()).rejects.toThrow("not found");
      expect(readUrls(fetchMock).map((u) => u.pathname)).toEqual(["/v1/auth/session"]);
    },
  );

  test("the api's 403 is not found; a cursor it refuses goes back to the first page", async () => {
    reads("admin", [403, { error: "forbidden" }]);
    await expect(page()).rejects.toThrow("not found");
    reads("admin", [400, { error: "bad_request" }]);
    await expect(page("stale")).rejects.toThrow("redirect /tokens");
  });
});
