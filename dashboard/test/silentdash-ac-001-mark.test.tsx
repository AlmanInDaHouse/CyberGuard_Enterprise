import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import AgentPage from "../app/agents/[id]/page";
import type { AgentDetail } from "../src/lib/api/agents";
import { type Answer, answerByPath } from "./helpers/api-routes";
import { silentAgent } from "./helpers/silence";

// silentdash_ac_001, the admin's mark — SPEC-036 Amendment 2026-12-25 §5: an agent's page says
// whether its computer counts as always on and why; an admin changes it there, by a form that says
// what the change does and does not do, and that asks for no code of the authenticator.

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

const HOST = "aaaaaaaa-1111-4111-8111-111111111111";
const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));
const text = (el: Element) => (el.textContent ?? "").replace(/\s+/g, " ").trim();

async function page(over: Partial<AgentDetail> = {}, role = "admin"): Promise<HTMLElement> {
  const session: Answer = [
    200,
    { user_id: "33333333-3333-3333-3333-333333333333", email: `${role}@silentdash.test`, role },
  ];
  answerByPath(fetchMock, {
    "/v1/auth/session": session,
    [`/v1/agents/${HOST}`]: [200, silentAgent(over)],
    "/v1/response/orders": [200, { items: [], next_cursor: null }],
  });
  render(
    await AgentPage({ params: Promise.resolve({ id: HOST }), searchParams: Promise.resolve({}) }),
  );
  return screen.getByRole("region", { name: "Presence" });
}

/** The page's form, open, with nothing read or sent since. */
async function openForm(over: Partial<AgentDetail> = {}): Promise<HTMLElement> {
  const presence = await page(over);
  fetchMock.mockReset();
  fireEvent.click(within(presence).getByRole("button", { name: "Change" }));
  return within(presence).getByRole("form", { name: "Always on: WS-FIN-014" });
}

function posted(status: number, body?: unknown) {
  fetchMock.mockImplementationOnce(
    async () => new Response(body === undefined ? null : JSON.stringify(body), { status }),
  );
}

beforeEach(() => {
  fetchMock.mockReset();
  router.push.mockReset();
  router.refresh.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  jar.header = "__Host-cgsess=tok-sd2; __Host-cgcsrf=csrf-sd2";
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("silentdash_ac_001 — whether the computer counts as always on", () => {
  test.each<[Pick<AgentDetail, "host_kind" | "always_on">, RegExp]>([
    [{ host_kind: "server", always_on: null }, /Counts as always on: it is a server\..*15 minutes/],
    [
      { host_kind: "workstation", always_on: null },
      /Does not count as always on: it is a workstation\..*daily summary/,
    ],
    [
      { host_kind: null, always_on: null },
      /Does not count as always on: its agent has not said what kind of computer it is\./,
    ],
    [{ host_kind: "workstation", always_on: true }, /Counts as always on: an admin marked it so\./],
    [
      { host_kind: "server", always_on: false },
      /Does not count as always on: an admin marked it so/,
    ],
  ])("%j reads why, and what its silence does", async (over, words) => {
    await page(over, "analyst");
    expect(text(screen.getByTestId("always-on"))).toMatch(words);
  });

  test("an analyst reads it and cannot change it", async () => {
    const presence = await page({}, "analyst");
    expect(within(presence).getByTestId("always-on")).toBeInTheDocument();
    expect(within(presence).queryByRole("button")).toBeNull();
  });
});

describe("silentdash_ac_001 — an admin's form", () => {
  test("it says what each choice does and what none changes, and starts at the present one", async () => {
    const form = await openForm({ host_kind: "server", always_on: null });
    const radio = (name: string) => within(form).getByRole("radio", { name });
    expect(radio("As its kind says")).toBeChecked();
    expect(radio("As its kind says")).toHaveAccessibleDescription(/server.*counts as always on/i);
    expect(radio("Always on")).toHaveAccessibleDescription(/15 minutes.*Medium alert/);
    expect(radio("Not always on")).toHaveAccessibleDescription(/no alert.*daily summary/i);
    expect(text(form)).toMatch(/agent that was stopped.*another alert.*several computers/i);
    expect(text(form)).toMatch(/audit log/);
    expect(within(form).queryByLabelText(/code/i)).toBeNull();
    expect(within(form).getByRole("button", { name: "Save" })).toBeDisabled();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test.each([
    ["Always on", { always_on: null }, true],
    ["Not always on", { always_on: null }, false],
    ["As its kind says", { always_on: true }, null],
  ] as const)(
    "%s is sent as the mark, and the page reads the agent again",
    async (name, over, always_on) => {
      const form = await openForm(over);
      fireEvent.click(within(form).getByRole("radio", { name }));
      posted(204);
      fireEvent.click(within(form).getByRole("button", { name: "Save" }));
      await vi.waitFor(() => expect(router.refresh).toHaveBeenCalledTimes(1));
      const [url, init] = fetchMock.mock.calls.at(-1) ?? [];
      expect(String(url)).toBe(`/api/agents/${HOST}/always-on`);
      expect(JSON.parse(String(init?.body))).toEqual({ always_on });
      await vi.waitFor(() => expect(screen.queryByRole("form")).toBeNull());
    },
  );

  test("cancel closes it and sends nothing", async () => {
    const form = await openForm();
    fireEvent.click(within(form).getByRole("radio", { name: "Always on" }));
    fireEvent.click(within(form).getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("form")).toBeNull();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test.each([
    [409, "agent_revoked", /The agent was revoked meanwhile/, 1],
    [404, "not_found", /no longer exists/, 0],
    [403, "forbidden", /The request was refused/, 0],
    [503, "unavailable", /did not confirm the change/, 1],
  ] as const)("a %i %s says why", async (status, error, words, reloads) => {
    const form = await openForm();
    fireEvent.click(within(form).getByRole("radio", { name: "Always on" }));
    posted(status, { error });
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    expect(text(await screen.findByRole("alert"))).toMatch(words);
    expect(router.refresh).toHaveBeenCalledTimes(reloads);
  });

  test("a session the api no longer holds goes to the login", async () => {
    const form = await openForm();
    fireEvent.click(within(form).getByRole("radio", { name: "Always on" }));
    posted(401, { error: "unauthorized" });
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    await vi.waitFor(() => expect(router.push).toHaveBeenCalledWith("/login"));
  });
});
