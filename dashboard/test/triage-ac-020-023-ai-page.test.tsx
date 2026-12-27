import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import AiPage from "../app/ai/page";
import type { AiState } from "../src/lib/api/ai";
import { FIGURES, aiOf, aiOff, posted, session } from "./helpers/ai";
import { type Answer, answerByPath } from "./helpers/api-routes";

// triage_ac_020 and triage_ac_023, their parts in the dashboard (SPEC-039 §Operational §11 and §13):
// in a version whose AI has not passed its evaluation the page says so, and the switch can only be
// turned off; while the date of a removed key runs, the page says on which day what was kept is
// deleted, and how to keep it.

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

const NOT_PASSED = "This version's AI has not passed its evaluation";
const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

beforeEach(() => {
  fetchMock.mockReset();
  router.refresh.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  jar.header = "__Host-cgsess=tok-020; __Host-cgcsrf=csrf-020";
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

async function page(role: string, state: AiState, more: Record<string, Answer> = {}) {
  answerByPath(fetchMock, {
    "/v1/auth/session": session(role),
    "/v1/ai": [200, role === "admin" ? state : { ...state, admin: null }],
    ...more,
  });
  render(await AiPage());
}

const off = () => screen.queryByRole("button", { name: "Turn the triage off" });
const onForm = () => screen.queryByRole("form", { name: "Turn the triage on" });

describe("triage_ac_020 — a version whose AI has not passed", () => {
  const unpassed: Partial<AiState> = {
    passed: false,
    on: false,
    state: "not_passed",
    evaluation: null,
    model_is_the_evaluated: null,
  };

  test.each(["analyst", "admin"])(
    "triage_ac_020 (the page): it says its sentence to an %s",
    async (role) => {
      await page(role, aiOf(unpassed));
      expect(document.body).toHaveTextContent(NOT_PASSED);
      expect(onForm()).toBeNull();
    },
  );

  test("triage_ac_020 (a record that misses the bar): it says its sentence and shows the figures", async () => {
    await page(
      "admin",
      aiOf({
        ...unpassed,
        evaluation: {
          date: "2027-01-15",
          model: "clef-flash-1",
          figures: { ...FIGURES, attacks: { total: 40, marked: 17, not_sent: 3 } },
        },
      }),
    );
    expect(document.body).toHaveTextContent(NOT_PASSED);
    expect(screen.getByRole("region", { name: "Evaluation" })).toHaveTextContent(
      "17 of 40 (42.5%)",
    );
    expect(onForm()).toBeNull();
  });

  test("triage_ac_020 (the switch): an admin can only turn it off, with one press and no code", async () => {
    await page("admin", aiOf(unpassed), {
      "/api/ai/switch": [200, { on: false, at: "2027-01-26T10:00:00.000Z" }],
    });
    expect(onForm()).toBeNull();
    fireEvent.click(off() as HTMLElement);
    await waitFor(() => expect(router.refresh).toHaveBeenCalledTimes(1));
    expect(posted(fetchMock, "/api/ai/switch")).toEqual([{ on: false }]);
  });

  test("triage_ac_020 (never turned on): there is nothing to turn off either", async () => {
    await page("admin", aiOff({ ...unpassed, switched: null }));
    expect(off()).toBeNull();
    expect(onForm()).toBeNull();
  });

  test("triage_ac_020 (passed): the page does not say it, and the switch can be turned on", async () => {
    await page("admin", aiOff());
    expect(document.body).not.toHaveTextContent(NOT_PASSED);
    expect(onForm()).not.toBeNull();
  });
});

describe("triage_ac_023 — the key removed", () => {
  const removal = { removed_at: "2027-01-15T09:00:00.000Z", deleted_on: "2027-02-14" };

  test.each(["analyst", "admin"])(
    "triage_ac_023 (the page): an %s reads the day of the deletion and how to keep what was kept",
    async (role) => {
      // As the api answers once the server has started with no container of the AI.
      await page(role, aiOf({ state: "no_sender", state_since: null, on: false, removal }));
      const notice = screen.getByTestId("ai-removal");
      expect(notice).toHaveTextContent("key was removed");
      expect(notice).toHaveTextContent("2027-01-15");
      expect(notice).toHaveTextContent("2027-02-14");
      expect(notice).toHaveTextContent(/putting the key back before (it|that day) keeps it/i);
      expect(onForm()).toBeNull();
      // An admin had turned it on, and the page does not say that it is on.
      const state = screen.getByRole("region", { name: "State" });
      expect(state).toHaveTextContent(/no key for it/);
      expect(state).toHaveTextContent(/turned the triage on.*It does not run now/);
      expect(state).not.toHaveTextContent(/The triage is on/);
    },
  );

  test("triage_ac_023 (no date): without one the page says nothing of it", async () => {
    await page("admin", aiOf());
    expect(screen.queryByTestId("ai-removal")).toBeNull();
    expect(within(document.body).queryByText(/key was removed/)).toBeNull();
  });
});
