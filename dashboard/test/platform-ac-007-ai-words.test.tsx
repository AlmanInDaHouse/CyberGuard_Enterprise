import "@testing-library/jest-dom/vitest";
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import AgentPage from "../app/agents/[id]/page";
import AiPage from "../app/ai/page";
import { EventExplorer } from "../src/components/event-explorer";
import type { ExplorerEvent } from "../src/lib/api/events";
import { AGENT, aiOf, eventOf, notRated, session } from "./helpers/ai";
import { type Answer, answerByPath } from "./helpers/api-routes";
import { agentOf } from "./helpers/response";

// SPEC-042 platform_ac_007 (the AI leaves Linux out), the dashboard's half: §Data contracts §6 and the
// two rows of §Operational §4 that come with part B. The reason has words, offers no copy, and is no
// warning on a computer's page.

const jar = vi.hoisted(() => ({ header: "" }));
vi.mock("next/headers", () => ({
  cookies: async () => new RequestCookies(new Headers({ cookie: jar.header })),
  headers: async () => new Headers(),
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

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  jar.header = "__Host-cgsess=tok-ai; __Host-cgcsrf=csrf-ai";
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const SENTENCE = "The AI rates the events of Windows alone. Nothing was sent.";

/** A refused logon of Linux by SSH, as the api answers its row. */
const linuxLogon = (n: number): ExplorerEvent => ({
  ...eventOf(n),
  class_uid: 3002,
  process_pid: null,
  process_uid: null,
  process_name: null,
  image_file_name: null,
  process_parent_pid: null,
  src_ip: "192.0.2.42",
  user_uid: "1000",
  user_name: "platform.linux",
  user_domain: "-",
  status_code: "",
  status_detail: "",
  auth_protocol: "password",
  src_hostname: "",
  logon_type_id: 10,
  status_id: 2,
  auth_protocol_id: 99,
  logon_service: "ssh",
  logon_outcome: "wrong_credential",
});

describe("platform_ac_007: the mark", () => {
  test("platform_ac_007 (the mark): it says why, and offers no copy to whoever may ask for one", async () => {
    answerByPath(fetchMock, {
      "/api/events/search": [200, { items: [linuxLogon(1), eventOf(2)], next_cursor: null }],
      "/api/ai/marks": [
        200,
        { marks: [notRated(1, "other_platform"), notRated(2, "vendor_refused")] },
      ],
    });
    render(<EventExplorer userRole="admin" />);
    fireEvent.click(screen.getByRole("button", { name: "Search" }));
    await screen.findAllByText("AI: not rated");
    const [linux, windows] = screen.getAllByTestId("explorer-row") as [HTMLElement, HTMLElement];
    expect(linux).toHaveTextContent("platform.linux");
    expect(within(linux).getByTestId("ai-mark")).toHaveTextContent(SENTENCE);
    const copy = { name: /what was sent/i };
    expect(within(linux).queryByRole("button", copy)).toBeNull();
    expect(within(windows).getByRole("button", copy)).toBeInTheDocument();
  });

  test("platform_ac_007 (the page AI): it counts the reason as any other", async () => {
    answerByPath(fetchMock, {
      "/v1/auth/session": session("analyst"),
      "/v1/ai": [200, { ...aiOf({ not_rated: { cut: 3, other_platform: 1200 } }), admin: null }],
    });
    render(await AiPage());
    const counts = screen.getByRole("region", { name: "Not rated in the last 7 days" });
    const rows = within(counts).getAllByRole("listitem");
    expect(rows).toHaveLength(2);
    expect(rows[0]).toHaveTextContent(`1,200${SENTENCE}`);
  });
});

describe("platform_ac_007: a computer's page", () => {
  const agentPage = async (not_rated: Record<string, number>) => {
    const total = Object.values(not_rated).reduce((sum, n) => sum + n, 0);
    const answer: Answer = [200, { days: 7, total, not_rated }];
    answerByPath(fetchMock, {
      "/v1/auth/session": session("analyst"),
      [`/v1/agents/${AGENT}`]: [200, agentOf({ agent_id: AGENT })],
      "/v1/response/orders": [200, { items: [], next_cursor: null }],
      [`/api/ai/agents/${AGENT}`]: answer,
    });
    render(
      await AgentPage({
        params: Promise.resolve({ id: AGENT }),
        searchParams: Promise.resolve({}),
      }),
    );
    await act(() => new Promise((r) => setTimeout(r, 30)));
  };

  test("platform_ac_007 (a computer): all of that reason, and the page has the sentence and no warning", async () => {
    await agentPage({ other_platform: 90 });
    expect(screen.getByText(SENTENCE)).toBeInTheDocument();
    expect(screen.queryByTestId("agent-not-rated")).toBeNull();
    expect(document.body).not.toHaveTextContent(/did not rate/);
  });

  test("platform_ac_007 (a computer): with another reason among them it warns of that one alone", async () => {
    // 90 more would make the 10 without a line too few to call the agent an old one.
    await agentPage({ other_platform: 90, unavailable: 10 });
    const warning = screen.getByTestId("agent-not-rated");
    expect(warning).toHaveTextContent("The AI did not rate 10 events of this computer");
    const reasons = within(warning).getAllByRole("listitem");
    expect(reasons).toHaveLength(1);
    expect(reasons[0]).toHaveTextContent(/^10.*no command line/);
    expect(warning).toHaveTextContent(/agent is an old one/);
    expect(warning).not.toHaveTextContent(SENTENCE);
    expect(screen.getByText(SENTENCE)).toBeInTheDocument();
  });

  test("platform_ac_007 (a computer): with none of that reason there is no sentence", async () => {
    await agentPage({ cut: 3 });
    expect(screen.getByTestId("agent-not-rated")).toHaveTextContent("The AI did not rate 3 events");
    expect(screen.queryByText(SENTENCE)).toBeNull();
  });
});
