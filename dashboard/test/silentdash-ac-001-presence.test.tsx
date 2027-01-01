import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import AgentPage from "../app/agents/[id]/page";
import AgentsPage from "../app/agents/page";
import type { AgentDetail, AgentItem } from "../src/lib/api/agents";
import type { SilenceItem } from "../src/lib/api/silence";
import { type Answer, answerByPath } from "./helpers/api-routes";
import { silenceOf, silentAgent } from "./helpers/silence";

// silentdash_ac_001, the presence and the silences — SPEC-036 Amendment 2026-12-25 §5: the agents'
// list and an agent's page say in words whether the agent is there and since when, what kind of
// computer it is, and, on its page, its last silences and how each one ended.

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

const HOST = "aaaaaaaa-1111-4111-8111-111111111111";
const ALERT = "44444444-4444-4444-8444-444444444444";
const INCIDENT = "11111111-1111-4111-8111-111111111111";
const SEEN = "2026-12-25T08:00:00.000Z";

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));
const session = (role: string): Answer => [
  200,
  { user_id: "33333333-3333-3333-3333-333333333333", email: `${role}@silentdash.test`, role },
];
const listed = (items: unknown[]): Answer => [200, { items, next_cursor: null }];
const text = (el: Element) => (el.textContent ?? "").replace(/\s+/g, " ").trim();

async function listRow(over: Partial<AgentItem>): Promise<HTMLElement> {
  answerByPath(fetchMock, {
    "/v1/auth/session": session("analyst"),
    "/v1/agents": listed([silentAgent(over)]),
  });
  render(await AgentsPage({ searchParams: Promise.resolve({}) }));
  return screen.getByTestId("agent-row");
}

async function agentPage(over: Partial<AgentDetail> = {}, role = "analyst"): Promise<void> {
  answerByPath(fetchMock, {
    "/v1/auth/session": session(role),
    [`/v1/agents/${HOST}`]: [200, silentAgent(over)],
    "/v1/response/orders": listed([]),
  });
  render(
    await AgentPage({ params: Promise.resolve({ id: HOST }), searchParams: Promise.resolve({}) }),
  );
}
const region = (name: string) => screen.getByRole("region", { name });

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  jar.header = "__Host-cgsess=tok-sd1; __Host-cgcsrf=csrf-sd1";
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("silentdash_ac_001 — the presence, in words", () => {
  test.each([
    ["reporting", "Reporting", "last heard"],
    ["asleep", "Asleep", "since"],
    ["shut_down", "Shut down", "since"],
    ["stopped", "Agent stopped", "since"],
    ["silent", "Silent without a goodbye", "since"],
  ] as const)(
    "%s reads %s, with its time, in the list and on the page",
    async (presence, words, when) => {
      const row = await listRow({ presence });
      expect(within(row).getByTestId("presence")).toHaveTextContent(words);
      expect(text(row)).toContain(`${when} ${SEEN}`);
      cleanup();
      await agentPage({ presence });
      expect(within(region("Presence")).getByTestId("presence")).toHaveTextContent(words);
      expect(text(region("Presence"))).toContain(`${when} ${SEEN}`);
    },
  );

  test("an agent never heard reads Never reported, with no time", async () => {
    const row = await listRow({ presence: "never", last_seen: null });
    expect(within(row).getByTestId("presence")).toHaveTextContent("Never reported");
    expect(text(row)).not.toMatch(/since|last heard/);
    cleanup();
    await agentPage({ presence: "never", last_seen: null });
    expect(within(region("Presence")).getByTestId("presence")).toHaveTextContent("Never reported");
  });

  test.each([
    ["asleep", /going to sleep.*screen turns off/],
    ["shut_down", /The agent said the computer was shutting down or restarting\./],
    [
      "stopped",
      /^The agent's service was told to stop, or ended itself\. A High alert is raised for one that is not back in 5 minutes\.$/,
    ],
    ["silent", /gave no reason.*power.*network.*ended the agent/],
    ["never", /enrolled/],
  ] as const)("the page explains %s", async (presence, words) => {
    await agentPage({ presence });
    expect(text(screen.getByTestId("presence-note"))).toMatch(words);
  });

  test("a revoked agent is not called silent: the server refuses what it sends", async () => {
    const revoked = { revoked_at: "2026-12-25T07:00:00.000Z", revocation_reason: "stolen" };
    const row = await listRow(revoked);
    expect(within(row).queryByTestId("presence")).toBeNull();
    expect(row).toHaveTextContent("Revoked");
    expect(row).toHaveTextContent("T08:00:00.000Z");
    cleanup();
    await agentPage(revoked, "admin");
    const presence = region("Presence");
    expect(within(presence).queryByTestId("presence")).toBeNull();
    expect(text(presence)).toMatch(/revoked.*takes nothing.*raises no alert/);
    expect(within(presence).queryByRole("button")).toBeNull();
  });

  test("each state has a glyph of its own, which a screen reader does not read", async () => {
    const glyphs = new Set<string>();
    const states = ["reporting", "asleep", "shut_down", "stopped", "silent", "never"] as const;
    for (const presence of states) {
      const mark = within(await listRow({ presence })).getByTestId("presence");
      const glyph = mark.querySelector("svg");
      expect(glyph).toHaveAttribute("aria-hidden", "true");
      glyphs.add(glyph?.innerHTML ?? "");
      cleanup();
    }
    expect(glyphs.size).toBe(states.length);
  });

  test("the list and the page say what kind of computer it is", async () => {
    for (const [host_kind, words] of [
      ["server", "Server"],
      ["workstation", "Workstation"],
      [null, "Kind not said"],
    ] as const) {
      expect(await listRow({ host_kind })).toHaveTextContent(words);
      cleanup();
      await agentPage({ host_kind });
      expect(region("Host")).toHaveTextContent(words);
      cleanup();
    }
  });
});

describe("silentdash_ac_001 — an agent's silences", () => {
  const rows = () => within(region("Silences")).getAllByTestId("silence-row");

  test.each<[SilenceItem["ended"], RegExp]>([
    [
      "reached_again",
      /Back, with no restart seen By the agent's own count, neither it nor the computer had started again\. The computer may have been asleep or without a network; an agent that was paused, or ended and started again within a minute of its last heartbeat, reads the same\./,
    ],
    ["windows_started", /Back after the computer started.*had been off, or was restarted/],
    ["agent_started", /Back after the agent started again.*The computer had not stopped.*ended it/],
    ["unknown", /Back, not known how/],
  ])("one that ended %s says how, when, and how long it was", async (ended, words) => {
    await agentPage({
      silences: [silenceOf({ ended, resumed_at: "2026-12-24T10:01:00.000Z" })],
    });
    const [row] = rows();
    expect(text(row as HTMLElement)).toMatch(words);
    expect(row).toHaveTextContent("2026-12-24T08:00:00.000Z");
    expect(row).toHaveTextContent("2026-12-24T10:01:00.000Z");
    expect(row).toHaveTextContent("2 h 1 min");
  });

  test("one that lasts says so; one whose agent is back, its end not recorded yet, does not", async () => {
    const lasting = silenceOf({ silent_since: SEEN });
    await agentPage({ last_seen: SEEN, silences: [lasting] });
    expect(rows()[0]).toHaveTextContent("Still silent");
    cleanup();
    const back = { presence: "reporting", last_seen: "2026-12-25T08:20:00.000Z" };
    await agentPage({ ...back, silences: [lasting] });
    expect(rows()[0]).not.toHaveTextContent("Still silent");
    expect(text(rows()[0] as HTMLElement)).toMatch(/Back.*records how it ended/);
  });

  test.each<[SilenceItem["leaving"], string]>([
    [null, "Said nothing"],
    ["stop", "Said its service was stopping"],
    ["shutdown", "Said the computer was shutting down"],
    ["suspend", "Said the computer was going to sleep"],
  ])("what the agent had said, %s, is in words", async (leaving, words) => {
    await agentPage({ silences: [silenceOf({ leaving })] });
    expect(rows()[0]).toHaveTextContent(words);
  });

  test("one that raised an alert links to it and to its incident; another says it raised none", async () => {
    await agentPage({
      silences: [
        silenceOf({ alert_id: ALERT, incident_id: INCIDENT, after_alert: true }),
        silenceOf({ silent_since: "2026-12-23T08:00:00.000Z" }),
      ],
    });
    const [raised, quiet] = rows() as [HTMLElement, HTMLElement];
    expect(within(raised).getByRole("link", { name: "Alert" })).toHaveAttribute(
      "href",
      `/alerts/${ALERT}`,
    );
    expect(within(raised).getByRole("link", { name: "Incident" })).toHaveAttribute(
      "href",
      `/incidents/${INCIDENT}`,
    );
    expect(text(raised)).toContain(
      "An alert of a detection rule, Medium or higher, came in the hour before.",
    );
    expect(within(quiet).queryByRole("link")).toBeNull();
    expect(quiet).toHaveTextContent("No alert");
    expect(text(quiet)).not.toMatch(/detection rule|hour before/);
  });

  // §3's rows: what is kept, the announced silence that ended agent_started included, and for how
  // long, from the end or from the agent's revocation.
  test("the page says which silences are kept and for how long, with none and with an announced one", async () => {
    const kept =
      "Kept here: a silence of 15 minutes or more that the agent gave no reason for, one of 5 or more after its service stopped, and any of 5 or more that ended with the agent started again while the computer had not, announced or not. No other shutdown or sleep that the agent announced is kept here. The last 20 are listed. One that raised no alert is deleted 30 days after it ended or the agent was revoked, whichever came first.";
    await agentPage({ silences: [] });
    expect(region("Silences")).toHaveTextContent("No silences.");
    expect(text(screen.getByTestId("silences-kept"))).toBe(kept);
    cleanup();
    const announced = { leaving: "shutdown", ended: "agent_started" };
    await agentPage({
      silences: [silenceOf({ ...announced, resumed_at: "2026-12-24T10:01:00.000Z" })],
    });
    expect(rows()[0]).toHaveTextContent("Said the computer was shutting down");
    expect(text(screen.getByTestId("silences-kept"))).toBe(kept);
  });
});
