import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import AlertPage from "../app/alerts/[id]/page";
import IncidentDetailPage from "../app/incidents/[id]/page";
import type { AlertDetail } from "../src/lib/api/detection";
import type { IncidentDetail } from "../src/lib/api/types";
import { type Answer, answerByPath, readUrls } from "./helpers/api-routes";
import { incidentSilences, silenceOf, silentAgent } from "./helpers/silence";

// silentdash_ac_001, the built-in rules — SPEC-036 Amendment 2026-12-25 §5: an alert of a built-in
// rule shows its rule without a link, since no page holds it, and says why it has no source event;
// its incident lists the agents it stands for, each a link to its page, and how each came back.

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

const AGENT = "aaaaaaaa-1111-4111-8111-111111111111";
const agentId = (n: number) => `aaaaaaaa-1111-4111-8111-${String(n).padStart(12, "0")}`;
const ALERT = "44444444-4444-4444-8444-444444444444";
const INCIDENT = "11111111-1111-4111-8111-111111111111";
const MITRE = { tactics: ["defense-evasion"], techniques: ["T1562.001"] };

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));
const session = (role: string): Answer => [
  200,
  { user_id: "33333333-3333-3333-3333-333333333333", email: `${role}@silentdash.test`, role },
];
const text = (el: Element) => (el.textContent ?? "").replace(/\s+/g, " ").trim();
const paths = () => readUrls(fetchMock).map((u) => u.pathname);

const listItem = {
  alert_id: ALERT,
  title: "Agent stopped reporting",
  severity_id: 3,
  status: "new",
  rule_id: "cg.agent_silent" as string | null,
  cg_mitre: MITRE,
  event_time: "2026-12-24T08:00:00.000Z",
  final_score: 0.6,
  revision: "1780000000000002",
  suppression_id: null,
};
const alertOf = (over: Partial<AlertDetail> = {}): AlertDetail => ({
  ...listItem,
  agent_id: AGENT,
  source_events: [],
  match_fields: {},
  user_name: null,
  withheld: [],
  suppression: null,
  ...over,
});
const incidentOf = (over: Partial<IncidentDetail> = {}): IncidentDetail => ({
  incident_id: INCIDENT,
  agent_id: AGENT,
  status: "open",
  title: "Agent stopped reporting",
  severity_id: 3,
  cg_mitre: MITRE,
  window_start: "2026-12-24T08:00:00.000Z",
  assigned_to: null,
  assignee_email: null,
  created_at: "2026-12-24T08:15:00.000Z",
  updated_at: "2026-12-24T08:15:00.000Z",
  revision: "1780000000000001",
  alerts: [listItem],
  ...over,
});

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  jar.header = "__Host-cgsess=tok-sd3; __Host-cgcsrf=csrf-sd3";
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("silentdash_ac_001 — an alert of a built-in rule", () => {
  async function page(alert: AlertDetail, role = "admin", agent: Answer = [200, silentAgent()]) {
    answerByPath(fetchMock, {
      "/v1/auth/session": session(role),
      [`/v1/alerts/${ALERT}`]: [200, alert],
      [`/v1/agents/${AGENT}`]: agent,
      // The api's answer for a rule its catalog does not hold.
      [`/v1/rules/${alert.rule_id}`]: [404, { error: "not_found" }],
    });
    render(await AlertPage({ params: Promise.resolve({ id: ALERT }) }));
  }

  test.each(["cg.agent_silent", "cg.agent_stopped"])(
    "%s is shown without a link, as one built into the server, and no rule is read",
    async (rule_id) => {
      for (const role of ["admin", "analyst", "viewer"]) {
        await page(alertOf({ rule_id }), role);
        const id = screen.getByText(rule_id);
        expect(id).toHaveAttribute("translate", "no");
        expect(id.closest("a")).toBeNull();
        expect(text(screen.getByTestId("built-in-rule"))).toMatch(
          /Built into the server.*neither turned off nor suppressed/,
        );
        expect(screen.queryByTestId("rule-unavailable")).toBeNull();
        expect(screen.queryByRole("form", { name: "Suppress similar alerts" })).toBeNull();
        expect(paths().filter((p) => p.startsWith("/v1/rules"))).toEqual([]);
        cleanup();
      }
    },
  );

  test("it says why there is no source event", async () => {
    await page(alertOf(), "viewer");
    expect(text(screen.getByTestId("no-source-event"))).toBe(
      "None: the server raised this alert itself, from the agent's silence, so there is no event of the computer's to show.",
    );
  });

  test("the agent's page, which holds the silence, is linked for those who read the agents", async () => {
    await page(alertOf(), "analyst");
    expect(screen.getByRole("link", { name: "the agent's page" })).toHaveAttribute(
      "href",
      `/agents/${AGENT}`,
    );
    cleanup();
    expect(screen.queryByTestId("stands-for")).toBeNull();
    expect(paths()).not.toContain(`/v1/agents/${AGENT}`);
    cleanup();
    await page(alertOf(), "viewer");
    expect(screen.queryByRole("link", { name: "the agent's page" })).toBeNull();
  });

  describe("of a group", () => {
    const raised = silenceOf({ alert_id: ALERT, incident_id: INCIDENT });
    const later = silenceOf({ silent_since: "2026-12-25T08:00:00.000Z" });
    const carrier: Answer = [200, silentAgent({ silences: [later, raised] })];

    test.each([
      ["cg.agent_silent", "6 agents stopped reporting at once"],
      ["cg.agent_stopped", "12 agents were stopped at once"],
    ])(
      "%s, %s: it stands for all of them, and links to the incident that lists them",
      async (rule_id, title) => {
        const n = title.split(" ")[0];
        for (const role of ["admin", "analyst"]) {
          await page(alertOf({ rule_id, title }), role, carrier);
          expect(text(screen.getByTestId("stands-for"))).toBe(
            `${n} computers, not one. Its incident lists them, each with how its silence ended.`,
          );
          expect(screen.getByRole("link", { name: "Its incident" })).toHaveAttribute(
            "href",
            `/incidents/${INCIDENT}`,
          );
          expect(text(screen.getByTestId("no-source-event"))).toBe(
            "None: the server raised this alert itself, from the agents' silence, so there is no event of the computers' to show.",
          );
          // The one agent the alert names is not shown as the only one.
          expect(screen.queryByRole("link", { name: "the agent's page" })).toBeNull();
          expect(text(screen.getByTestId("matched-attributes"))).toBe(
            `Agent${AGENT} One of the ${n}, the one the alert is kept under.`,
          );
          cleanup();
        }
      },
    );

    const title = "6 agents stopped reporting at once";

    test("a viewer, who does not read the agents, is told it is several, and none is read", async () => {
      await page(alertOf({ title }), "viewer", carrier);
      expect(text(screen.getByTestId("stands-for"))).toBe(
        "6 computers, not one. An admin or an analyst reads which in its incident.",
      );
      expect(within(screen.getByTestId("stands-for")).queryByRole("link")).toBeNull();
      expect(paths()).not.toContain(`/v1/agents/${AGENT}`);
    });

    test.each<[string, Answer]>([
      ["could not be read", [503, { error: "unavailable" }]],
      ["has too many silences since", [200, silentAgent({ silences: [later] })]],
    ])("whose agent %s, it says where the incident is", async (_why, agent) => {
      await page(alertOf({ title }), "analyst", agent);
      expect(text(screen.getByTestId("stands-for"))).toBe(
        "6 computers, not one. Its incident, of the same title among the incidents, lists them, each with how its silence ended.",
      );
      expect(screen.getByRole("link", { name: "the incidents" })).toHaveAttribute(
        "href",
        "/incidents",
      );
    });

    test("a rule file's alert whose title reads the same is of one agent", async () => {
      await page(alertOf({ title, rule_id: "rule.x", source_events: [ALERT] }), "analyst");
      expect(screen.queryByTestId("stands-for")).toBeNull();
      expect(paths()).not.toContain(`/v1/agents/${AGENT}`);
    });
  });

  test("an alert of a rule file keeps its link and its events", async () => {
    const event = "55555555-5555-4555-8555-555555555555";
    await page(alertOf({ rule_id: "rule.office_spawns_script_host", source_events: [event] }));
    expect(screen.getByRole("link", { name: "rule.office_spawns_script_host" })).toHaveAttribute(
      "href",
      "/rules/rule.office_spawns_script_host",
    );
    expect(screen.getByText(event)).toBeInTheDocument();
    expect(screen.queryByTestId("no-source-event")).toBeNull();
    expect(screen.queryByTestId("built-in-rule")).toBeNull();
    expect(paths()).toContain("/v1/rules/rule.office_spawns_script_host");
  });
});

describe("silentdash_ac_001 — the incident of a silence", () => {
  async function page(role: string, silences: Answer, incident = incidentOf(), tab?: string) {
    answerByPath(fetchMock, {
      "/v1/auth/session": session(role),
      "/v1/events/timeline": [200, { items: [], next_cursor: null }],
      [`/v1/incidents/${INCIDENT}`]: [200, incident],
      [`/v1/incidents/${INCIDENT}/events`]: [
        200,
        { incident_id: INCIDENT, events: [], missing_cited_events: 0 },
      ],
      [`/v1/incidents/${INCIDENT}/playbook-executions`]: [
        200,
        { incident_id: INCIDENT, executions: [] },
      ],
      [`/v1/incidents/${INCIDENT}/silences`]: silences,
      "/v1/users/assignable": [200, { items: [], next_cursor: null }],
      [`/v1/agents/${AGENT}`]: [200, silentAgent()],
    });
    render(
      await IncidentDetailPage({
        params: Promise.resolve({ id: INCIDENT }),
        searchParams: Promise.resolve({ tab }),
      }),
    );
  }
  const raised = { alert_id: ALERT, incident_id: INCIDENT };
  const GROUP = incidentSilences(INCIDENT, [
    { ...silenceOf(raised), agent_id: agentId(3), hostname: null },
    {
      ...silenceOf({ ...raised, ended: "reached_again", resumed_at: "2026-12-24T09:00:00.000Z" }),
      agent_id: agentId(1),
      hostname: "SRV-1",
    },
    {
      ...silenceOf({
        ...raised,
        ended: "windows_started",
        resumed_at: "2026-12-24T09:01:00.000Z",
        after_alert: true,
      }),
      agent_id: agentId(2),
      hostname: "WS-2",
    },
  ]);
  const agents = () => screen.getByRole("region", { name: "Agents" });

  test.each(["admin", "analyst"])(
    "a group's lists its agents for an %s, each a link, and how each came back",
    async (role) => {
      const title = "3 agents stopped reporting at once";
      await page(role, [200, GROUP], incidentOf({ title }));
      expect(text(screen.getByTestId("silences-summary"))).toBe("1 of 3 agents is still away.");
      const rows = within(agents()).getAllByTestId("silence-row");
      expect(rows).toHaveLength(3);
      for (const [i, name, id, words] of [
        [0, agentId(3), agentId(3), /Still silent/],
        [1, "SRV-1", agentId(1), /Back, with no restart seen/],
        [
          2,
          "WS-2",
          agentId(2),
          /Back after the computer started.*An alert of a detection rule, Medium or higher, came in the hour before\.$/,
        ],
      ] as const) {
        const row = rows[i] as HTMLElement;
        expect(within(row).getByRole("link", { name })).toHaveAttribute("href", `/agents/${id}`);
        expect(text(row)).toMatch(words);
      }
    },
  );

  test.each([undefined, "timeline"])(
    "a group's Host panel says its host is one of several (tab %s)",
    async (tab) => {
      const title = "3 agents stopped reporting at once";
      await page("analyst", [200, GROUP], incidentOf({ title }), tab);
      const host = screen.getByRole("region", { name: "Host" });
      expect(within(host).getByRole("heading")).toHaveTextContent(/^One of 3 hosts$/);
      expect(text(within(host).getByTestId("host-of-group"))).toBe(
        "The one the alert is kept under. The Overview tab lists them under Agents.",
      );
    },
  );

  test("of one agent, it says how that silence ended, and its host is the only one", async () => {
    await page("analyst", [200, incidentSilences(INCIDENT, GROUP.silences.slice(1, 2))]);
    expect(within(agents()).getAllByTestId("silence-row")).toHaveLength(1);
    expect(text(agents())).toMatch(/SRV-1.*Back, with no restart seen/);
    const host = screen.getByRole("region", { name: "Host" });
    expect(within(host).getByRole("heading")).toHaveTextContent(/^Host$/);
    expect(within(host).queryByTestId("host-of-group")).toBeNull();
  });

  test.each([
    [{ total: 201, away: 201 }, "None of the 201 agents is back. The first 3 are listed."],
    [{ total: 3, away: 0 }, "All 3 agents are back."],
    [{ total: 3, away: 2 }, "2 of 3 agents are still away."],
  ])("%j reads %s", async (over, words) => {
    await page("analyst", [200, incidentSilences(INCIDENT, GROUP.silences, over)]);
    expect(text(screen.getByTestId("silences-summary"))).toBe(words);
  });

  test.each([
    ["Agent stopped reporting", "agent's", "computer's"],
    ["3 agents stopped reporting at once", "agents'", "computers'"],
  ])("%s: it says why it has no events", async (title, agent, computer) => {
    await page("analyst", [200, GROUP], incidentOf({ title }));
    expect(screen.getByRole("region", { name: "Events" })).toHaveTextContent(
      `No events: the server raised this alert itself, from the ${agent} silence, so there is no event of the ${computer} to show.`,
    );
  });

  test("agents the api could not answer do not hide the incident", async () => {
    for (const answer of [
      [503, { error: "unavailable" }],
      [404, { error: "not_found" }],
    ] as Answer[]) {
      await page("analyst", answer);
      expect(agents()).toHaveTextContent("The agents could not be read.");
      expect(screen.getByTestId("incident-detail")).toBeInTheDocument();
      cleanup();
    }
  });

  test("a viewer, who does not read the agents, makes no request for them", async () => {
    await page("viewer", [200, GROUP]);
    expect(screen.queryByRole("region", { name: "Agents" })).toBeNull();
    expect(paths()).not.toContain(`/v1/incidents/${INCIDENT}/silences`);
  });

  test("an incident of a rule file asks for none, and its empty events are as before", async () => {
    await page(
      "admin",
      [200, GROUP],
      incidentOf({ alerts: [{ ...listItem, rule_id: "rule.office_spawns_script_host" }] }),
    );
    expect(paths()).not.toContain(`/v1/incidents/${INCIDENT}/silences`);
    expect(screen.queryByRole("region", { name: "Agents" })).toBeNull();
    expect(text(screen.getByRole("region", { name: "Events" }))).toMatch(/No events\.$/);
  });
});
