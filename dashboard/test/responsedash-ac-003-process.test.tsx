import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import EventsPage from "../app/events/page";
import IncidentDetailPage from "../app/incidents/[id]/page";
import { type Answer, answerByPath } from "./helpers/api-routes";
import { agentOf, orderOf } from "./helpers/response";
import { NO_OTHER_CLASS } from "./helpers/timeline";

// responsedash_ac_003 (a process) — SPEC-037 §Operational §10: *End process* is on a process's
// start (class 1007, activity 1) alone, in an incident's events, in its timeline and in the
// explorer, for an admin or an analyst. Its form names the image, the pid and the host, says what
// it does not do, and sends the event's id, never a pid or a path; each 409 has its words. It warns
// of a host last seen more than 2 minutes before the page read it (Amendment 2026-12-25 (second)).

const router = vi.hoisted(() => ({ push: vi.fn(), refresh: vi.fn() }));
const jar = vi.hoisted(() => ({ header: "" }));
vi.mock("next/headers", () => ({
  cookies: async () => new RequestCookies(new Headers({ cookie: jar.header })),
  headers: async () => new Headers(),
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

const INCIDENT = "11111111-1111-4111-8111-111111111111";
const HOST = "aaaaaaaa-1111-4111-8111-111111111111";
const START = "55555555-5555-4555-8555-555555555501";
const IMAGE = "C:/Users/Public/locker.exe";

const row = (n: number, over: Record<string, unknown>) => ({
  ...NO_OTHER_CLASS,
  event_id: `55555555-5555-4555-8555-55555555550${n}`,
  agent_id: HOST,
  class_uid: 1007,
  activity_id: 1,
  event_time: "2026-12-25 10:00:00.000000000",
  process_pid: 4312,
  process_uid: "uid-locker",
  process_name: "locker.exe",
  image_file_name: IMAGE,
  process_parent_pid: 900,
  process_exit_code: null,
  ...over,
});
/** A start, an end, a connection of the same process, and a logon. */
const EVENTS = [
  row(1, {}),
  row(2, { activity_id: 2, process_exit_code: 0 }),
  row(3, { class_uid: 4001, src_ip: "10.0.0.5", dst_ip: "198.51.100.20", net_protocol: "tcp" }),
  row(4, { class_uid: 3002, process_pid: null, user_uid: "S-1-5-18", logon_type_id: 3 }),
];

const incident = {
  incident_id: INCIDENT,
  agent_id: HOST,
  status: "open",
  title: "Files encrypted",
  severity_id: 5,
  cg_mitre: { tactics: [], techniques: [] },
  window_start: "2026-12-25T10:00:00.000Z",
  assigned_to: null,
  assignee_email: null,
  created_at: "2026-12-25T10:00:00.000Z",
  updated_at: "2026-12-25T10:00:00.000Z",
  revision: "1",
  alerts: [
    {
      alert_id: "44444444-4444-4444-8444-444444444444",
      title: "Files encrypted",
      severity_id: 5,
      status: "new",
      rule_id: "rule.mass_file_rename",
      cg_mitre: null,
      event_time: "2026-12-25T10:00:00.000Z",
      final_score: 0.9,
      revision: "1",
    },
  ],
};

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

const text = (el: Element) => (el.textContent ?? "").replace(/\s+/g, " ");

function reads(role: string, agent: Answer = [200, agentOf()]) {
  const page: Answer = [200, { items: EVENTS, next_cursor: null }];
  answerByPath(fetchMock, {
    "/v1/auth/session": [200, { user_id: "u", email: `${role}@responsedash003.test`, role }],
    [`/v1/incidents/${INCIDENT}`]: [200, incident],
    [`/v1/incidents/${INCIDENT}/events`]: [
      200,
      { incident_id: INCIDENT, events: EVENTS, missing_cited_events: 0 },
    ],
    [`/v1/incidents/${INCIDENT}/playbook-executions`]: [
      200,
      { incident_id: INCIDENT, executions: [] },
    ],
    "/v1/users/assignable": [200, { items: [], next_cursor: null }],
    "/v1/events/timeline": page,
    [`/v1/agents/${HOST}`]: agent,
    "/v1/agents": agent[0] === 200 ? [200, { items: [agent[1]], next_cursor: null }] : agent,
  });
}

/** The three places the starts are listed, each rendered for a role, with what the api answers of
 *  their host; its rows by their event. */
const PLACES: [string, string, (role: string, agent?: Answer) => Promise<HTMLElement[]>][] = [
  [
    "an incident's events",
    "event-row",
    async (role, agent) => {
      reads(role, agent);
      render(await IncidentDetailPage({ params: Promise.resolve({ id: INCIDENT }) }));
      return screen.getAllByTestId("event-row");
    },
  ],
  [
    "an incident's timeline",
    "explorer-row",
    async (role, agent) => {
      reads(role, agent);
      render(
        await IncidentDetailPage({
          params: Promise.resolve({ id: INCIDENT }),
          searchParams: Promise.resolve({ tab: "timeline" }),
        }),
      );
      return screen.getAllByTestId("explorer-row");
    },
  ],
  [
    "the explorer",
    "explorer-row",
    async (role, agent) => {
      reads(role, agent);
      render(await EventsPage({ searchParams: Promise.resolve({}) }));
      fetchMock.mockResolvedValueOnce(
        new Response(JSON.stringify({ items: EVENTS, next_cursor: null }), { status: 200 }),
      );
      fireEvent.submit(screen.getByRole("form", { name: "Search the events" }));
      return screen.findAllByTestId("explorer-row");
    },
  ],
];

beforeEach(() => {
  fetchMock.mockReset();
  router.push.mockReset();
  router.refresh.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  jar.header = "__Host-cgsess=tok-rd3; __Host-cgcsrf=csrf-rd3";
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

const control = (r: HTMLElement) => within(r).queryByRole("button", { name: /^End process/ });

describe.each(PLACES)("responsedash_ac_003 — in %s", (_name, _row, show) => {
  test.each(["admin", "analyst"])(
    "End process is on the start's row alone for an %s",
    async (role) => {
      const rows = await show(role);
      expect(rows).toHaveLength(4);
      expect(rows.map((r) => control(r) !== null)).toEqual([true, false, false, false]);
      // Which process the button is for is in its name, for whoever does not see the row.
      expect(control(rows[0] as HTMLElement)).toHaveAccessibleName(
        "End process locker.exe, PID 4312",
      );
    },
  );

  test("a viewer has it on none", async () => {
    const rows = await show("viewer");
    expect(rows).toHaveLength(4);
    for (const r of rows) expect(control(r)).toBeNull();
  });

  test("its form names the image, the pid and the host, says what it does not do, and sends the event alone", async () => {
    const [start] = await show("analyst");
    fireEvent.click(control(start as HTMLElement) as HTMLElement);
    const element = screen.getByRole("form", { name: "End process locker.exe, PID 4312" });
    const form = within(element);
    const target = form.getByTestId("process-target");
    for (const part of [IMAGE, "4312", "WS-FIN-014", HOST]) expect(target).toHaveTextContent(part);
    expect(form.getByText(IMAGE)).toHaveAttribute("translate", "no");
    // The row is not translated; the words of the form may be.
    expect(form.getByText(/children/)).toBeInTheDocument();
    expect(form.getByText(/children/).closest("[translate]")).toHaveAttribute("translate", "yes");
    const says = text(element);
    expect(says).toMatch(/children go on/);
    expect(says).toMatch(/service.*Windows may start it again/);

    const confirm = form.getByRole("button", { name: "Confirm end of process" });
    expect(confirm).toBeDisabled();
    fireEvent.change(form.getByLabelText("Reason"), { target: { value: "ransomware" } });
    fireEvent.change(form.getByLabelText("Authenticator code"), { target: { value: "123456" } });
    fetchMock.mockReset();
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify(orderOf({ action: "kill" })), { status: 201 }),
    );
    fireEvent.click(confirm);
    const done = await screen.findByTestId("process-ordered");
    const [url, init] = fetchMock.mock.calls[0] ?? [];
    expect(String(url)).toBe("/api/response/kill");
    expect(JSON.parse(String(init?.body))).toEqual({
      event_id: START,
      reason: "ransomware",
      totp_code: "123456",
    });
    expect(done).toHaveTextContent(/Ordered/);
    expect(within(done).getByRole("link")).toHaveAttribute("href", `/agents/${HOST}`);
    expect(screen.queryByRole("form", { name: /End process/ })).toBeNull();
  });
});

describe.each(PLACES)("responsedash_ac_003 — a silent host in %s", (_name, _row, show) => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"], now: Date.parse("2026-12-25T10:00:30.000Z") });
  });

  /** The form's warning, on a page read at 10:00:30 and open for an hour. */
  async function warning(agent: Answer): Promise<string | null> {
    const [start] = await show("analyst", agent);
    vi.setSystemTime("2026-12-25T11:00:30.000Z");
    fireEvent.click(control(start as HTMLElement) as HTMLElement);
    const form = screen.getByRole("form", { name: "End process locker.exe, PID 4312" });
    const away = within(form).queryByTestId("hosts-away");
    return away === null ? null : text(away);
  }

  test.each([
    ["last seen 2 minutes and 1 ms before the page was read", "2026-12-25T09:58:29.999Z"],
    ["never seen", null],
  ])("a host %s has the warning", async (_n, last_seen) => {
    const says = await warning([200, agentOf({ last_seen })]);
    expect(says).toMatch(
      /When this page was read, the host had not been seen in the last 2 minutes/,
    );
    expect(says).toMatch(/expires in 15 minutes/);
  });

  test.each([
    ["exactly 2 minutes", "2026-12-25T09:58:30.000Z"],
    ["30 seconds", "2026-12-25T10:00:00.000Z"],
  ])("a host last seen %s before the page was read has none", async (_n, last_seen) => {
    expect(await warning([200, agentOf({ last_seen })])).toBeNull();
  });

  test("a page that does not know when the host was last seen says nothing of it", async () => {
    expect(await warning([503, { error: "unavailable" }])).toBeNull();
  });
});

describe("responsedash_ac_003 — the refusals", () => {
  async function opened() {
    const show = (PLACES[0] as (typeof PLACES)[number])[2];
    const [start] = await show("analyst");
    fireEvent.click(control(start as HTMLElement) as HTMLElement);
    const form = within(screen.getByRole("form", { name: /^End process/ }));
    fireEvent.change(form.getByLabelText("Reason"), { target: { value: "ransomware" } });
    fireEvent.change(form.getByLabelText("Authenticator code"), { target: { value: "123456" } });
    fetchMock.mockReset();
    return form;
  }

  test.each([
    [409, "not_a_launch", /start/],
    [409, "no_kernel_time", /earlier version/],
    [409, "no_win32_path", /drive/],
    [409, "path_too_long", /too long/],
    [409, "agent_revoked", /revoked/],
    [409, "no_channel", /version cannot take orders/],
    [409, "no_key", /without/],
    [409, "other_key", /another/],
    [409, "too_many_pending", /16 orders/],
    [404, "not_found", /event/],
  ])("a %i %s is said in words, and that the code is used up", async (status, error, words) => {
    const form = await opened();
    fetchMock.mockResolvedValueOnce(new Response(JSON.stringify({ error }), { status }));
    fireEvent.click(form.getByRole("button", { name: "Confirm end of process" }));
    const alert = await screen.findByRole("alert");
    expect(text(alert)).toMatch(words);
    expect(text(alert)).toMatch(/Nothing was ordered/);
    expect(text(alert)).toMatch(/next code/);
    expect(alert).not.toHaveTextContent(error);
    expect(form.getByLabelText("Authenticator code")).toHaveValue("");
    expect(form.getByLabelText("Reason")).toHaveValue("ransomware");
  });

  test("a refused code, too many of them and a lost answer are said as an isolation's are", async () => {
    const form = await opened();
    const confirm = form.getByRole("button", { name: "Confirm end of process" });
    for (const [status, error, words] of [
      [403, "totp_rejected", /code was not accepted/],
      [429, "rate_limited", /Too many codes/],
      [503, "unavailable", /may have been given/],
    ] as const) {
      fetchMock.mockResolvedValueOnce(new Response(JSON.stringify({ error }), { status }));
      fireEvent.click(confirm);
      await waitFor(() => expect(text(screen.getByRole("alert"))).toMatch(words));
    }
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 401 }));
    fireEvent.click(confirm);
    await waitFor(() => expect(router.push).toHaveBeenCalledWith("/login"));
  });
});

test("responsedash_ac_003: a host the page has no name for is named by its id", async () => {
  reads("analyst", [503, { error: "unavailable" }]);
  render(await IncidentDetailPage({ params: Promise.resolve({ id: INCIDENT }) }));
  const [start] = screen.getAllByTestId("event-row");
  fireEvent.click(control(start as HTMLElement) as HTMLElement);
  expect(screen.getByTestId("process-target")).toHaveTextContent(HOST);
});
