import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import AlertsPage from "../app/alerts/page";
import IncidentDetailPage from "../app/incidents/[id]/page";
import IncidentsPage from "../app/incidents/page";
import { AutoRefresh } from "../src/components/auto-refresh";
import { IncidentDetailView } from "../src/components/incident-detail";
import {
  AlertStatusControl,
  AssigneeControl,
  IncidentStatusControl,
} from "../src/components/triage-controls";
import type { IncidentDetail } from "../src/lib/api/types";
import { answerByPath, readUrls } from "./helpers/api-routes";
import { NO_OTHER_CLASS } from "./helpers/timeline";

// SPEC-026 §Operational §9, phase 2 (triage and the reads): `/incidents` with its status filter,
// its pages and a refresh every 30 seconds; an incident's detail with its assignee, its status
// and assignee controls (the picker from `GET /v1/users/assignable`), its alerts with theirs,
// its events and its playbook records; `/alerts` with its filters, pages, refresh and controls;
// a 409 on a control reloads the incident or the alert and says it changed (§9's last
// paragraph). The transitions offered are §6's; the api's checks decide.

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

const ID = "11111111-1111-1111-1111-111111111111";
const AGENT = "22222222-2222-2222-2222-222222222222";
const ALERT = "44444444-4444-4444-4444-444444444444";
const ANA = "55555555-5555-5555-5555-555555555555";
const BEA = "66666666-6666-6666-6666-666666666666";
const REVISION = "1780000000000001";

const session = (role: string) => ({
  user_id: "33333333-3333-3333-3333-333333333333",
  email: `${role}@triage.test`,
  role,
});

const alertOf = (status: string, alertId = ALERT) => ({
  alert_id: alertId,
  title: "Office spawned a script host",
  severity_id: 4,
  status,
  rule_id: "rule.office_spawns_script_host",
  cg_mitre: { tactics: ["execution"], techniques: ["T1059.001"] },
  event_time: "2026-06-01T00:00:00.000Z",
  final_score: 0.9,
  revision: "1780000000000002",
  agent_id: AGENT,
  source_events: [],
});

const incidentOf = (over: Partial<IncidentDetail> = {}): IncidentDetail => ({
  incident_id: ID,
  agent_id: AGENT,
  status: "open",
  title: "Execution activity on host",
  severity_id: 4,
  cg_mitre: { tactics: ["execution"], techniques: ["T1059.001"] },
  window_start: "2026-06-01T00:00:00.000Z",
  assigned_to: null,
  assignee_email: null,
  created_at: "2026-06-01T00:00:00.000Z",
  updated_at: "2026-06-01T00:05:00.000Z",
  revision: REVISION,
  alerts: [alertOf("new")],
  ...over,
});

const listItem = {
  incident_id: ID,
  agent_id: AGENT,
  status: "open",
  title: "Execution activity on host",
  severity_id: 4,
  cg_mitre: { tactics: ["execution"], techniques: ["T1059.001"] },
  alert_count: 1,
  window_start: "2026-06-01T00:00:00.000Z",
  updated_at: "2026-06-01T00:05:00.000Z",
  revision: REVISION,
};

const EVENTS = {
  incident_id: ID,
  events: [
    {
      class_uid: 1007,
      event_id: "77777777-7777-7777-7777-777777777777",
      agent_id: AGENT,
      activity_id: 1,
      process_pid: 4321,
      process_uid: "",
      process_name: "powershell.exe",
      image_file_name: "C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe",
      process_parent_pid: 1200,
      event_time: "2026-06-01T00:00:01.000Z",
      ...NO_OTHER_CLASS,
    },
  ],
  missing_cited_events: 0,
};

const EXECUTIONS = {
  incident_id: ID,
  executions: [
    {
      execution_id: "88888888-8888-8888-8888-888888888888",
      playbook_id: "playbook.notify_and_isolate",
      playbook_version: 2,
      status: "completed",
      started_at: "2026-06-01T00:06:00.000Z",
      finished_at: "2026-06-01T00:06:02.000Z",
      chain_head: "ab",
      steps: [
        {
          step_id: "s1",
          action: "notify",
          mode: "live",
          outcome: "ok",
          detail: "email sent",
          started_at: "2026-06-01T00:06:00.000Z",
          finished_at: "2026-06-01T00:06:01.000Z",
          link: "aa",
        },
      ],
    },
  ],
};

const ASSIGNABLE = {
  items: [
    { user_id: ANA, email: "ana@triage.test" },
    { user_id: BEA, email: "bea@triage.test" },
  ],
  next_cursor: null,
};

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

/** The detail page's reads, for a role. */
function detailRoutes(role: string, incident: IncidentDetail = incidentOf()) {
  answerByPath(fetchMock, {
    "/v1/auth/session": [200, session(role)],
    [`/v1/incidents/${ID}`]: [200, incident],
    [`/v1/incidents/${ID}/events`]: [200, EVENTS],
    [`/v1/incidents/${ID}/playbook-executions`]: [200, EXECUTIONS],
    "/v1/users/assignable": [200, ASSIGNABLE],
  });
}

const detailPage = () => IncidentDetailPage({ params: Promise.resolve({ id: ID }) });

/** The handler call a control made, and its JSON body. */
const lastPost = () => {
  const [url, init] = fetchMock.mock.calls.at(-1) ?? [];
  return {
    url: String(url),
    method: init?.method,
    body: init?.body === undefined ? undefined : JSON.parse(String(init.body)),
  };
};

const options = (select: HTMLElement) =>
  within(select)
    .getAllByRole("option")
    .map((o) => o.getAttribute("value"));

beforeEach(() => {
  fetchMock.mockReset();
  router.push.mockReset();
  router.refresh.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  jar.header = "__Host-cgsess=tok-triage; __Host-cgcsrf=csrf-triage";
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("/incidents", () => {
  test("reads the status filter and the cursor it is given, and keeps the filter in its pages", async () => {
    answerByPath(fetchMock, {
      "/v1/auth/session": [200, session("viewer")],
      "/v1/incidents": [200, { items: [listItem], next_cursor: "c2" }],
    });
    render(
      await IncidentsPage({ searchParams: Promise.resolve({ status: "open", cursor: "c1" }) }),
    );
    const read = readUrls(fetchMock).find((u) => u.pathname === "/v1/incidents");
    expect(read?.searchParams.get("status")).toBe("open");
    expect(read?.searchParams.get("cursor")).toBe("c1");
    expect(screen.getByLabelText("Status")).toHaveValue("open");
    expect(options(screen.getByLabelText("Status"))).toEqual([
      "",
      "open",
      "acknowledged",
      "investigating",
      "contained",
      "resolved",
      "false_positive",
    ]);
    const pages = screen.getByRole("navigation", { name: "Pages" });
    expect(within(pages).getByRole("link", { name: "First page" })).toHaveAttribute(
      "href",
      "/incidents?status=open",
    );
    expect(within(pages).getByRole("link", { name: "Next page" })).toHaveAttribute(
      "href",
      "/incidents?status=open&cursor=c2",
    );
    expect(screen.getAllByTestId("incident-row")).toHaveLength(1);
  });

  test("without a filter it reads every status, from the first page", async () => {
    answerByPath(fetchMock, {
      "/v1/auth/session": [200, session("viewer")],
      "/v1/incidents": [200, { items: [listItem], next_cursor: null }],
    });
    render(await IncidentsPage({ searchParams: Promise.resolve({}) }));
    const read = readUrls(fetchMock).find((u) => u.pathname === "/v1/incidents");
    expect(read?.search).toBe("");
    expect(screen.queryByRole("link", { name: "First page" })).toBeNull();
    expect(screen.queryByRole("link", { name: "Next page" })).toBeNull();
  });

  test("a status it does not know is not sent", async () => {
    answerByPath(fetchMock, {
      "/v1/auth/session": [200, session("viewer")],
      "/v1/incidents": [200, { items: [], next_cursor: null }],
    });
    render(await IncidentsPage({ searchParams: Promise.resolve({ status: "closed" }) }));
    const read = readUrls(fetchMock).find((u) => u.pathname === "/v1/incidents");
    expect(read?.searchParams.has("status")).toBe(false);
  });

  test("a cursor the api refuses returns to the filter's first page", async () => {
    answerByPath(fetchMock, {
      "/v1/auth/session": [200, session("viewer")],
      "/v1/incidents": [400, { error: "bad_request" }],
    });
    await expect(
      IncidentsPage({ searchParams: Promise.resolve({ status: "open", cursor: "forged" }) }),
    ).rejects.toThrow("redirect /incidents?status=open");
  });

  test("a refusal of the unfiltered first page is an error, not a redirect to itself", async () => {
    answerByPath(fetchMock, {
      "/v1/auth/session": [200, session("viewer")],
      "/v1/incidents": [400, { error: "bad_request" }],
    });
    await expect(IncidentsPage({ searchParams: Promise.resolve({}) })).rejects.toThrow(
      "read-API GET /v1/incidents: 400",
    );
  });

  test("refreshes every 30 seconds while it is open", async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
    answerByPath(fetchMock, {
      "/v1/auth/session": [200, session("viewer")],
      "/v1/incidents": [200, { items: [], next_cursor: null }],
    });
    const { unmount } = render(await IncidentsPage({ searchParams: Promise.resolve({}) }));
    vi.advanceTimersByTime(29_999);
    expect(router.refresh).not.toHaveBeenCalled();
    vi.advanceTimersByTime(1);
    expect(router.refresh).toHaveBeenCalledTimes(1);
    vi.advanceTimersByTime(30_000);
    expect(router.refresh).toHaveBeenCalledTimes(2);
    unmount();
    vi.advanceTimersByTime(90_000);
    expect(router.refresh).toHaveBeenCalledTimes(2);
  });
});

describe("an incident's detail", () => {
  test("reads its events, its playbook records and, for a triager, the assignable users", async () => {
    detailRoutes("analyst", incidentOf({ assigned_to: ANA, assignee_email: "ana@triage.test" }));
    render(await detailPage());
    const urls = readUrls(fetchMock);
    expect(urls[0]?.pathname).toBe("/v1/auth/session");
    expect(urls.map((u) => u.pathname).sort()).toEqual(
      [
        "/v1/auth/session",
        `/v1/incidents/${ID}`,
        `/v1/incidents/${ID}/events`,
        `/v1/incidents/${ID}/playbook-executions`,
        "/v1/users/assignable",
        // SPEC-037 §Operational §10: the incident's host, for an admin or an analyst.
        `/v1/agents/${AGENT}`,
      ].sort(),
    );
    expect(urls.find((u) => u.pathname === "/v1/users/assignable")?.search).toBe("?limit=200");
    for (const [, init] of fetchMock.mock.calls) {
      expect(new Headers(init?.headers).get("cookie")).toBe("cgsess=tok-triage");
    }

    expect(screen.getByTestId("incident-assignee")).toHaveTextContent("Assignee: ana@triage.test");
    const events = screen.getByRole("region", { name: "Events" });
    const row = within(events).getByTestId("event-row");
    expect(row).toHaveTextContent("powershell.exe");
    expect(row).toHaveTextContent("4321");
    expect(row).toHaveTextContent("1200");
    expect(row).toHaveTextContent("C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe");
    expect(row).toHaveTextContent("2026-06-01T00:00:01.000Z");
    const playbooks = screen.getByRole("region", { name: "Playbook executions" });
    const execution = within(playbooks).getByTestId("playbook-execution");
    expect(execution).toHaveTextContent("playbook.notify_and_isolate v2");
    expect(execution).toHaveTextContent("completed");
    expect(execution).toHaveTextContent("notify (live): ok");
    expect(execution).toHaveTextContent("email sent");
    expect(options(screen.getByLabelText("Assignee"))).toEqual(["", ANA, BEA]);
    expect(screen.getByLabelText("Assignee")).toHaveValue(ANA);
  });

  test("a viewer's page reads no assignable user", async () => {
    detailRoutes("viewer");
    render(await detailPage());
    expect(readUrls(fetchMock).some((u) => u.pathname === "/v1/users/assignable")).toBe(false);
  });

  test("the picker follows the assignable users' pages", async () => {
    answerByPath(fetchMock, {
      "/v1/auth/session": [200, session("admin")],
      [`/v1/incidents/${ID}`]: [200, incidentOf()],
      [`/v1/incidents/${ID}/events`]: [200, EVENTS],
      [`/v1/incidents/${ID}/playbook-executions`]: [200, EXECUTIONS],
      "/v1/users/assignable": [
        [200, { items: [ASSIGNABLE.items[0]], next_cursor: "n1" }],
        [200, { items: [ASSIGNABLE.items[1]], next_cursor: null }],
      ],
    });
    render(await detailPage());
    const reads = readUrls(fetchMock).filter((u) => u.pathname === "/v1/users/assignable");
    expect(reads.map((u) => u.search)).toEqual(["?limit=200", "?limit=200&cursor=n1"]);
    expect(options(screen.getByLabelText("Assignee"))).toEqual(["", ANA, BEA]);
  });

  test.each([
    [{ assigned_to: null, assignee_email: null }, "Assignee: unassigned"],
    [{ assigned_to: BEA, assignee_email: "bea@triage.test" }, "Assignee: bea@triage.test"],
    [{ assigned_to: BEA, assignee_email: null }, `Assignee: ${BEA}`],
  ])("shows the assignee: %o", async (over, text) => {
    detailRoutes("viewer", incidentOf(over));
    render(await detailPage());
    expect(screen.getByTestId("incident-assignee")).toHaveTextContent(text);
  });

  test("an events or playbook read the api cannot answer leaves the rest of the page", async () => {
    answerByPath(fetchMock, {
      "/v1/auth/session": [200, session("analyst")],
      [`/v1/incidents/${ID}`]: [200, incidentOf()],
      [`/v1/incidents/${ID}/events`]: [503, { error: "unavailable" }],
      [`/v1/incidents/${ID}/playbook-executions`]: [503, { error: "unavailable" }],
      "/v1/users/assignable": [503, { error: "unavailable" }],
    });
    render(await detailPage());
    expect(screen.getByRole("region", { name: "Events" })).toHaveTextContent(
      "The events could not be read.",
    );
    expect(screen.getByRole("region", { name: "Playbook executions" })).toHaveTextContent(
      "The playbook executions could not be read.",
    );
    expect(screen.getByText("The assignable users could not be read.")).toBeInTheDocument();
    expect(screen.queryByLabelText("Assignee")).toBeNull();
    expect(screen.getByLabelText("New status of the incident")).toBeInTheDocument();
    expect(screen.getByText("Office spawned a script host")).toBeInTheDocument();
  });

  test("an incident gone between its reads is not found", async () => {
    answerByPath(fetchMock, {
      "/v1/auth/session": [200, session("viewer")],
      [`/v1/incidents/${ID}`]: [200, incidentOf()],
      [`/v1/incidents/${ID}/events`]: [404, { error: "not_found" }],
      [`/v1/incidents/${ID}/playbook-executions`]: [200, EXECUTIONS],
    });
    await expect(detailPage()).rejects.toThrow("not found");
  });

  test("an incident with no events and no executions says so", () => {
    render(
      <IncidentDetailView
        incident={incidentOf()}
        events={{ incident_id: ID, events: [], missing_cited_events: 0 }}
        executions={{ incident_id: ID, executions: [] }}
      />,
    );
    expect(screen.getByRole("region", { name: "Events" })).toHaveTextContent("No events.");
    expect(screen.getByRole("region", { name: "Playbook executions" })).toHaveTextContent(
      "No playbook executions.",
    );
  });
});

describe("the incident's status control", () => {
  test.each([
    ["open", ["acknowledged", "investigating", "contained", "resolved", "false_positive"]],
    ["acknowledged", ["open", "investigating", "contained", "resolved", "false_positive"]],
    ["investigating", ["open", "acknowledged", "contained", "resolved", "false_positive"]],
    ["contained", ["open", "acknowledged", "investigating", "resolved", "false_positive"]],
    ["resolved", ["open"]],
    ["false_positive", ["open"]],
  ])("from %s it offers §6's transitions", (status, targets) => {
    render(<IncidentStatusControl incidentId={ID} status={status} revision={REVISION} />);
    expect(options(screen.getByLabelText("New status of the incident"))).toEqual(targets);
  });

  test("posts the status and the revision, then reloads", async () => {
    fetchMock.mockResolvedValueOnce(new Response("{}", { status: 200 }));
    render(<IncidentStatusControl incidentId={ID} status="open" revision={REVISION} />);
    fireEvent.change(screen.getByLabelText("New status of the incident"), {
      target: { value: "contained" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Change status" }));
    await waitFor(() => expect(router.refresh).toHaveBeenCalledTimes(1));
    expect(lastPost()).toEqual({
      url: `/api/incidents/${ID}/status`,
      method: "POST",
      body: { status: "contained", revision: REVISION },
    });
    expect(screen.queryByRole("alert")).toBeNull();
  });

  test.each([
    ["incident_changed", "The incident changed since this page read it; it has been reloaded."],
    [
      "transition_refused",
      "The incident's status changed, or does not allow this change; it has been reloaded.",
    ],
    [
      "incident_superseded",
      "An open incident of the same key holds the alerts since this one closed, so it cannot be reopened; the page has been reloaded.",
    ],
  ])("a 409 %s reloads the incident and says it changed", async (code, message) => {
    fetchMock.mockResolvedValueOnce(new Response(JSON.stringify({ error: code }), { status: 409 }));
    render(<IncidentStatusControl incidentId={ID} status="resolved" revision={REVISION} />);
    fireEvent.click(screen.getByRole("button", { name: "Change status" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(message);
    expect(router.refresh).toHaveBeenCalledTimes(1);
  });

  test.each([
    [404, "The incident no longer exists."],
    [403, "The request was refused."],
    [503, "The service is unavailable."],
  ])("a %i says so and does not reload", async (status, message) => {
    fetchMock.mockResolvedValueOnce(new Response("{}", { status }));
    render(<IncidentStatusControl incidentId={ID} status="open" revision={REVISION} />);
    fireEvent.click(screen.getByRole("button", { name: "Change status" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(message);
    expect(router.refresh).not.toHaveBeenCalled();
  });

  test("a 401 goes to the login", async () => {
    fetchMock.mockResolvedValueOnce(new Response("{}", { status: 401 }));
    render(<IncidentStatusControl incidentId={ID} status="open" revision={REVISION} />);
    fireEvent.click(screen.getByRole("button", { name: "Change status" }));
    await waitFor(() => expect(router.push).toHaveBeenCalledWith("/login"));
  });
});

describe("the assignee control", () => {
  const picker = (assignedTo: string | null = null) =>
    render(
      <AssigneeControl
        incidentId={ID}
        assignedTo={assignedTo}
        assigneeEmail={assignedTo === ANA ? "ana@triage.test" : null}
        revision={REVISION}
        users={ASSIGNABLE.items}
      />,
    );

  test("assigns a user, and no one, with the revision", async () => {
    fetchMock.mockResolvedValue(new Response("{}", { status: 200 }));
    picker();
    expect(screen.getByRole("button", { name: "Assign" })).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Assignee"), { target: { value: BEA } });
    fireEvent.click(screen.getByRole("button", { name: "Assign" }));
    await waitFor(() => expect(router.refresh).toHaveBeenCalledTimes(1));
    expect(lastPost()).toEqual({
      url: `/api/incidents/${ID}/assignee`,
      method: "POST",
      body: { user_id: BEA, revision: REVISION },
    });

    cleanup();
    picker(ANA);
    fireEvent.change(screen.getByLabelText("Assignee"), { target: { value: "" } });
    fireEvent.click(screen.getByRole("button", { name: "Assign" }));
    await waitFor(() => expect(router.refresh).toHaveBeenCalledTimes(2));
    expect(lastPost().body).toEqual({ user_id: null, revision: REVISION });
  });

  test("follows the assignee a reload brings", () => {
    const { rerender } = picker(null);
    fireEvent.change(screen.getByLabelText("Assignee"), { target: { value: BEA } });
    rerender(
      <AssigneeControl
        incidentId={ID}
        assignedTo={ANA}
        assigneeEmail="ana@triage.test"
        revision="1780000000000009"
        users={ASSIGNABLE.items}
      />,
    );
    expect(screen.getByLabelText("Assignee")).toHaveValue(ANA);
    expect(screen.getByRole("button", { name: "Assign" })).toBeDisabled();
  });

  test("keeps an assignee the list no longer holds as the current choice", () => {
    render(
      <AssigneeControl
        incidentId={ID}
        assignedTo="99999999-9999-9999-9999-999999999999"
        assigneeEmail="gone@triage.test"
        revision={REVISION}
        users={ASSIGNABLE.items}
      />,
    );
    expect(options(screen.getByLabelText("Assignee"))).toEqual([
      "",
      "99999999-9999-9999-9999-999999999999",
      ANA,
      BEA,
    ]);
    expect(screen.getByLabelText("Assignee")).toHaveValue("99999999-9999-9999-9999-999999999999");
    expect(screen.getByRole("option", { name: "gone@triage.test (current)" })).toBeInTheDocument();
  });

  test("an invalid assignee reloads and says so; a 409 says the incident changed", async () => {
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ error: "invalid_assignee" }), { status: 400 }),
    );
    picker();
    fireEvent.change(screen.getByLabelText("Assignee"), { target: { value: ANA } });
    fireEvent.click(screen.getByRole("button", { name: "Assign" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "This user cannot be assigned; the page has been reloaded.",
    );
    expect(router.refresh).toHaveBeenCalledTimes(1);

    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ error: "incident_changed" }), { status: 409 }),
    );
    fireEvent.click(screen.getByRole("button", { name: "Assign" }));
    await waitFor(() =>
      expect(screen.getByRole("alert")).toHaveTextContent(
        "The incident changed since this page read it; it has been reloaded.",
      ),
    );
    expect(router.refresh).toHaveBeenCalledTimes(2);
  });
});

describe("the alert's status control", () => {
  test.each([
    ["new", ["acknowledged", "resolved", "false_positive"]],
    ["acknowledged", ["resolved", "false_positive"]],
  ])("from %s it offers §6's transitions", (status, targets) => {
    render(<AlertStatusControl alertId={ALERT} status={status} revision="7" />);
    expect(options(screen.getByLabelText("New status of the alert"))).toEqual(targets);
  });

  test.each(["resolved", "false_positive"])("a %s alert has no control", (status) => {
    const { container } = render(
      <AlertStatusControl alertId={ALERT} status={status} revision="7" />,
    );
    expect(container).toBeEmptyDOMElement();
  });

  test("posts the status and the revision; a 409 reloads and says the alert changed", async () => {
    fetchMock.mockResolvedValueOnce(new Response("{}", { status: 200 }));
    render(<AlertStatusControl alertId={ALERT} status="new" revision="7" />);
    fireEvent.change(screen.getByLabelText("New status of the alert"), {
      target: { value: "resolved" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Change alert status" }));
    await waitFor(() => expect(router.refresh).toHaveBeenCalledTimes(1));
    expect(lastPost()).toEqual({
      url: `/api/alerts/${ALERT}/status`,
      method: "POST",
      body: { status: "resolved", revision: "7" },
    });

    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ error: "alert_changed" }), { status: 409 }),
    );
    fireEvent.click(screen.getByRole("button", { name: "Change alert status" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "The alert changed since this page read it; it has been reloaded.",
    );
    expect(router.refresh).toHaveBeenCalledTimes(2);
  });

  test("a missing alert says so", async () => {
    fetchMock.mockResolvedValueOnce(new Response("{}", { status: 404 }));
    render(<AlertStatusControl alertId={ALERT} status="new" revision="7" />);
    fireEvent.click(screen.getByRole("button", { name: "Change alert status" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("The alert no longer exists.");
  });
});

describe("/alerts", () => {
  const filters = { status: "new", severity_id: "4", agent_id: AGENT, cursor: "c1" };

  test("reads its filters and its cursor, and keeps the filters in its pages", async () => {
    answerByPath(fetchMock, {
      "/v1/auth/session": [200, session("analyst")],
      "/v1/alerts": [200, { items: [alertOf("new")], next_cursor: "c2" }],
    });
    render(await AlertsPage({ searchParams: Promise.resolve(filters) }));
    const read = readUrls(fetchMock).find((u) => u.pathname === "/v1/alerts");
    expect(read?.searchParams.get("status")).toBe("new");
    expect(read?.searchParams.get("severity_id")).toBe("4");
    expect(read?.searchParams.get("agent_id")).toBe(AGENT);
    expect(read?.searchParams.get("cursor")).toBe("c1");
    expect(screen.getByLabelText("Status")).toHaveValue("new");
    expect(options(screen.getByLabelText("Status"))).toEqual([
      "",
      "new",
      "acknowledged",
      "resolved",
      "false_positive",
    ]);
    expect(screen.getByLabelText("Severity")).toHaveValue("4");
    expect(options(screen.getByLabelText("Severity"))).toEqual([
      "",
      "0",
      "1",
      "2",
      "3",
      "4",
      "5",
      "6",
    ]);
    expect(screen.getByLabelText("Agent id")).toHaveValue(AGENT);
    const kept = `status=new&severity_id=4&agent_id=${AGENT}`;
    const pages = screen.getByRole("navigation", { name: "Pages" });
    expect(within(pages).getByRole("link", { name: "First page" })).toHaveAttribute(
      "href",
      `/alerts?${kept}`,
    );
    expect(within(pages).getByRole("link", { name: "Next page" })).toHaveAttribute(
      "href",
      `/alerts?${kept}&cursor=c2`,
    );
    const row = screen.getByTestId("alert-row");
    expect(row).toHaveTextContent("Office spawned a script host");
    expect(row).toHaveTextContent("rule.office_spawns_script_host");
    expect(within(row).getByLabelText("New status of the alert")).toBeInTheDocument();
  });

  test("a filter it does not know is not sent", async () => {
    answerByPath(fetchMock, {
      "/v1/auth/session": [200, session("viewer")],
      "/v1/alerts": [200, { items: [], next_cursor: null }],
    });
    render(
      await AlertsPage({
        searchParams: Promise.resolve({ status: "closed", severity_id: "9", agent_id: "x" }),
      }),
    );
    const read = readUrls(fetchMock).find((u) => u.pathname === "/v1/alerts");
    expect(read?.search).toBe("");
    expect(screen.getByTestId("alerts-empty")).toHaveTextContent("No alerts.");
  });

  test("a cursor the api refuses returns to the filters' first page", async () => {
    answerByPath(fetchMock, {
      "/v1/auth/session": [200, session("viewer")],
      "/v1/alerts": [400, { error: "bad_request" }],
    });
    await expect(AlertsPage({ searchParams: Promise.resolve(filters) })).rejects.toThrow(
      `redirect /alerts?status=new&severity_id=4&agent_id=${AGENT}`,
    );
  });

  test("a refusal without a cursor returns to the unfiltered list", async () => {
    answerByPath(fetchMock, {
      "/v1/auth/session": [200, session("viewer")],
      "/v1/alerts": [400, { error: "bad_request" }],
    });
    await expect(AlertsPage({ searchParams: Promise.resolve({ status: "new" }) })).rejects.toThrow(
      /^redirect \/alerts$/,
    );
  });

  test("a refusal of the unfiltered first page is an error, not a redirect to itself", async () => {
    answerByPath(fetchMock, {
      "/v1/auth/session": [200, session("viewer")],
      "/v1/alerts": [400, { error: "bad_request" }],
    });
    await expect(AlertsPage({ searchParams: Promise.resolve({}) })).rejects.toThrow(
      "read-API GET /v1/alerts: 400",
    );
  });

  test("a session the api does not hold goes to the login", async () => {
    answerByPath(fetchMock, {
      "/v1/auth/session": [200, session("viewer")],
      "/v1/alerts": [401, { error: "unauthorized" }],
    });
    await expect(AlertsPage({ searchParams: Promise.resolve({}) })).rejects.toThrow(
      "redirect /login",
    );
  });

  test("refreshes every 30 seconds while it is open", async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
    answerByPath(fetchMock, {
      "/v1/auth/session": [200, session("viewer")],
      "/v1/alerts": [200, { items: [], next_cursor: null }],
    });
    const { unmount } = render(await AlertsPage({ searchParams: Promise.resolve({}) }));
    vi.advanceTimersByTime(30_000);
    expect(router.refresh).toHaveBeenCalledTimes(1);
    unmount();
    vi.advanceTimersByTime(60_000);
    expect(router.refresh).toHaveBeenCalledTimes(1);
  });
});

test("the refresh's interval is 30 seconds", () => {
  vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
  render(<AutoRefresh />);
  vi.advanceTimersByTime(30_000);
  expect(router.refresh).toHaveBeenCalledTimes(1);
});
