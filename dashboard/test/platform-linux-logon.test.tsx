import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { RequestCookies } from "next/dist/server/web/spec-extension/cookies";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import AlertPage from "../app/alerts/[id]/page";
import { EventExplorer } from "../src/components/event-explorer";
import { IncidentTimeline } from "../src/components/incident-timeline";
import type { ExplorerEvent } from "../src/lib/api/events";
import { AGENT, ALERT, alertOf, eventOf, session } from "./helpers/ai";
import { answerByPath } from "./helpers/api-routes";

// SPEC-042 §Operational §4, the rows of the words table that come with part C and are an event's: a
// Linux logon in the explorer and in an incident's *Timeline* says SSH or sudo, its outcome in words
// and, for sudo, the account it turns into, with the account's name alone. A logon of Windows reads as
// before. No rule reads a Linux logon yet, so an alert has none: its one word that changes is a label.

const jar = vi.hoisted(() => ({ header: "" }));
vi.mock("next/headers", () => ({
  cookies: async () => new RequestCookies(new Headers({ cookie: jar.header })),
  headers: async () => new Headers(),
}));
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), refresh: vi.fn(), replace: vi.fn() }),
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
  jar.header = "__Host-cgsess=tok-linux; __Host-cgcsrf=csrf-linux";
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

/** A logon's row with no process, as the api answers it. */
const logonOf = (over: Partial<ExplorerEvent>): ExplorerEvent => ({
  ...eventOf(1),
  class_uid: 3002,
  process_pid: null,
  process_uid: null,
  process_name: null,
  image_file_name: null,
  process_parent_pid: null,
  src_ip: "",
  status_code: "",
  status_detail: "",
  src_hostname: "",
  ...over,
});
const sshOf = (over: Partial<ExplorerEvent> = {}) =>
  logonOf({
    user_uid: "1000",
    user_name: "made.up",
    user_domain: "-",
    logon_service: "ssh",
    logon_type_id: 10,
    status_id: 1,
    auth_protocol: "publickey",
    auth_protocol_id: 99,
    src_ip: "203.0.113.24",
    ...over,
  });
const sudoOf = (over: Partial<ExplorerEvent> = {}) =>
  logonOf({
    user_uid: "1000",
    user_name: "made.up",
    user_domain: "-",
    logon_service: "sudo",
    logon_target_user: "root",
    logon_type_id: 99,
    status_id: 1,
    auth_protocol: "-",
    auth_protocol_id: 0,
    ...over,
  });
const windowsOf = (over: Partial<ExplorerEvent> = {}) =>
  logonOf({
    user_uid: "S-1-5-21-111-222-333-1001",
    user_name: "made.up",
    user_domain: "LAB",
    logon_type_id: 3,
    status_id: 2,
    status_code: "0xc000006d",
    status_detail: "0xc000006a",
    auth_protocol: "NTLM",
    auth_protocol_id: 1,
    src_ip: "192.0.2.42",
    ...over,
  });

/** The explorer's one row for `event`, as `role` reads it. */
async function explorerRow(event: ExplorerEvent, role = "analyst"): Promise<HTMLElement> {
  answerByPath(fetchMock, {
    "/api/events/search": [200, { items: [event], next_cursor: null }],
    "/api/ai/marks": [200, { marks: [] }],
  });
  render(<EventExplorer userRole={role} />);
  fireEvent.click(screen.getByRole("button", { name: "Search" }));
  return screen.findByTestId("explorer-row");
}

/** The same row in an incident's *Timeline*. */
function timelineRow(event: ExplorerEvent): HTMLElement {
  answerByPath(fetchMock, { "/api/ai/marks": [200, { marks: [] }] });
  render(
    <IncidentTimeline
      incidentId="44444444-4444-4444-8444-444444444444"
      agentId={AGENT}
      window={{ from: "2026-12-31T10:00:00.000Z", to: "2026-12-31T11:00:00.000Z" }}
      read={{ ok: true, data: { items: [event], next_cursor: null } }}
      evidence={new Set()}
    />,
  );
  return screen.getByTestId("explorer-row");
}

describe("SPEC-042 §Operational §4 — a Linux logon's row", () => {
  test.each([
    ["the explorer", explorerRow],
    ["an incident's Timeline", async (event: ExplorerEvent) => timelineRow(event)],
  ])("%s: SSH, its outcome, where from and how; and the account's name alone", async (_, rowOf) => {
    const row = within(await rowOf(sshOf()));
    expect(row.getByText("SSH")).toBeInTheDocument();
    expect(row.getByText("Accepted")).toBeInTheDocument();
    expect(row.getByText("made.up")).toBeInTheDocument();
    expect(row.getByText("1000")).toBeInTheDocument();
    expect(row.getByText("203.0.113.24")).toBeInTheDocument();
    expect(row.getByText("publickey")).toBeInTheDocument();
    // Neither the numbers that it is stored with, nor what Windows alone has.
    for (const word of [/Logon type/, /^Status/, /Elevated/, /^to/, /\\/]) {
      expect(row.queryByText(word), String(word)).toBeNull();
    }
  });

  test("sudo says the account it turns into, and no address nor method, which it has not", async () => {
    const element = await explorerRow(sudoOf());
    const row = within(element);
    expect(row.getByText("sudo")).toBeInTheDocument();
    expect(row.getByText("Accepted")).toBeInTheDocument();
    expect(row.getByText("to").parentElement).toHaveTextContent(/^to root$/);
    expect(row.queryByText("From")).toBeNull();
    expect(row.queryByText("Method")).toBeNull();
    expect(element).not.toHaveTextContent(/\\/);
  });

  test.each([
    ["no_such_account", "Refused: no such account"],
    ["wrong_credential", "Refused: wrong password or key"],
    ["not_allowed", "Refused: not allowed"],
    ["unknown", "Refused: reason not known"],
    // One of a later version of the server.
    ["locked_out", "Refused: locked_out"],
  ])("a refusal for %s reads in words", async (logon_outcome, words) => {
    const refused = { status_id: 2, logon_outcome };
    for (const event of [sshOf(refused), sudoOf(refused)]) {
      const row = within(await explorerRow(event));
      expect(row.getByText(words)).toBeInTheDocument();
      expect(row.queryByText("Accepted")).toBeNull();
      cleanup();
    }
  });

  test("only a logon whose status says accepted reads so", async () => {
    const row = within(await explorerRow(sshOf({ status_id: 2 })));
    expect(row.getByText("Refused")).toBeInTheDocument();
    cleanup();
    expect(await explorerRow(sshOf({ status_id: null }))).not.toHaveTextContent("Accepted");
  });

  test("a name that the server withheld shows so, and what it does not know is a dash", async () => {
    const stranger = sshOf({
      user_uid: "-",
      user_name: "<withheld>",
      auth_protocol: "-",
      status_id: 2,
      logon_outcome: "no_such_account",
    });
    const row = within(await explorerRow(stranger));
    expect(row.getByText("<withheld>")).toBeInTheDocument();
    expect(row.getByText("Method").parentElement).toHaveTextContent(/^Method —$/);
    expect(row.queryByText("-")).toBeNull();
    cleanup();

    const element = await explorerRow(sudoOf({ user_name: "-", logon_target_user: "-" }));
    expect(within(element).getByText("1000")).toBeInTheDocument();
    expect(within(element).getByText("to").parentElement).toHaveTextContent(/^to —$/);
    expect(within(element).queryByText("-")).toBeNull();
  });

  test("a viewer reads the number, the service and the outcome: neither name is there, nor a word of them", async () => {
    const withheld = { user_name: null, user_domain: null, logon_target_user: null };
    const row = within(await explorerRow(sudoOf(withheld), "viewer"));
    expect(row.getByText("1000")).toBeInTheDocument();
    expect(row.getByText("sudo")).toBeInTheDocument();
    expect(row.getByText("Accepted")).toBeInTheDocument();
    expect(row.queryByText("to")).toBeNull();
  });

  test("a logon of Windows reads as before, and its name alone when it has no domain", async () => {
    const element = await explorerRow(windowsOf());
    expect(element).toHaveTextContent("LAB\\made.up");
    expect(element).toHaveTextContent("Logon type 3");
    expect(element).toHaveTextContent("Status 2 0xc000006d 0xc000006a");
    expect(element).toHaveTextContent("From 192.0.2.42");
    expect(element).toHaveTextContent("Protocol NTLM");
    expect(element).not.toHaveTextContent(/SSH|sudo|Refused|Accepted/);
    cleanup();
    const none = await explorerRow(windowsOf({ user_domain: "-" }));
    expect(within(none).getByText("made.up")).toBeInTheDocument();
    expect(none).not.toHaveTextContent(/\\/);
  });

  test("a logon of Windows whose name is not known keeps its domain, and shows neither when it has none", async () => {
    // The agent writes `-` for a name that Windows left out, beside the domain it gave.
    const element = await explorerRow(windowsOf({ user_name: "-" }));
    expect(element).toHaveTextContent("LAB\\- S-1-5-21-111-222-333-1001");
    cleanup();
    const neither = await explorerRow(windowsOf({ user_name: "-", user_domain: "-" }));
    expect(within(neither).getByText("S-1-5-21-111-222-333-1001")).toBeInTheDocument();
    expect(within(neither).queryByText("-")).toBeNull();
    expect(neither).not.toHaveTextContent(/\\/);
    cleanup();
    const viewers = await explorerRow(windowsOf({ user_name: null, user_domain: null }), "viewer");
    expect(within(viewers).getByText("S-1-5-21-111-222-333-1001")).toBeInTheDocument();
    expect(viewers).not.toHaveTextContent(/\\/);
  });
});

describe("SPEC-042 §Operational §4 — the fields that name a user", () => {
  test("the explorer's filter takes the whole SID, or the number on Linux, and no filter is new", async () => {
    render(<EventExplorer userRole="admin" />);
    expect(screen.getByLabelText(/^User uid/)).toHaveAttribute(
      "placeholder",
      "The whole SID, or the number on Linux",
    );
    await waitFor(() => expect(screen.queryByLabelText(/service|outcome|platform/i)).toBeNull());
  });

  test("an alert's page calls it the user's id, and not a SID", async () => {
    answerByPath(fetchMock, {
      "/v1/auth/session": session("viewer"),
      [`/v1/alerts/${ALERT}`]: [200, alertOf([1], { match_fields: { user_uid: "1000" } })],
      "/api/ai/marks": [200, { marks: [] }],
    });
    render(await AlertPage({ params: Promise.resolve({ id: ALERT }) }));
    expect(screen.getByText("User id").nextElementSibling).toHaveTextContent("1000");
    expect(document.body).not.toHaveTextContent(/\bSID\b/);
  });
});
