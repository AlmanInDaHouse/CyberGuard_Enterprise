import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { EventExplorer } from "../src/components/event-explorer";

// explore_ac_018 — SPEC-032 §Operational §6, the results: rows of each class show their members;
// a viewer's logon row shows the uid and no name; the pivots set §6's windows (the row's time ±30
// minutes on its agent's timeline; its process over the page's range); *Older* (search) and
// *Later* (timeline) send `next_cursor`; each status of §Data contracts §4 shows its message. A
// pivot's address runs its search when the page opens; otherwise the page runs none until the
// form is posted.

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), refresh: vi.fn(), replace: vi.fn() }),
}));

const AGENT = "22222222-2222-4222-8222-222222222222";
const NOW = Date.parse("2026-11-03T11:00:00.000Z");

const base = {
  agent_id: AGENT,
  activity_id: 1,
  process_pid: null,
  process_uid: null,
  process_name: null,
  image_file_name: null,
  process_parent_pid: null,
  process_exit_code: null,
  src_ip: null,
  dst_ip: null,
  net_protocol: null,
  net_direction: null,
  src_port: null,
  dst_port: null,
  user_uid: null,
  user_name: null,
  user_domain: null,
  status_code: null,
  status_detail: null,
  auth_protocol: null,
  src_hostname: null,
  logon_type_id: null,
  status_id: null,
  auth_protocol_id: null,
  elevated_token: null,
  logon_service: null,
  logon_outcome: null,
  logon_target_user: null,
};

const PROCESS = {
  ...base,
  event_id: "00000000-0000-4000-8000-000000000001",
  class_uid: 1007,
  event_time: "2026-11-03 10:15:00.123456789",
  process_pid: 4242,
  process_uid: "uid-word",
  process_name: "WINWORD.EXE",
  image_file_name: "C:\\Program Files\\Microsoft Office\\WINWORD.EXE",
  process_parent_pid: 1000,
};
const NETWORK = {
  ...base,
  event_id: "00000000-0000-4000-8000-000000000002",
  class_uid: 4001,
  event_time: "2026-11-03 10:16:00.000000000",
  process_pid: 4242,
  process_uid: "uid-word",
  src_ip: "10.1.2.3",
  src_port: 50000,
  dst_ip: "93.184.216.34",
  dst_port: 443,
  net_protocol: "tcp",
  net_direction: "outbound",
};
const LOGON = {
  ...base,
  event_id: "00000000-0000-4000-8000-000000000003",
  class_uid: 3002,
  event_time: "2026-11-03 10:17:00.000000000",
  src_ip: "10.1.9.9",
  user_uid: "S-1-5-21-111-222-333-1001",
  user_name: "alice",
  user_domain: "CORP",
  logon_type_id: 3,
  status_id: 1,
  auth_protocol: "Kerberos",
  src_hostname: "WS-ALICE",
  elevated_token: true,
};

const fetchMock = vi.fn(async (_url: URL | string, _init?: RequestInit) => new Response(null));

function answerWith(...pages: { status?: number; body: unknown }[]) {
  fetchMock.mockImplementation(async () => {
    const page = pages.length > 1 ? pages.shift() : pages[0];
    return new Response(JSON.stringify(page?.body), { status: page?.status ?? 200 });
  });
}

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

async function searchAs(role: string, items: unknown[], next_cursor: string | null = null) {
  answerWith({ body: { items, next_cursor } });
  render(<EventExplorer userRole={role} clock={() => NOW} />);
  fireEvent.click(screen.getByRole("button", { name: "Search" }));
  await waitFor(() => expect(screen.getAllByTestId("explorer-row")).toHaveLength(items.length));
  return screen.getAllByTestId("explorer-row");
}

const bodies = () => fetchMock.mock.calls.map(([, init]) => JSON.parse(String(init?.body)));

test("rows of each class show their time, agent, class, activity and members", async () => {
  const [p, n, l] = await searchAs("analyst", [PROCESS, NETWORK, LOGON]);
  expect(p).toHaveTextContent("2026-11-03 10:15:00.123456789");
  expect(p).toHaveTextContent(AGENT);
  expect(p).toHaveTextContent("Process");
  expect(p).toHaveTextContent("Launch");
  expect(p).toHaveTextContent("WINWORD.EXE");
  expect(p).toHaveTextContent("C:\\Program Files\\Microsoft Office\\WINWORD.EXE");
  expect(p).toHaveTextContent("4242");
  expect(p).toHaveTextContent("1000");
  expect(p).toHaveTextContent("uid-word");
  expect(n).toHaveTextContent("Network");
  expect(n).toHaveTextContent("10.1.2.3:50000");
  expect(n).toHaveTextContent("93.184.216.34:443");
  expect(n).toHaveTextContent("tcp");
  expect(n).toHaveTextContent("outbound");
  expect(l).toHaveTextContent("Logon");
  expect(l).toHaveTextContent("CORP\\alice");
  expect(l).toHaveTextContent("S-1-5-21-111-222-333-1001");
  expect(l).toHaveTextContent("10.1.9.9");
  expect(l).toHaveTextContent("WS-ALICE");
  expect(l).toHaveTextContent("Kerberos");
});

test("a viewer's logon row shows the uid and no name", async () => {
  const [l] = await searchAs("viewer", [{ ...LOGON, user_name: null, user_domain: null }]);
  expect(l).toHaveTextContent("S-1-5-21-111-222-333-1001");
  expect(l).not.toHaveTextContent("alice");
  expect(l).not.toHaveTextContent("CORP");
});

test("the pivots set the row's time ±30 minutes on its agent's timeline, and its process over the page's range", async () => {
  const [p, l] = await searchAs("analyst", [PROCESS, LOGON]);
  const host = new URL(
    within(p as HTMLElement)
      .getByRole("link", { name: "This host ±30 minutes" })
      .getAttribute("href") ?? "",
    "https://soc.example",
  );
  expect(host.pathname).toBe("/events");
  expect(Object.fromEntries(host.searchParams)).toEqual({
    mode: "timeline",
    agent_id: AGENT,
    from: "2026-11-03T09:45:00.123Z",
    to: "2026-11-03T10:45:00.123Z",
  });
  const proc = new URL(
    within(p as HTMLElement)
      .getByRole("link", { name: "This process" })
      .getAttribute("href") ?? "",
    "https://soc.example",
  );
  expect(Object.fromEntries(proc.searchParams)).toEqual({
    mode: "search",
    process_uid: "uid-word",
    from: "2026-11-03T10:00:00.000Z",
    to: "2026-11-03T11:00:00.000Z",
  });
  // A logon has no process: no process pivot.
  expect(within(l as HTMLElement).queryByRole("link", { name: "This process" })).toBeNull();
});

test("Older sends next_cursor on the search", async () => {
  answerWith(
    { body: { items: [PROCESS], next_cursor: "b2xkZXI" } },
    { body: { items: [NETWORK], next_cursor: null } },
  );
  render(<EventExplorer userRole="analyst" clock={() => NOW} />);
  fireEvent.click(screen.getByRole("button", { name: "Search" }));
  await waitFor(() => expect(screen.getByRole("button", { name: "Older" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Older" }));
  await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
  const [first, second] = bodies();
  expect(second).toEqual({ ...first, cursor: "b2xkZXI" });
  expect(first).toEqual({ from: "2026-11-03T10:00:00.000Z", to: "2026-11-03T11:00:00.000Z" });
  await waitFor(() => expect(screen.queryByRole("button", { name: "Older" })).toBeNull());
});

test("Later sends next_cursor on the timeline, and a pivot's address runs its search on opening", async () => {
  answerWith(
    { body: { items: [PROCESS], next_cursor: "bGF0ZXI" } },
    { body: { items: [NETWORK], next_cursor: null } },
  );
  render(
    <EventExplorer
      userRole="viewer"
      clock={() => NOW}
      initial={{
        mode: "timeline",
        agent_id: AGENT,
        from: "2026-11-03T09:45:00.000Z",
        to: "2026-11-03T10:45:00.000Z",
      }}
    />,
  );
  await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
  expect(String(fetchMock.mock.calls[0]?.[0])).toBe("/api/events/timeline");
  await waitFor(() => expect(screen.getByRole("button", { name: "Later" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Later" }));
  await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
  const [first, second] = bodies();
  expect(first).toEqual({
    agent_id: AGENT,
    from: "2026-11-03T09:45:00.000Z",
    to: "2026-11-03T10:45:00.000Z",
  });
  expect(second).toEqual({ ...first, cursor: "bGF0ZXI" });
});

test("without a pivot's address, the page runs no search until the form is posted", async () => {
  answerWith({ body: { items: [], next_cursor: null } });
  render(<EventExplorer userRole="viewer" clock={() => NOW} initial={{ mode: "search" }} />);
  await new Promise((r) => setTimeout(r, 50));
  expect(fetchMock).not.toHaveBeenCalled();
});

const MESSAGES: [number, string, RegExp][] = [
  [400, "range_required", /start and an end/],
  [400, "range_too_wide", /7 days.*narrower range/],
  [400, "page_too_large", /500 events/],
  [400, "bad_request", /not in the form/],
  [401, "unauthorized", /sign in/],
  [403, "forbidden", /role/],
  [422, "too_many_rows", /narrower range/],
  [422, "timeout", /narrower range/],
  [429, "rate_limited", /wait a minute/],
  [429, "busy", /still running.*end/],
  [503, "unavailable", /cannot be read now/],
  [500, "internal", /failed/],
];

test.each(MESSAGES)("a %i %s shows its message", async (status, error, message) => {
  answerWith({ status, body: { error } });
  render(<EventExplorer userRole="admin" clock={() => NOW} />);
  fireEvent.click(screen.getByRole("button", { name: "Search" }));
  const alert = await screen.findByRole("alert");
  expect(alert).toHaveTextContent(message);
  expect(screen.queryAllByTestId("explorer-row")).toEqual([]);
});
