import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { IncidentDetailView } from "../src/components/incident-detail";
import type { EventTimeline, IncidentDetail, TimelineEvent } from "../src/lib/api/types";

// drill_ac_009 — SPEC-010 Amendment 2026-12-15, item 6: the incident page's events table.
// Given an answer with a row of each class, the table shows each row's class and members;
// given a viewer's, the logon row shows the uid and no name; a count of cited events the store
// did not return above 0 is stated.

vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn(), refresh: vi.fn() }) }));

afterEach(cleanup);

const ID = "11111111-1111-1111-1111-111111111111";
const AGENT = "22222222-2222-2222-2222-222222222222";
const SID = "S-1-5-21-1004336348-1177238915-682003330-1104";

const incident: IncidentDetail = {
  incident_id: ID,
  agent_id: AGENT,
  status: "open",
  title: "Lateral movement on host",
  severity_id: 4,
  cg_mitre: { tactics: ["lateral-movement"], techniques: ["T1021"] },
  window_start: "2026-12-15T08:00:00.000Z",
  assigned_to: null,
  assignee_email: null,
  created_at: "2026-12-15T08:00:00.000Z",
  updated_at: "2026-12-15T08:05:00.000Z",
  revision: "1780272300000000",
  alerts: [],
};

/** Every member null: the api's row before its class's members are set. */
const none: Omit<
  TimelineEvent,
  "class_uid" | "event_id" | "agent_id" | "activity_id" | "event_time"
> = {
  process_pid: null,
  process_uid: null,
  process_name: null,
  image_file_name: null,
  process_parent_pid: null,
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
};

const processRow: TimelineEvent = {
  ...none,
  class_uid: 1007,
  event_id: "55555555-5555-5555-5555-555555555501",
  agent_id: AGENT,
  activity_id: 1,
  event_time: "2026-12-15 08:00:00.000000000",
  process_pid: 5100,
  process_uid: "{6f1d2c3b-0000-0000-0000-000000005100}",
  process_name: "rundll32.exe",
  image_file_name: "C:/Windows/System32/rundll32.exe",
  process_parent_pid: 900,
};

const connectionRow: TimelineEvent = {
  ...none,
  class_uid: 4001,
  event_id: "55555555-5555-5555-5555-555555555502",
  agent_id: AGENT,
  activity_id: 1,
  event_time: "2026-12-15 08:00:02.000000000",
  process_pid: 5100,
  process_uid: "",
  src_ip: "10.0.0.5",
  src_port: 49733,
  dst_ip: "198.51.100.20",
  dst_port: 443,
  net_protocol: "tcp",
  net_direction: "outbound",
};

const logonRow: TimelineEvent = {
  ...none,
  class_uid: 3002,
  event_id: "55555555-5555-5555-5555-555555555503",
  agent_id: AGENT,
  activity_id: 1,
  event_time: "2026-12-15 08:00:02.000000000",
  src_ip: "192.0.2.44",
  user_uid: SID,
  user_name: "j.doe",
  user_domain: "CONTOSO",
  logon_type_id: 3,
  status_id: 2,
  status_code: "0xc000006d",
  status_detail: "0xc000006a",
  auth_protocol: "NTLM",
  auth_protocol_id: 1,
  src_hostname: "WS-0042",
};

function rows(events: EventTimeline) {
  render(<IncidentDetailView incident={incident} events={events} />);
  const region = screen.getByRole("region", { name: "Events" });
  return { region, rows: within(region).getAllByTestId("event-row") };
}

test("drill_ac_009: each row shows its class and its class's members", () => {
  const { rows: shown } = rows({
    incident_id: ID,
    events: [processRow, connectionRow, logonRow],
    missing_cited_events: 0,
  });
  expect(shown.length).toBe(3);
  const [proc, conn, logon] = shown as [HTMLElement, HTMLElement, HTMLElement];

  expect(within(proc).getByTestId("event-class")).toHaveTextContent("Process");
  for (const text of [
    "2026-12-15 08:00:00.000000000",
    "rundll32.exe",
    "5100",
    "900",
    "C:/Windows/System32/rundll32.exe",
    "{6f1d2c3b-0000-0000-0000-000000005100}",
  ]) {
    expect(proc).toHaveTextContent(text);
  }

  expect(within(conn).getByTestId("event-class")).toHaveTextContent("Connection");
  for (const text of ["outbound", "tcp", "10.0.0.5", "49733", "198.51.100.20", "443", "5100"]) {
    expect(conn).toHaveTextContent(text);
  }

  expect(within(logon).getByTestId("event-class")).toHaveTextContent("Logon");
  for (const text of [
    "CONTOSO\\j.doe",
    SID,
    "192.0.2.44",
    "WS-0042",
    "NTLM",
    "failure",
    "0xc000006d",
    "0xc000006a",
  ]) {
    expect(logon).toHaveTextContent(text);
  }
  // A member null in the answer is not shown as a value.
  for (const row of shown) expect(row).not.toHaveTextContent("null");
});

test("drill_ac_009: a viewer's logon row shows the uid and no name", () => {
  const { rows: shown } = rows({
    incident_id: ID,
    events: [{ ...logonRow, user_name: null, user_domain: null }],
    missing_cited_events: 0,
  });
  const [logon] = shown as [HTMLElement];
  expect(logon).toHaveTextContent(SID);
  expect(logon).not.toHaveTextContent("j.doe");
  expect(logon).not.toHaveTextContent("CONTOSO");
  expect(logon).not.toHaveTextContent("null");
  expect(within(logon).queryByTestId("event-user-name")).toBeNull();
});

test("drill_ac_009: a count above 0 of cited events the store did not return is stated", () => {
  const { region } = rows({
    incident_id: ID,
    events: [processRow],
    missing_cited_events: 2,
  });
  expect(within(region).getByTestId("events-missing")).toHaveTextContent(
    "2 cited events the store did not return",
  );
  cleanup();

  render(
    <IncidentDetailView
      incident={incident}
      events={{ incident_id: ID, events: [], missing_cited_events: 1 }}
    />,
  );
  const empty = screen.getByRole("region", { name: "Events" });
  expect(within(empty).getByTestId("events-missing")).toHaveTextContent(
    "1 cited event the store did not return",
  );
  cleanup();

  render(
    <IncidentDetailView
      incident={incident}
      events={{ incident_id: ID, events: [processRow], missing_cited_events: 0 }}
    />,
  );
  const whole = screen.getByRole("region", { name: "Events" });
  expect(within(whole).queryByTestId("events-missing")).toBeNull();
});
