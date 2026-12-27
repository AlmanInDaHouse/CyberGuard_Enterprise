import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { AlertsTable } from "../src/components/alerts-table";
import { IncidentDetailView } from "../src/components/incident-detail";
import { IncidentsTable } from "../src/components/incidents-table";
import { SeverityBadge, StatusBadge } from "../src/components/ui/badges";
import type { IncidentDetail, IncidentListItem } from "../src/lib/api/types";
import { NO_OTHER_CLASS } from "./helpers/timeline";

// The dashboard's visual design (dashboard/README.md, *Visual design*): the incidents' severity
// column that SPEC-011 deferred to a polish increment, a severity and a status that each carry
// their name besides their colour or glyph, and machine data that a browser's page translation
// must leave as the api wrote it (`translate="no"`).

vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn(), refresh: vi.fn() }) }));

afterEach(cleanup);

const item = (severity_id: number, title: string): IncidentListItem => ({
  incident_id: globalThis.crypto.randomUUID(),
  agent_id: "22222222-2222-2222-2222-222222222222",
  status: "false_positive",
  title,
  severity_id,
  cg_mitre: { tactics: ["command-and-control"], techniques: ["T1071"] },
  alert_count: 2,
  window_start: "2026-06-01T00:00:00.000Z",
  updated_at: "2026-06-01T00:05:00.000Z",
  revision: "1780272300000000",
});

test("the incidents table shows each incident's severity by its id and name", () => {
  render(<IncidentsTable items={[item(5, "Critical one"), item(2, "Low one")]} />);
  expect(screen.getByRole("columnheader", { name: "Severity" })).toBeInTheDocument();
  const [critical, low] = screen.getAllByTestId("incident-row");
  expect(critical).toHaveTextContent("5Critical");
  expect(low).toHaveTextContent("2Low");
});

test("a severity outside OCSF's 0 to 6 is named Unknown", () => {
  render(<SeverityBadge severityId={9} />);
  expect(screen.getByText("Unknown")).toBeInTheDocument();
});

test("a status is named for people, its value unchanged where a control sends it", () => {
  render(<StatusBadge status="false_positive" />);
  expect(screen.getByText("False positive")).toBeInTheDocument();
});

test("the incidents' MITRE names and times are not translated", () => {
  render(<IncidentsTable items={[item(3, "Medium one")]} />);
  const row = screen.getByTestId("incident-row");
  expect(within(row).getByText("command-and-control").closest('[translate="no"]')).not.toBeNull();
  expect(row.querySelector("time")).toHaveAttribute("translate", "no");
  expect(row.querySelector("time")).toHaveTextContent("2026-06-01T00:00:00.000Z");
});

test("the alerts' rule ids are not translated", () => {
  render(
    <AlertsTable
      canTriage={false}
      items={[
        {
          alert_id: "33333333-3333-3333-3333-333333333333",
          title: "Office spawned a script host",
          severity_id: 4,
          status: "new",
          rule_id: "rule.office_spawns_script_host",
          cg_mitre: null,
          event_time: "2026-06-01T00:00:00.000Z",
          final_score: 0.9,
          revision: "1780272000000000",
          agent_id: "22222222-2222-2222-2222-222222222222",
          source_events: [],
        },
      ]}
    />,
  );
  expect(screen.getByText("rule.office_spawns_script_host")).toHaveAttribute("translate", "no");
});

test("an incident's events, playbook records, id and assignee are not translated", () => {
  const incident: IncidentDetail = {
    incident_id: "11111111-1111-1111-1111-111111111111",
    agent_id: "22222222-2222-2222-2222-222222222222",
    status: "open",
    title: "Execution activity on host",
    severity_id: 4,
    cg_mitre: { tactics: ["execution"], techniques: ["T1059.001"] },
    window_start: "2026-06-01T00:00:00.000Z",
    assigned_to: "44444444-4444-4444-4444-444444444444",
    assignee_email: "ana@visual.test",
    created_at: "2026-06-01T00:00:00.000Z",
    updated_at: "2026-06-01T00:05:00.000Z",
    revision: "1780272300000000",
    alerts: [],
  };
  render(
    <IncidentDetailView
      incident={incident}
      events={{
        incident_id: incident.incident_id,
        events: [
          {
            class_uid: 1007,
            event_id: "55555555-5555-5555-5555-555555555555",
            agent_id: incident.agent_id,
            activity_id: 1,
            process_pid: 4321,
            process_uid: "S-1-5-21-1004",
            process_name: "powershell.exe",
            image_file_name: "C:/Program Files/Example/tool.exe",
            process_parent_pid: 1200,
            event_time: "2026-06-01T00:00:01.000Z",
            ...NO_OTHER_CLASS,
          },
        ],
        missing_cited_events: 0,
      }}
      executions={{
        incident_id: incident.incident_id,
        executions: [
          {
            execution_id: "66666666-6666-6666-6666-666666666666",
            playbook_id: "playbook.notify_and_isolate",
            playbook_version: 2,
            status: "completed",
            started_at: "2026-06-01T00:06:00.000Z",
            finished_at: null,
            chain_head: null,
            steps: [],
          },
        ],
      }}
    />,
  );
  expect(screen.getByTestId("event-row")).toHaveAttribute("translate", "no");
  expect(screen.getByTestId("playbook-execution")).toHaveAttribute("translate", "no");
  expect(screen.getByText(incident.incident_id)).toHaveAttribute("translate", "no");
  expect(screen.getByText("ana@visual.test")).toHaveAttribute("translate", "no");
});
