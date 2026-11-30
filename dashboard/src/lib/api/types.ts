// SPEC-009 §Data contracts — the read-API wire contract the dashboard consumes.
//
// These are the dashboard's VIEW types, deliberately decoupled from
// services/api's internal TS read-models (`services/api/src/read/types.ts`): the
// dashboard talks to the read-API over HTTP, so its contract is the JSON shape,
// not the server's source layout. The dash_ac_001 integration test binds these to
// the REAL read-API (in-process via buildApp/app.inject), so any drift between
// this contract and the server's output surfaces there.

export interface ResolvedAlert {
  alert_id: string;
  title: string;
  severity_id: number;
  status: string;
  rule_id: string | null;
  cg_mitre: { tactics: string[]; techniques: string[] } | null;
  event_time: string;
  final_score: number;
  // SPEC-026 §Data contracts §3: what a triage write sends back.
  revision: string;
}

export interface IncidentListItem {
  incident_id: string;
  agent_id: string;
  status: string;
  title: string;
  // SPEC-011 — the incident's aggregated OCSF severity (MAX over member alerts, 0–6).
  severity_id: number;
  cg_mitre: { tactics: string[]; techniques: string[] } | null;
  alert_count: number;
  window_start: string;
  updated_at: string;
  revision: string;
}

export interface IncidentDetail {
  incident_id: string;
  agent_id: string;
  status: string;
  title: string;
  // SPEC-011 — the incident's aggregated OCSF severity (MAX over member alerts, 0–6).
  severity_id: number;
  cg_mitre: { tactics: string[]; techniques: string[] } | null;
  window_start: string;
  assigned_to: string | null;
  // SPEC-026: the email of the org's user `assigned_to` names, or null.
  assignee_email: string | null;
  created_at: string;
  updated_at: string;
  revision: string;
  alerts: ResolvedAlert[];
}

export type AlertListItem = ResolvedAlert;

export interface Page<T> {
  items: T[];
  next_cursor: string | null;
}

// SPEC-010: `GET /v1/incidents/:id/events`, the events an incident's alerts name.
export interface TimelineEvent {
  event_id: string;
  agent_id: string;
  activity_id: number;
  process_pid: number;
  process_uid: string;
  process_name: string;
  image_file_name: string;
  process_parent_pid: number | null;
  event_time: string;
}

export interface EventTimeline {
  incident_id: string;
  events: TimelineEvent[];
}

// SPEC-022 §Data contracts §4: `GET /v1/incidents/:id/playbook-executions`.
export interface PlaybookExecutionStep {
  step_id: string;
  action: string;
  mode: string;
  outcome: string;
  detail: string;
  started_at: string;
  finished_at: string;
  link: string;
}

export interface PlaybookExecution {
  execution_id: string;
  playbook_id: string;
  playbook_version: number;
  status: string;
  started_at: string;
  finished_at: string | null;
  chain_head: string | null;
  steps: PlaybookExecutionStep[];
}

export interface PlaybookExecutions {
  incident_id: string;
  executions: PlaybookExecution[];
}

// SPEC-026 §Data contracts §3: an item of `GET /v1/users/assignable`.
export interface AssignableUser {
  user_id: string;
  email: string;
}
