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
  // SPEC-031 §Data contracts §4: the suppression that marked the alert, or null.
  suppression_id?: string | null;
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

/** An item of `GET /v1/alerts`. Its agent and the events it cites give the alert's AI mark (SPEC-009
 *  Amendment 2026-12-27; SPEC-039 §Data contracts §4). */
export interface AlertListItem extends ResolvedAlert {
  agent_id: string;
  source_events: string[];
}

export interface Page<T> {
  items: T[];
  next_cursor: string | null;
}

// SPEC-010: `GET /v1/incidents/:id/events`, the events an incident's alerts name. Its
// Amendment 2026-12-15, item 1: each row carries its `class_uid` and every class's members, a
// member of another class `null`; a viewer's logon row has `null` user name and domain.
export interface TimelineEvent {
  /** 1007 (a process), 4001 (a connection) or 3002 (a logon). */
  class_uid: number;
  event_id: string;
  agent_id: string;
  activity_id: number;
  event_time: string;
  // 1007; 4001, its actor's.
  process_pid: number | null;
  process_uid: string | null;
  // 1007.
  process_name: string | null;
  image_file_name: string | null;
  process_parent_pid: number | null;
  // 4001 and 3002.
  src_ip: string | null;
  // 4001.
  dst_ip: string | null;
  net_protocol: string | null;
  net_direction: string | null;
  src_port: number | null;
  dst_port: number | null;
  // 3002.
  user_uid: string | null;
  user_name: string | null;
  user_domain: string | null;
  status_code: string | null;
  status_detail: string | null;
  auth_protocol: string | null;
  src_hostname: string | null;
  logon_type_id: number | null;
  status_id: number | null;
  auth_protocol_id: number | null;
  elevated_token: boolean | null;
}

export interface EventTimeline {
  incident_id: string;
  events: TimelineEvent[];
  /** How many cited events the store did not return (item 3). */
  missing_cited_events: number;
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
