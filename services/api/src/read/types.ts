// SPEC-009 §Data contracts — read-models (response shapes). Declared here; the
// GREEN gate projects them (org-scoped) from the Postgres incidents/alerts the
// slice reads. Not populated at the RED gate.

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
  suppression_id: string | null;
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

/** SPEC-009 Amendment 2026-12-27: an item of the alerts' list also names its computer and the
 *  events it cites, by which a page asks for their marks (SPEC-039 §Operational §11). */
export interface AlertListItem extends ResolvedAlert {
  agent_id: string;
  source_events: string[];
}

export interface Page<T> {
  items: T[];
  next_cursor: string | null;
}

// SPEC-010 — the forensic event drill (step 1). `TimelineEvent` is its projection
// of `cges_events`. A process's command line and user, and the markers beside
// them, are not in it, nor in the view the drill reads (SPEC-021 §Data contracts
// §7): whoever may see a line asks for it by a route of its own (SPEC-041), and
// the export and the report, which seal the drill's rows, hold none. `EventTimeline` is the
// `GET /v1/incidents/:id/events` response. These are additive: the SPEC-009
// `IncidentDetail` / `ResolvedAlert` contracts are unchanged by the drill.
//
// SPEC-010 Amendment 2026-12-15, item 1: the row also carries its `class_uid` and the members
// of classes 4001 and 3002, each named as its `cges_events` column. Every row carries every
// member: a member of the row's class holds its column as stored, a member of another class is
// `null`, never absent (the canonical form of the sealed unit depends on the stored columns
// alone). The class is `class_uid`, never inferred from the members.
export interface TimelineEvent {
  /** 1007, 4001 or 3002. */
  class_uid: number;
  // Every class.
  event_id: string;
  agent_id: string;
  activity_id: number;
  event_time: string;
  // 1007; 4001, its actor's (`process_uid` "" when it had none).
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
  // 3002; `user_name` and `user_domain` are `null` in a viewer's drill (item 4).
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
  /** SPEC-010 Amendment 2026-12-15, item 3: how many distinct ids the alerts cite that no
   *  returned row carries. Outside the chain: it vouches for nothing. */
  missing_cited_events: number;
}

// SPEC-022 §Data contracts §4 — the playbook executions of an incident, as ingest's
// SOAR run records them (`playbook_executions`, ingest migration 0008). The steps
// are returned as stored, each with its chain link.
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
