import { AiMarks, EventAiMark } from "@/components/ai-marks";
import { CommandLineOf, CommandLines } from "@/components/command-lines";
import { EndProcess } from "@/components/end-process";
import { Tags } from "@/components/incidents-table";
import { IncidentHost } from "@/components/response-state";
import { IncidentAgents } from "@/components/silences";
import {
  AlertStatusControl,
  AssigneeControl,
  IncidentStatusControl,
} from "@/components/triage-controls";
import {
  ScoreMeter,
  SeverityBadge,
  StatusBadge,
  Timestamp,
  railStyle,
} from "@/components/ui/badges";
import { buttonVariants } from "@/components/ui/button";
import type { AgentItem } from "@/lib/api/agents";
import { type KnownHost, isStart } from "@/lib/api/response";
import {
  type IncidentSilences,
  agentsAtOnce,
  isBuiltInRule,
  noEventReason,
} from "@/lib/api/silence";
import type {
  EventTimeline,
  IncidentDetail,
  PlaybookExecutions,
  TimelineEvent,
} from "@/lib/api/types";
import type { AssignableUsers } from "@/lib/api/users";
import { FileJson, FileText } from "lucide-react";
import Link from "next/link";
import type { ReactNode } from "react";

/** The incident's assignee as its page and its report show it: the email, else the stored id,
 *  else `unassigned` (SPEC-026 §Data contracts §3). */
export function assigneeText(incident: IncidentDetail): string {
  return incident.assignee_email ?? incident.assigned_to ?? "unassigned";
}

/** Whether an agent's silence raised the incident: its alert is of a built-in rule, and it has no
 *  other. */
export function isSilenceIncident(incident: IncidentDetail): boolean {
  return incident.alerts.length > 0 && incident.alerts.every((a) => isBuiltInRule(a.rule_id));
}

/** How many hosts the incident stands for: those of a group of agents silent together, or one. */
export function hostsOf(incident: IncidentDetail): number {
  return isSilenceIncident(incident) ? agentsAtOnce(incident.title) : 1;
}

/** A titled part of the page. */
function Part({
  title,
  label,
  count,
  children,
}: {
  title: string;
  /** The region's accessible name, when the part is one. */
  label?: string;
  count?: number;
  children: ReactNode;
}) {
  const body = (
    <>
      <h2 className="cg-section-title">
        {title}
        {count !== undefined && (
          <span className="cg-data rounded-[3px] bg-sunken px-1.5 py-px text-[10px] text-ink-muted">
            {count}
          </span>
        )}
      </h2>
      {children}
    </>
  );
  return label === undefined ? (
    <div className="flex flex-col gap-3">{body}</div>
  ) : (
    <section aria-label={label} className="flex flex-col gap-3">
      {body}
    </section>
  );
}

/** A caption over a control of the triage panel. */
function Caption({ children }: { children: string }) {
  return <span className="cg-eyebrow text-[10px]">{children}</span>;
}

/** The name the events table gives each class whose events alerts cite (SPEC-010 Amendment
 *  2026-12-15, item 6). */
const CLASS_NAMES: Record<number, string> = { 1007: "Process", 4001: "Connection", 3002: "Logon" };

/** One member of an event: its label and its value, `—` when it is empty. */
function Member({ label, value }: { label: string; value: string | number | null }) {
  return (
    <span className="whitespace-nowrap">
      <span className="text-ink-faint">{label}</span>{" "}
      <span className="cg-data">{value === null || value === "" ? "—" : value}</span>
    </span>
  );
}

/** An address and its port, an IPv6 address in brackets. */
function endpoint(ip: string | null, port: number | null): string {
  return `${ip?.includes(":") ? `[${ip}]` : (ip ?? "")}:${port ?? ""}`;
}

/**
 * The members of an event's class (SPEC-010 Amendment 2026-12-15, item 6): a process's name,
 * pids, image and uid; a connection's direction, protocol, endpoints, pid and uid; a logon's
 * type and status (its code and detail on a failure), the user, the source and the protocol.
 * A viewer's logon row has no user name or domain, which the api withholds: it shows the uid.
 */
function EventMembers({ e }: { e: TimelineEvent }) {
  if (e.class_uid === 4001) {
    return (
      <>
        <p className="font-semibold">
          {e.net_direction} {e.net_protocol}{" "}
          <span className="cg-data font-normal">
            {endpoint(e.src_ip, e.src_port)} → {endpoint(e.dst_ip, e.dst_port)}
          </span>
        </p>
        <p className="flex flex-wrap gap-x-4 gap-y-1 text-ink-muted">
          <Member label="PID" value={e.process_pid} />
          <Member label="UID" value={e.process_uid} />
        </p>
      </>
    );
  }
  if (e.class_uid === 3002) {
    const named = e.user_name !== null || e.user_domain !== null;
    const status =
      e.status_id === 1 ? "success" : e.status_id === 2 ? "failure" : String(e.status_id);
    return (
      <>
        <p className="font-semibold">
          Logon type {e.logon_type_id} · {status}
          {e.status_id === 2 && (
            <span className="cg-data font-normal">
              {" "}
              {e.status_code} {e.status_detail}
            </span>
          )}
        </p>
        <p className="flex flex-wrap gap-x-4 gap-y-1 text-ink-muted">
          {named && (
            <span data-testid="event-user-name" className="cg-data font-semibold text-ink">
              {e.user_domain ?? ""}\{e.user_name ?? ""}
            </span>
          )}
          <Member label="UID" value={e.user_uid} />
          <Member label="Source" value={e.src_ip} />
          <Member label="Host" value={e.src_hostname} />
          <Member label="Protocol" value={e.auth_protocol} />
          <Member
            label="Elevated"
            value={e.elevated_token === null ? null : e.elevated_token ? "yes" : "no"}
          />
        </p>
      </>
    );
  }
  if (e.class_uid !== 1007) return null;
  return (
    <>
      <p className="font-semibold">{e.process_name}</p>
      <p className="flex flex-wrap gap-x-4 gap-y-1 text-ink-muted">
        <Member label="PID" value={e.process_pid} />
        <Member label="Parent PID" value={e.process_parent_pid} />
        <Member label="UID" value={e.process_uid} />
      </p>
      <p className="cg-data break-all text-ink-muted">{e.image_file_name}</p>
    </>
  );
}

/**
 * Incident detail — the teachable view: the MITRE mapping + the grouped (resolved)
 * alerts the read-API returns (SPEC-009 §Operational §3, §AC dash_ac_002), and, with SPEC-026
 * §Operational §9's second phase, its assignee, its events (SPEC-010) and its playbook records
 * (SPEC-022). Data → DOM, no auth, no fetch.
 *
 * The MITRE technique set is rendered once, at the incident level (the canonical
 * grouping mapping, SPEC-007); each grouped alert shows its title, rule, severity, score and
 * status. With `canTriage`, an admin's or an analyst's page (§Operational §1), it shows the
 * status and assignee controls, each alert's status control, and the export's and the report's
 * downloads; a viewer's shows none. `events` and `executions` are left out when not given, and
 * `null` when the api could not answer them; `assignable` is the picker's list, `null` when it
 * could not be read.
 *
 * `host` is the incident's agent, an admin's and an analyst's to see (SPEC-037 §Operational §10),
 * `null` when it could not be read: its state and the link to its page. With `canOrder` a process
 * can be ended on the row of its start, on `eventsHost`, the same host as the form names it.
 *
 * Each event the AI has read has its mark, and, with `canCopy`, the way to what was sent for it
 * (SPEC-039 §Operational §11). With `canReadLines`, one button over the events asks for the command
 * lines of those that are the start of a process (SPEC-041 §Operational §6); a list with none has no
 * button.
 *
 * `silences` are the agents of an incident that a silence raised, one or a group (SPEC-036 Amendment
 * 2026-12-25 §5), for those who read the agents; `null` when they could not be read.
 */
export function IncidentDetailView({
  incident,
  canTriage = false,
  events,
  executions,
  assignable,
  canOrder = false,
  canCopy = false,
  canReadLines = false,
  host,
  eventsHost,
  silences,
}: {
  incident: IncidentDetail;
  canTriage?: boolean;
  events?: EventTimeline | null;
  executions?: PlaybookExecutions | null;
  assignable?: AssignableUsers | null;
  canOrder?: boolean;
  canCopy?: boolean;
  canReadLines?: boolean;
  host?: AgentItem | null;
  eventsHost?: KnownHost;
  silences?: IncidentSilences | null;
}) {
  const tactics = incident.cg_mitre?.tactics ?? [];
  const techniques = incident.cg_mitre?.techniques ?? [];
  const id = incident.incident_id;
  const ofSilence = isSilenceIncident(incident);
  const hosts = hostsOf(incident);
  const starts = (events?.events ?? [])
    .filter(isStart)
    .map(({ agent_id, event_id }) => ({ agent_id, event_id }));

  return (
    <section data-testid="incident-detail" className="flex flex-col gap-8">
      <header
        className="cg-rail flex flex-col gap-3 border-b border-line pb-6 pl-5"
        style={railStyle(incident.severity_id)}
      >
        <span className="cg-eyebrow">Incident</span>
        <h1 className="max-w-4xl text-[25px] font-bold leading-tight tracking-[-0.005em] [font-stretch:106%]">
          {incident.title}
        </h1>
        <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-[13px]">
          <SeverityBadge severityId={incident.severity_id} />
          <StatusBadge status={incident.status} />
          <span className="flex items-center gap-2 text-ink-muted">
            Window <Timestamp value={incident.window_start} />
          </span>
          <span translate="no" className="cg-data text-ink-faint">
            {id}
          </span>
        </div>
        <p data-testid="incident-assignee" className="text-[13px] text-ink-muted">
          Assignee:{" "}
          <span translate="no" className="font-semibold text-ink">
            {assigneeText(incident)}
          </span>
        </p>
      </header>

      <div className="grid gap-8 lg:grid-cols-[minmax(0,1fr)_19rem]">
        <div className="flex min-w-0 flex-col gap-8">
          <Part title="Grouped alerts" count={incident.alerts.length}>
            <ul className="flex flex-col gap-2">
              {incident.alerts.map((a) => (
                <li
                  key={a.alert_id}
                  data-testid="resolved-alert"
                  className="cg-panel cg-rail flex flex-wrap items-center justify-between gap-x-6 gap-y-3 py-3 pl-5 pr-4"
                  style={railStyle(a.severity_id)}
                >
                  <div className="flex min-w-0 flex-col gap-1.5">
                    <p className="font-semibold">
                      <Link href={`/alerts/${a.alert_id}`} className="cg-link">
                        {a.title}
                      </Link>
                    </p>
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[12.5px]">
                      <SeverityBadge severityId={a.severity_id} />
                      <StatusBadge status={a.status} />
                      <span translate="no" className="cg-data text-ink-muted">
                        {a.rule_id ?? "—"}
                      </span>
                      <ScoreMeter score={a.final_score} />
                    </div>
                  </div>
                  {canTriage && (
                    <AlertStatusControl
                      alertId={a.alert_id}
                      status={a.status}
                      revision={a.revision}
                      compact
                    />
                  )}
                </li>
              ))}
            </ul>
          </Part>

          {silences !== undefined && (
            <Part title="Agents" label="Agents" count={silences?.total}>
              {silences === null ? (
                <p className="cg-quiet">The agents could not be read.</p>
              ) : (
                <IncidentAgents silences={silences} />
              )}
            </Part>
          )}

          {events !== undefined && (
            <Part
              title="Events"
              label="Events"
              count={events === null ? undefined : events.events.length}
            >
              {events === null ? (
                <p className="cg-quiet">The events could not be read.</p>
              ) : (
                <>
                  {events.events.length === 0 ? (
                    <p className="cg-quiet">
                      {ofSilence ? `No events: ${noEventReason(hosts)}` : "No events."}
                    </p>
                  ) : (
                    <AiMarks
                      events={events.events.map(({ agent_id, event_id }) => ({
                        agent_id,
                        event_id,
                      }))}
                    >
                      <CommandLines
                        path={`/api/incidents/${id}/command-lines`}
                        offered={canReadLines && starts.length > 0}
                        events={starts}
                        ofIncident
                      >
                        <div className="cg-panel overflow-x-auto">
                          <table className="cg-table">
                            <thead>
                              <tr>
                                <th>Time</th>
                                <th>Class</th>
                                <th>Event</th>
                              </tr>
                            </thead>
                            <tbody>
                              {events.events.map((e) => (
                                <tr key={e.event_id} data-testid="event-row" translate="no">
                                  <td className="w-[1%]">
                                    <Timestamp value={e.event_time} stacked />
                                  </td>
                                  <td className="w-[1%] whitespace-nowrap">
                                    <span data-testid="event-class" className="font-semibold">
                                      {CLASS_NAMES[e.class_uid] ?? `Class ${e.class_uid}`}
                                    </span>
                                    <span className="cg-data block text-[11px] text-ink-faint">
                                      {e.class_uid} · act {e.activity_id}
                                    </span>
                                  </td>
                                  <td className="text-[12.5px]">
                                    <div className="flex flex-col gap-1">
                                      <EventMembers e={e} />
                                      <EventAiMark
                                        event={{ agent_id: e.agent_id, event_id: e.event_id }}
                                        canCopy={canCopy}
                                      />
                                      {isStart(e) && (
                                        <CommandLineOf
                                          event={{ agent_id: e.agent_id, event_id: e.event_id }}
                                        />
                                      )}
                                      {canOrder && isStart(e) && (
                                        <EndProcess event={e} host={eventsHost} />
                                      )}
                                    </div>
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      </CommandLines>
                    </AiMarks>
                  )}
                  {events.missing_cited_events > 0 && (
                    <p data-testid="events-missing" className="cg-quiet">
                      {events.missing_cited_events} cited event
                      {events.missing_cited_events === 1 ? "" : "s"} the store did not return.
                    </p>
                  )}
                </>
              )}
            </Part>
          )}

          {executions !== undefined && (
            <Part title="Playbook executions" label="Playbook executions">
              {executions === null ? (
                <p className="cg-quiet">The playbook executions could not be read.</p>
              ) : executions.executions.length === 0 ? (
                <p className="cg-quiet">No playbook executions.</p>
              ) : (
                <ul className="flex flex-col gap-2">
                  {executions.executions.map((x) => (
                    <li
                      key={x.execution_id}
                      data-testid="playbook-execution"
                      translate="no"
                      className="cg-panel flex flex-col gap-3 p-4 text-[13px]"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <p className="flex items-center gap-2">
                          <span className="cg-data font-semibold">
                            {x.playbook_id} v{x.playbook_version}
                          </span>
                          <span className="cg-data rounded-[3px] border border-line px-1.5 text-[10.5px] text-ink-muted">
                            {x.status}
                          </span>
                        </p>
                        <p className="flex items-center gap-1.5 text-[12px] text-ink-muted">
                          Started <Timestamp value={x.started_at} />
                          {x.finished_at === null ? null : (
                            <>
                              {" · finished "}
                              <Timestamp value={x.finished_at} />
                            </>
                          )}
                        </p>
                      </div>
                      <ol className="flex flex-col border-l border-line-strong pl-4">
                        {x.steps.map((s, n) => (
                          <li key={s.step_id} className="relative py-1">
                            <span
                              aria-hidden="true"
                              className="absolute -left-[1.32rem] top-[0.62rem] size-2 rounded-full border border-line-strong bg-surface"
                            />
                            <span className="cg-data mr-2 text-ink-faint">{n + 1}.</span>
                            <span className="font-semibold">{s.action}</span> ({s.mode}):{" "}
                            <span>{s.outcome}</span>
                            {s.detail === "" ? "" : ` — ${s.detail}`}
                          </li>
                        ))}
                      </ol>
                    </li>
                  ))}
                </ul>
              )}
            </Part>
          )}
        </div>

        <aside className="flex flex-col gap-6">
          {canTriage && (
            <section aria-label="Triage" className="cg-panel flex flex-col gap-4 p-4">
              <h2 className="cg-section-title">Triage</h2>
              <div className="flex flex-col gap-1.5">
                <Caption>Status</Caption>
                <IncidentStatusControl
                  incidentId={id}
                  status={incident.status}
                  revision={incident.revision}
                />
              </div>
              {assignable === null ? (
                <p className="cg-quiet">The assignable users could not be read.</p>
              ) : assignable === undefined ? null : (
                <div className="flex flex-col gap-1.5">
                  <Caption>Owner</Caption>
                  <AssigneeControl
                    incidentId={id}
                    assignedTo={incident.assigned_to}
                    assigneeEmail={incident.assignee_email}
                    revision={incident.revision}
                    users={assignable.items}
                  />
                  {!assignable.complete && (
                    <p className="cg-quiet text-[12px]">
                      The picker lists the first {assignable.items.length} assignable users.
                    </p>
                  )}
                </div>
              )}
              <nav aria-label="Downloads" className="flex flex-col gap-2 border-t border-line pt-4">
                <a
                  className={buttonVariants({
                    variant: "secondary",
                    size: "sm",
                    className: "justify-start",
                  })}
                  href={`/api/incidents/${id}/forensic-export`}
                >
                  <FileJson aria-hidden="true" className="size-3.5" />
                  Forensic export (JSON)
                </a>
                <a
                  className={buttonVariants({
                    variant: "secondary",
                    size: "sm",
                    className: "justify-start",
                  })}
                  href={`/api/incidents/${id}/report`}
                >
                  <FileText aria-hidden="true" className="size-3.5" />
                  Forensic report (PDF)
                </a>
              </nav>
            </section>
          )}

          {host !== undefined && (
            <IncidentHost agentId={incident.agent_id} agent={host} of={hosts} />
          )}

          <div data-testid="incident-mitre" className="cg-panel flex flex-col gap-3 p-4">
            <h2 className="cg-section-title">MITRE ATT&amp;CK</h2>
            <div className="flex flex-col gap-1.5">
              <Caption>Tactics</Caption>
              <Tags items={tactics} />
            </div>
            <div className="flex flex-col gap-1.5">
              <Caption>Techniques</Caption>
              <Tags items={techniques} />
            </div>
          </div>
        </aside>
      </div>
    </section>
  );
}
