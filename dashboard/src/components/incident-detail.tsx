import { Tags } from "@/components/incidents-table";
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
import type { EventTimeline, IncidentDetail, PlaybookExecutions } from "@/lib/api/types";
import type { AssignableUsers } from "@/lib/api/users";
import { FileJson, FileText } from "lucide-react";
import type { ReactNode } from "react";

/** The incident's assignee as its page and its report show it: the email, else the stored id,
 *  else `unassigned` (SPEC-026 §Data contracts §3). */
export function assigneeText(incident: IncidentDetail): string {
  return incident.assignee_email ?? incident.assigned_to ?? "unassigned";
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
 */
export function IncidentDetailView({
  incident,
  canTriage = false,
  events,
  executions,
  assignable,
}: {
  incident: IncidentDetail;
  canTriage?: boolean;
  events?: EventTimeline | null;
  executions?: PlaybookExecutions | null;
  assignable?: AssignableUsers | null;
}) {
  const tactics = incident.cg_mitre?.tactics ?? [];
  const techniques = incident.cg_mitre?.techniques ?? [];
  const id = incident.incident_id;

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
                    <p className="font-semibold">{a.title}</p>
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

          {events !== undefined && (
            <Part
              title="Events"
              label="Events"
              count={events === null ? undefined : events.events.length}
            >
              {events === null ? (
                <p className="cg-quiet">The events could not be read.</p>
              ) : events.events.length === 0 ? (
                <p className="cg-quiet">No events.</p>
              ) : (
                <div className="cg-panel overflow-x-auto">
                  <table className="cg-table">
                    <thead>
                      <tr>
                        <th>Time</th>
                        <th>Process</th>
                        <th className="text-right">PID</th>
                        <th className="text-right">Parent PID</th>
                        <th>Image</th>
                      </tr>
                    </thead>
                    <tbody>
                      {events.events.map((e) => (
                        <tr key={e.event_id} data-testid="event-row" translate="no">
                          <td className="w-[1%]">
                            <Timestamp value={e.event_time} stacked />
                          </td>
                          <td className="font-semibold">{e.process_name}</td>
                          <td className="cg-data text-right">{e.process_pid}</td>
                          <td className="cg-data text-right text-ink-muted">
                            {e.process_parent_pid ?? "—"}
                          </td>
                          <td className="cg-data break-all text-ink-muted">{e.image_file_name}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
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
