import {
  AlertStatusControl,
  AssigneeControl,
  IncidentStatusControl,
} from "@/components/triage-controls";
import type { EventTimeline, IncidentDetail, PlaybookExecutions } from "@/lib/api/types";
import type { AssignableUsers } from "@/lib/api/users";

/** The incident's assignee as its page and its report show it: the email, else the stored id,
 *  else `unassigned` (SPEC-026 §Data contracts §3). */
export function assigneeText(incident: IncidentDetail): string {
  return incident.assignee_email ?? incident.assigned_to ?? "unassigned";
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
    <section data-testid="incident-detail" className="flex flex-col gap-6">
      <header className="flex flex-col gap-1">
        <h2 className="text-lg font-semibold">{incident.title}</h2>
        <p className="text-sm text-slate-500">
          Status: {incident.status} · Window: {incident.window_start}
        </p>
        <p data-testid="incident-assignee" className="text-sm text-slate-500">
          Assignee: {assigneeText(incident)}
        </p>
      </header>

      {canTriage && (
        <section aria-label="Triage" className="flex flex-col gap-3">
          <IncidentStatusControl
            incidentId={id}
            status={incident.status}
            revision={incident.revision}
          />
          {assignable === null ? (
            <p className="text-sm text-slate-500">The assignable users could not be read.</p>
          ) : assignable === undefined ? null : (
            <>
              <AssigneeControl
                incidentId={id}
                assignedTo={incident.assigned_to}
                assigneeEmail={incident.assignee_email}
                revision={incident.revision}
                users={assignable.items}
              />
              {!assignable.complete && (
                <p className="text-sm text-slate-500">
                  The picker lists the first {assignable.items.length} assignable users.
                </p>
              )}
            </>
          )}
          <nav aria-label="Downloads" className="flex gap-4 text-sm">
            <a className="underline" href={`/api/incidents/${id}/forensic-export`}>
              Forensic export (JSON)
            </a>
            <a className="underline" href={`/api/incidents/${id}/report`}>
              Forensic report (PDF)
            </a>
          </nav>
        </section>
      )}

      <div data-testid="incident-mitre" className="flex flex-col gap-1">
        <h3 className="font-medium">MITRE ATT&amp;CK</h3>
        <p className="text-sm">Tactics: {tactics.join(", ")}</p>
        <p className="text-sm">Techniques: {techniques.join(", ")}</p>
      </div>

      <div className="flex flex-col gap-2">
        <h3 className="font-medium">Grouped alerts ({incident.alerts.length})</h3>
        <ul className="flex flex-col gap-2">
          {incident.alerts.map((a) => (
            <li key={a.alert_id} data-testid="resolved-alert" className="rounded-md border p-3">
              <p className="font-medium">{a.title}</p>
              <p className="text-sm text-slate-500">
                {a.rule_id ?? "—"} · severity {a.severity_id} · score {a.final_score} · status{" "}
                {a.status}
              </p>
              {canTriage && (
                <AlertStatusControl alertId={a.alert_id} status={a.status} revision={a.revision} />
              )}
            </li>
          ))}
        </ul>
      </div>

      {events !== undefined && (
        <section aria-label="Events" className="flex flex-col gap-2">
          <h3 className="font-medium">
            Events{events === null ? "" : ` (${events.events.length})`}
          </h3>
          {events === null ? (
            <p className="text-sm text-slate-500">The events could not be read.</p>
          ) : events.events.length === 0 ? (
            <p className="text-sm text-slate-500">No events.</p>
          ) : (
            <table className="w-full border-collapse text-sm">
              <thead>
                <tr className="border-b text-left text-slate-500">
                  <th className="py-2 pr-4">Time</th>
                  <th className="py-2 pr-4">Process</th>
                  <th className="py-2 pr-4">PID</th>
                  <th className="py-2 pr-4">Parent PID</th>
                  <th className="py-2 pr-4">Image</th>
                </tr>
              </thead>
              <tbody>
                {events.events.map((e) => (
                  <tr key={e.event_id} data-testid="event-row" className="border-b align-top">
                    <td className="py-2 pr-4">{e.event_time}</td>
                    <td className="py-2 pr-4">{e.process_name}</td>
                    <td className="py-2 pr-4">{e.process_pid}</td>
                    <td className="py-2 pr-4">{e.process_parent_pid ?? "—"}</td>
                    <td className="py-2 pr-4 break-all">{e.image_file_name}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
      )}

      {executions !== undefined && (
        <section aria-label="Playbook executions" className="flex flex-col gap-2">
          <h3 className="font-medium">Playbook executions</h3>
          {executions === null ? (
            <p className="text-sm text-slate-500">The playbook executions could not be read.</p>
          ) : executions.executions.length === 0 ? (
            <p className="text-sm text-slate-500">No playbook executions.</p>
          ) : (
            <ul className="flex flex-col gap-2">
              {executions.executions.map((x) => (
                <li
                  key={x.execution_id}
                  data-testid="playbook-execution"
                  className="rounded-md border p-3 text-sm"
                >
                  <p className="font-medium">
                    {x.playbook_id} v{x.playbook_version} · {x.status}
                  </p>
                  <p className="text-slate-500">
                    Started {x.started_at}
                    {x.finished_at === null ? "" : ` · finished ${x.finished_at}`}
                  </p>
                  <ol className="mt-2 list-decimal pl-5">
                    {x.steps.map((s) => (
                      <li key={s.step_id}>
                        {s.action} ({s.mode}): {s.outcome}
                        {s.detail === "" ? "" : ` — ${s.detail}`}
                      </li>
                    ))}
                  </ol>
                </li>
              ))}
            </ul>
          )}
        </section>
      )}
    </section>
  );
}
