import { AiMarks, AlertAiMark } from "@/components/ai-marks";
import { EmptyState } from "@/components/incidents-table";
import { AlertStatusControl } from "@/components/triage-controls";
import {
  ScoreMeter,
  SeverityBadge,
  StatusBadge,
  Timestamp,
  railStyle,
} from "@/components/ui/badges";
import type { EventRef } from "@/lib/api/ai";
import type { AlertListItem } from "@/lib/api/types";
import Link from "next/link";

/** An alert's source events, whose marks give its own. A built-in rule's cites none. */
function sourceEvents({ agent_id, source_events }: AlertListItem): EventRef[] {
  return source_events.map((event_id) => ({ agent_id, event_id }));
}

/**
 * Alerts list (SPEC-026 §Operational §9, phase 2): one row per alert with its severity, status,
 * title, rule, score and event time; the title links to the alert's page, and a suppressed alert
 * carries its badge (SPEC-031 §Operational §7); with `canTriage`, an admin's or an analyst's page
 * (§Operational §1), each open alert's status control. The AI's mark is under the title, and
 * changes nothing else of the row (SPEC-039 §Operational §11).
 */
export function AlertsTable({ items, canTriage }: { items: AlertListItem[]; canTriage: boolean }) {
  if (items.length === 0) {
    return <EmptyState testId="alerts-empty">No alerts.</EmptyState>;
  }

  return (
    <AiMarks events={items.flatMap(sourceEvents)}>
      <div className="cg-panel overflow-x-auto">
        <table data-testid="alerts-table" className="cg-table">
          <thead>
            <tr>
              <th>Severity</th>
              <th>Status</th>
              <th>Alert</th>
              <th>Rule</th>
              <th>Score</th>
              <th>Time</th>
              {canTriage && <th>Triage</th>}
            </tr>
          </thead>
          <tbody>
            {items.map((a) => (
              <tr key={a.alert_id} data-testid="alert-row">
                <td className="cg-rail w-[1%]" style={railStyle(a.severity_id)}>
                  <SeverityBadge severityId={a.severity_id} />
                </td>
                <td className="w-[1%]">
                  <StatusBadge status={a.status} />
                </td>
                <td className="min-w-[14rem]">
                  <div className="flex flex-col gap-1">
                    <Link href={`/alerts/${a.alert_id}`} className="cg-link font-semibold">
                      {a.title}
                    </Link>
                    {a.suppression_id !== null && a.suppression_id !== undefined && (
                      <span
                        data-testid="suppressed-badge"
                        className="w-fit rounded-[3px] border border-line bg-sunken px-1.5 py-px text-[11.5px] font-semibold text-ink-muted"
                      >
                        Suppressed
                      </span>
                    )}
                    <AlertAiMark events={sourceEvents(a)} />
                  </div>
                </td>
                <td translate="no" className="cg-data text-ink-muted">
                  {a.rule_id ?? "—"}
                </td>
                <td className="w-[1%]">
                  <ScoreMeter score={a.final_score} />
                </td>
                <td className="w-[1%]">
                  <Timestamp value={a.event_time} stacked />
                </td>
                {canTriage && (
                  <td className="w-[1%]">
                    <AlertStatusControl
                      alertId={a.alert_id}
                      status={a.status}
                      revision={a.revision}
                      compact
                    />
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </AiMarks>
  );
}
