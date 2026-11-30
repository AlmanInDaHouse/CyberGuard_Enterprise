import { AlertStatusControl } from "@/components/triage-controls";
import type { AlertListItem } from "@/lib/api/types";

/**
 * Alerts list (SPEC-026 §Operational §9, phase 2): one row per alert with its status, title,
 * rule, severity, score and event time; with `canTriage`, an admin's or an analyst's page
 * (§Operational §1), each open alert's status control.
 */
export function AlertsTable({ items, canTriage }: { items: AlertListItem[]; canTriage: boolean }) {
  if (items.length === 0) {
    return (
      <p data-testid="alerts-empty" className="text-sm text-slate-500">
        No alerts.
      </p>
    );
  }

  return (
    <table data-testid="alerts-table" className="w-full border-collapse text-sm">
      <thead>
        <tr className="border-b text-left text-slate-500">
          <th className="py-2 pr-4">Status</th>
          <th className="py-2 pr-4">Alert</th>
          <th className="py-2 pr-4">Rule</th>
          <th className="py-2 pr-4">Severity</th>
          <th className="py-2 pr-4">Score</th>
          <th className="py-2 pr-4">Time</th>
          {canTriage && <th className="py-2 pr-4">Triage</th>}
        </tr>
      </thead>
      <tbody>
        {items.map((a) => (
          <tr key={a.alert_id} data-testid="alert-row" className="border-b align-top">
            <td className="py-2 pr-4">{a.status}</td>
            <td className="py-2 pr-4">{a.title}</td>
            <td className="py-2 pr-4">{a.rule_id ?? "—"}</td>
            <td className="py-2 pr-4">{a.severity_id}</td>
            <td className="py-2 pr-4">{a.final_score}</td>
            <td className="py-2 pr-4">{a.event_time}</td>
            {canTriage && (
              <td className="py-2 pr-4">
                <AlertStatusControl alertId={a.alert_id} status={a.status} revision={a.revision} />
              </td>
            )}
          </tr>
        ))}
      </tbody>
    </table>
  );
}
