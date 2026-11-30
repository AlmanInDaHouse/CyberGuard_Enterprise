import { SeverityBadge, StatusBadge, Timestamp, railStyle } from "@/components/ui/badges";
import type { IncidentListItem } from "@/lib/api/types";

/** A list's empty state, in the panel its table would fill. */
export function EmptyState({ testId, children }: { testId: string; children: string }) {
  return (
    <div className="cg-panel flex items-center justify-center px-6 py-14">
      <p data-testid={testId} className="cg-quiet">
        {children}
      </p>
    </div>
  );
}

/** MITRE ATT&CK names as tags. */
export function Tags({ items }: { items: readonly string[] }) {
  if (items.length === 0) return <span className="text-ink-faint">—</span>;
  return (
    <span translate="no" className="flex flex-wrap gap-1">
      {items.map((t) => (
        <span
          key={t}
          className="whitespace-nowrap rounded-[3px] border border-line bg-sunken px-1.5 py-px text-[11.5px] text-ink-muted"
        >
          {t}
        </span>
      ))}
    </span>
  );
}

/**
 * Incidents list — presentational (data → DOM, no auth, no fetch). Renders one row
 * per incident with its severity (SPEC-011), status, title (link to the detail), MITRE tactics,
 * alert count and event-time window (SPEC-009 §Operational §3).
 *
 * A plain anchor (not next/link) is used deliberately: full-page navigation is
 * sufficient for the MVP scope (no client-side routing required), and it keeps the
 * component free of the App Router context so it renders standalone under jsdom.
 */
export function IncidentsTable({ items }: { items: IncidentListItem[] }) {
  if (items.length === 0) {
    return <EmptyState testId="incidents-empty">No incidents.</EmptyState>;
  }

  return (
    <div className="cg-panel overflow-x-auto">
      <table data-testid="incidents-table" className="cg-table">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Status</th>
            <th>Incident</th>
            <th>MITRE tactics</th>
            <th className="text-right">Alerts</th>
            <th>Window</th>
          </tr>
        </thead>
        <tbody>
          {items.map((i) => (
            <tr key={i.incident_id} data-testid="incident-row">
              <td className="cg-rail w-[1%]" style={railStyle(i.severity_id)}>
                <SeverityBadge severityId={i.severity_id} />
              </td>
              <td className="w-[1%]">
                <StatusBadge status={i.status} />
              </td>
              <td className="min-w-[16rem]">
                <a className="cg-link font-semibold" href={`/incidents/${i.incident_id}`}>
                  {i.title}
                </a>
              </td>
              <td className="min-w-[11rem]">
                <Tags items={i.cg_mitre?.tactics ?? []} />
              </td>
              <td className="cg-data text-right">{i.alert_count}</td>
              <td className="w-[1%]">
                <Timestamp value={i.window_start} stacked />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
