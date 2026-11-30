import { Button } from "@/components/ui/button";
import { ALERT_STATUSES, INCIDENT_STATUSES, SEVERITIES } from "@/lib/triage";

// SPEC-026 §Operational §9, phase 2: the lists' filters, plain forms that read the page again
// with the filters in its address, from the first page. The page checks each value before it
// reads the api with it.

const field = "flex flex-col gap-1 text-sm";
const input = "rounded-md border border-slate-300 px-2 py-1";

/** `/incidents`'s status filter. */
export function IncidentsFilter({ status }: { status: string | undefined }) {
  return (
    <form
      method="get"
      action="/incidents"
      aria-label="Filter incidents"
      className="mb-4 flex items-end gap-3"
    >
      <label className={field} htmlFor="incidents-status">
        Status
        <select id="incidents-status" name="status" defaultValue={status ?? ""} className={input}>
          <option value="">Any</option>
          {INCIDENT_STATUSES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
      </label>
      <Button type="submit">Filter</Button>
    </form>
  );
}

/** `/alerts`'s filters: status, severity and agent. */
export function AlertsFilter({
  status,
  severityId,
  agentId,
}: {
  status: string | undefined;
  severityId: string | undefined;
  agentId: string | undefined;
}) {
  return (
    <form
      method="get"
      action="/alerts"
      aria-label="Filter alerts"
      className="mb-4 flex flex-wrap items-end gap-3"
    >
      <label className={field} htmlFor="alerts-status">
        Status
        <select id="alerts-status" name="status" defaultValue={status ?? ""} className={input}>
          <option value="">Any</option>
          {ALERT_STATUSES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
      </label>
      <label className={field} htmlFor="alerts-severity">
        Severity
        <select
          id="alerts-severity"
          name="severity_id"
          defaultValue={severityId ?? ""}
          className={input}
        >
          <option value="">Any</option>
          {SEVERITIES.map((s) => (
            <option key={s.id} value={s.id}>
              {s.id} {s.name}
            </option>
          ))}
        </select>
      </label>
      <label className={field} htmlFor="alerts-agent">
        Agent id
        <input
          id="alerts-agent"
          name="agent_id"
          defaultValue={agentId ?? ""}
          pattern="[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
          className={`${input} font-mono`}
        />
      </label>
      <Button type="submit">Filter</Button>
    </form>
  );
}
