import { Button } from "@/components/ui/button";
import { AGENT_STATES } from "@/lib/api/agents";
import { ALERT_STATUSES, INCIDENT_STATUSES, SEVERITIES, statusLabel } from "@/lib/triage";

// SPEC-026 §Operational §9, phase 2: the lists' filters, plain forms that read the page again
// with the filters in its address, from the first page. The page checks each value before it
// reads the api with it.

const field = "cg-label";
const input = "cg-input cg-input-sm min-w-[9rem]";
const bar = "flex flex-wrap items-end gap-3";

/** `/incidents`'s status filter. */
export function IncidentsFilter({ status }: { status: string | undefined }) {
  return (
    <form method="get" action="/incidents" aria-label="Filter incidents" className={bar}>
      <label className={field} htmlFor="incidents-status">
        Status
        <select id="incidents-status" name="status" defaultValue={status ?? ""} className={input}>
          <option value="">Any</option>
          {INCIDENT_STATUSES.map((s) => (
            <option key={s} value={s}>
              {statusLabel(s)}
            </option>
          ))}
        </select>
      </label>
      <Button type="submit" variant="secondary" size="sm">
        Filter
      </Button>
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
    <form method="get" action="/alerts" aria-label="Filter alerts" className={bar}>
      <label className={field} htmlFor="alerts-status">
        Status
        <select id="alerts-status" name="status" defaultValue={status ?? ""} className={input}>
          <option value="">Any</option>
          {ALERT_STATUSES.map((s) => (
            <option key={s} value={s}>
              {statusLabel(s)}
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
          placeholder="Any agent"
          className={`${input} cg-data w-[22rem]`}
        />
      </label>
      <Button type="submit" variant="secondary" size="sm">
        Filter
      </Button>
    </form>
  );
}

/** `/agents`'s filters: the state, active (not revoked) or revoked, and the enrolling token. */
export function AgentsFilter({
  state,
  tokenId,
}: {
  state: string | undefined;
  tokenId: string | undefined;
}) {
  return (
    <form method="get" action="/agents" aria-label="Filter agents" className={bar}>
      <label className={field} htmlFor="agents-state">
        State
        <select id="agents-state" name="state" defaultValue={state ?? ""} className={input}>
          <option value="">Any</option>
          {AGENT_STATES.map((s) => (
            <option key={s} value={s}>
              {statusLabel(s)}
            </option>
          ))}
        </select>
      </label>
      <label className={field} htmlFor="agents-token">
        Token id
        <input
          id="agents-token"
          name="token_id"
          defaultValue={tokenId ?? ""}
          pattern="[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
          placeholder="Any token"
          className={`${input} cg-data w-[22rem]`}
        />
      </label>
      <Button type="submit" variant="secondary" size="sm">
        Filter
      </Button>
    </form>
  );
}
