import { Button } from "@/components/ui/button";
import { AGENT_STATES } from "@/lib/api/agents";
import {
  type AuditLogQuery,
  OBJECT_KINDS,
  OUTCOMES,
  type TriageHistoryQuery,
} from "@/lib/api/audit";
import {
  type DetectionHistoryQuery,
  HISTORY_OBJECT_KINDS,
  SUPPRESSED_FILTERS,
} from "@/lib/api/detection";
import {
  ORDER_ACTIONS,
  ORDER_STATES,
  type OrdersQuery,
  actionLabel,
  stateLabel,
} from "@/lib/api/response";
import { ALERT_STATUSES, INCIDENT_STATUSES, SEVERITIES, statusLabel } from "@/lib/triage";

// SPEC-026 §Operational §9, phase 2: the lists' filters, plain forms that read the page again
// with the filters in its address, from the first page. The page checks each value before it
// reads the api with it.

const field = "cg-label";
// No field is wider than a phone: the width left inside the page's side margins.
const input = "cg-input cg-input-sm min-w-[9rem] max-w-[calc(100vw-3rem)]";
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

/** `/alerts`'s filters: status, severity, agent and, since SPEC-031, the suppressed alerts:
 *  hidden by default, included, or alone. */
export function AlertsFilter({
  status,
  severityId,
  agentId,
  suppressed,
}: {
  status: string | undefined;
  severityId: string | undefined;
  agentId: string | undefined;
  suppressed?: string | undefined;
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
      <label className={field} htmlFor="alerts-suppressed">
        Suppressed
        <select
          id="alerts-suppressed"
          name="suppressed"
          defaultValue={suppressed ?? ""}
          className={input}
        >
          {SUPPRESSED_FILTERS.map((s) => (
            <option key={s.value} value={s.value === "exclude" ? "" : s.value}>
              {s.label}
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

/** `/response`'s filters (SPEC-037 §Operational §10): the host, the order and its state. */
export function OrdersFilter({ query }: { query: OrdersQuery }) {
  return (
    <form method="get" action="/response" aria-label="Filter orders" className={bar}>
      <label className={field} htmlFor="orders-action">
        Order
        <select
          id="orders-action"
          name="action"
          defaultValue={query.action ?? ""}
          className={input}
        >
          <option value="">Any</option>
          {ORDER_ACTIONS.map((a) => (
            <option key={a} value={a}>
              {actionLabel(a)}
            </option>
          ))}
        </select>
      </label>
      <label className={field} htmlFor="orders-state">
        State
        <select id="orders-state" name="state" defaultValue={query.state ?? ""} className={input}>
          <option value="">Any</option>
          {ORDER_STATES.map((s) => (
            <option key={s} value={s}>
              {stateLabel(s)}
            </option>
          ))}
        </select>
      </label>
      <label className={field} htmlFor="orders-agent">
        Agent id
        <input
          id="orders-agent"
          name="agent_id"
          defaultValue={query.agent_id ?? ""}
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

const timeField = `${input} cg-data w-[15rem]`;
const timePlaceholder = "2026-11-30T00:00:00Z";

/** `/audit`'s audit log filters: action, user, outcome and a time range, as the api reads them. */
export function AuditLogFilter({ query }: { query: AuditLogQuery }) {
  return (
    <form method="get" action="/audit" aria-label="Filter the audit log" className={bar}>
      <label className={field} htmlFor="audit-action">
        Action
        <input
          id="audit-action"
          name="action"
          defaultValue={query.action ?? ""}
          placeholder="Any action"
          className={`${input} cg-data w-[14rem]`}
        />
      </label>
      <label className={field} htmlFor="audit-user">
        User id
        <input
          id="audit-user"
          name="user_id"
          defaultValue={query.user_id ?? ""}
          placeholder="Any user"
          className={`${input} cg-data w-[22rem]`}
        />
      </label>
      <label className={field} htmlFor="audit-outcome">
        Outcome
        <select
          id="audit-outcome"
          name="outcome"
          defaultValue={query.outcome ?? ""}
          className={input}
        >
          <option value="">Any</option>
          {OUTCOMES.map((o) => (
            <option key={o} value={o}>
              {statusLabel(o)}
            </option>
          ))}
        </select>
      </label>
      <label className={field} htmlFor="audit-since">
        Since
        <input
          id="audit-since"
          name="since"
          defaultValue={query.since ?? ""}
          placeholder={timePlaceholder}
          className={timeField}
        />
      </label>
      <label className={field} htmlFor="audit-until">
        Until
        <input
          id="audit-until"
          name="until"
          defaultValue={query.until ?? ""}
          placeholder={timePlaceholder}
          className={timeField}
        />
      </label>
      <Button type="submit" variant="secondary" size="sm">
        Filter
      </Button>
    </form>
  );
}

/** `/audit`'s triage history filters: the object's kind and id and a time range. */
export function TriageHistoryFilter({ query }: { query: TriageHistoryQuery }) {
  return (
    <form method="get" action="/audit" aria-label="Filter the triage history" className={bar}>
      <input type="hidden" name="view" value="triage" />
      <label className={field} htmlFor="history-kind">
        Object
        <select
          id="history-kind"
          name="object_kind"
          defaultValue={query.object_kind ?? ""}
          className={input}
        >
          <option value="">Any</option>
          {OBJECT_KINDS.map((k) => (
            <option key={k} value={k}>
              {statusLabel(k)}
            </option>
          ))}
        </select>
      </label>
      <label className={field} htmlFor="history-object">
        Object id
        <input
          id="history-object"
          name="object_id"
          defaultValue={query.object_id ?? ""}
          placeholder="Any object"
          className={`${input} cg-data w-[22rem]`}
        />
      </label>
      <label className={field} htmlFor="history-since">
        Since
        <input
          id="history-since"
          name="since"
          defaultValue={query.since ?? ""}
          placeholder={timePlaceholder}
          className={timeField}
        />
      </label>
      <label className={field} htmlFor="history-until">
        Until
        <input
          id="history-until"
          name="until"
          defaultValue={query.until ?? ""}
          placeholder={timePlaceholder}
          className={timeField}
        />
      </label>
      <Button type="submit" variant="secondary" size="sm">
        Filter
      </Button>
    </form>
  );
}

/** `/audit`'s detection controls' history filters (SPEC-031): the object's kind, a rule or a
 *  suppression, its id, and a time range. */
export function DetectionHistoryFilter({ query }: { query: DetectionHistoryQuery }) {
  return (
    <form
      method="get"
      action="/audit"
      aria-label="Filter the detection controls' history"
      className={bar}
    >
      <input type="hidden" name="view" value="detection" />
      <label className={field} htmlFor="detection-kind">
        Object
        <select
          id="detection-kind"
          name="object_kind"
          defaultValue={query.object_kind ?? ""}
          className={input}
        >
          <option value="">Any</option>
          {HISTORY_OBJECT_KINDS.map((k) => (
            <option key={k} value={k}>
              {statusLabel(k)}
            </option>
          ))}
        </select>
      </label>
      <label className={field} htmlFor="detection-object">
        Object id
        <input
          id="detection-object"
          name="object_id"
          defaultValue={query.object_id ?? ""}
          placeholder="A rule id or a suppression id"
          className={`${input} cg-data w-[22rem]`}
        />
      </label>
      <label className={field} htmlFor="detection-since">
        Since
        <input
          id="detection-since"
          name="since"
          defaultValue={query.since ?? ""}
          placeholder={timePlaceholder}
          className={timeField}
        />
      </label>
      <label className={field} htmlFor="detection-until">
        Until
        <input
          id="detection-until"
          name="until"
          defaultValue={query.until ?? ""}
          placeholder={timePlaceholder}
          className={timeField}
        />
      </label>
      <Button type="submit" variant="secondary" size="sm">
        Filter
      </Button>
    </form>
  );
}
