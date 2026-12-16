import { SuppressionExpiryControl, SuppressionRevoke } from "@/components/detection-controls";
import { EmptyState } from "@/components/incidents-table";
import { Timestamp } from "@/components/ui/badges";
import { Button } from "@/components/ui/button";
import {
  CONDITION_KEYS,
  CONDITION_LABELS,
  SUPPRESSION_STATES,
  type SuppressionObject,
} from "@/lib/api/detection";
import { statusLabel } from "@/lib/triage";

// SPEC-031 §Operational §7: a rule's suppressions, each with its conditions, reason, author,
// expiry, state and count, and, for an admin, each active one's expiry and revocation controls.
// A viewer reads a `user_name` condition as withheld (Manuel's a1). Machine data is not
// translated (dashboard/README.md, *Visual design*).

/** A suppression's conditions, each named; a withheld value says so. */
export function Conditions({ suppression }: { suppression: SuppressionObject }) {
  const set = CONDITION_KEYS.filter((k) => Object.hasOwn(suppression.conditions, k));
  if (set.length === 0) {
    return (
      <span className="text-[12.5px] font-semibold">No conditions: every alert of the rule</span>
    );
  }
  return (
    <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 text-[12px]">
      {set.map((k) => {
        const value = suppression.conditions[k];
        return (
          <div key={k} className="contents">
            <dt className="text-ink-muted">{CONDITION_LABELS[k]}</dt>
            <dd className="m-0">
              {value === null || value === undefined ? (
                <span className="text-ink-faint">withheld</span>
              ) : (
                <span translate="no" className="cg-data break-all">
                  {value}
                </span>
              )}
            </dd>
          </div>
        );
      })}
    </dl>
  );
}

/** The suppressions' table; with `canManage`, an admin's page, each active one's controls. */
export function SuppressionsTable({
  items,
  canManage,
}: {
  items: SuppressionObject[];
  canManage: boolean;
}) {
  if (items.length === 0)
    return <EmptyState testId="suppressions-empty">No suppressions.</EmptyState>;
  return (
    <div className="cg-panel overflow-x-auto">
      <table data-testid="suppressions-table" className="cg-table">
        <thead>
          <tr>
            <th>State</th>
            <th>Conditions</th>
            <th>Reason</th>
            <th>Author</th>
            <th>Expiry</th>
            <th>Alerts</th>
            {canManage && <th>Control</th>}
          </tr>
        </thead>
        <tbody>
          {items.map((s) => (
            <tr key={s.suppression_id} data-testid="suppression-row">
              <td className="w-[1%] whitespace-nowrap text-[12.5px] font-medium">
                {statusLabel(s.state)}
              </td>
              <td className="min-w-[16rem]">
                <Conditions suppression={s} />
              </td>
              <td className="min-w-[12rem] text-[12.5px]">{s.reason}</td>
              <td>
                <div className="flex flex-col gap-0.5 text-[12px]">
                  <span translate="no">{s.created_by_email ?? "—"}</span>
                  <Timestamp value={s.created_at} />
                  {s.revoked_at !== null && (
                    <span className="text-ink-muted">
                      {"Revoked by "}
                      <span translate="no">{s.revoked_by_email ?? "—"}</span>
                    </span>
                  )}
                </div>
              </td>
              <td data-testid="suppression-expiry" className="w-[1%]">
                <Timestamp value={s.expires_at} stacked />
              </td>
              <td data-testid="suppression-count" className="cg-data w-[1%] text-right">
                {s.alerts_suppressed}
              </td>
              {canManage && (
                <td className="w-[1%]">
                  {s.state === "active" && (
                    <div className="flex flex-col gap-2">
                      <SuppressionExpiryControl suppressionId={s.suppression_id} />
                      <SuppressionRevoke suppressionId={s.suppression_id} />
                    </div>
                  )}
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** A rule's page's state filter: any, active, expired or revoked. */
export function SuppressionsFilter({
  ruleId,
  state,
}: { ruleId: string; state: string | undefined }) {
  return (
    <form
      method="get"
      action={`/rules/${ruleId}`}
      aria-label="Filter the suppressions"
      className="flex flex-wrap items-end gap-3"
    >
      <label className="cg-label" htmlFor="suppressions-state">
        State
        <select
          id="suppressions-state"
          name="state"
          defaultValue={state ?? ""}
          className="cg-input cg-input-sm min-w-[9rem]"
        >
          <option value="">Any</option>
          {SUPPRESSION_STATES.map((s) => (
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
