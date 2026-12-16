import { RuleStateControl } from "@/components/detection-controls";
import { EmptyState, Tags } from "@/components/incidents-table";
import { railStyle } from "@/components/ui/badges";
import type { RuleObject } from "@/lib/api/detection";
import { statusLabel } from "@/lib/triage";
import Link from "next/link";

/** A rule's state in the org: enabled or disabled, with the last change's reason. */
export function RuleStateBadge({ rule }: { rule: RuleObject }) {
  return (
    <div className="flex flex-col gap-0.5">
      <span className={rule.enabled ? "text-[12.5px] font-medium" : "text-[12.5px] font-semibold"}>
        {rule.enabled ? "Enabled" : "Disabled"}
      </span>
      {rule.state !== null && (
        <span className="text-[11.5px] text-ink-muted">{rule.state.reason}</span>
      )}
    </div>
  );
}

/**
 * `/rules`' table (SPEC-031 §Operational §7): one row per loaded rule with its title and id, its
 * level, its category, its ATT&CK tactics and techniques, its state, its alerts of the last 30
 * days without and with a suppression, and its active suppressions; with `canManage`, an
 * admin's page, each row's state control.
 */
export function RulesTable({ items, canManage }: { items: RuleObject[]; canManage: boolean }) {
  if (items.length === 0) return <EmptyState testId="rules-empty">No rules are loaded.</EmptyState>;
  return (
    <div className="cg-panel overflow-x-auto">
      <table data-testid="rules-table" className="cg-table">
        <thead>
          <tr>
            <th>Level</th>
            <th>Rule</th>
            <th>Category</th>
            <th>Tactics</th>
            <th>Techniques</th>
            <th>State</th>
            <th>Alerts, 30 days</th>
            <th>Suppressed, 30 days</th>
            <th>Active suppressions</th>
            {canManage && <th>Control</th>}
          </tr>
        </thead>
        <tbody>
          {items.map((r) => (
            <tr key={r.rule_id} data-testid="rule-row">
              <td className="cg-rail w-[1%]" style={railStyle(r.severity_id)}>
                <span className="whitespace-nowrap text-[12.5px] font-medium">
                  {statusLabel(r.level)}
                </span>
              </td>
              <td className="min-w-[16rem]">
                <div className="flex flex-col gap-0.5">
                  <Link href={`/rules/${r.rule_id}`} className="cg-link font-semibold">
                    {r.title}
                  </Link>
                  <span translate="no" className="cg-data text-[11px] text-ink-muted">
                    {r.rule_id}
                  </span>
                </div>
              </td>
              <td translate="no" className="cg-data text-ink-muted">
                {r.category}
              </td>
              <td>
                <Tags items={r.cg_mitre.tactics} />
              </td>
              <td>
                <Tags items={r.cg_mitre.techniques} />
              </td>
              <td>
                <RuleStateBadge rule={r} />
              </td>
              <td data-testid="alerts-30d" className="cg-data w-[1%] text-right">
                {r.alerts_30d}
              </td>
              <td data-testid="suppressed-30d" className="cg-data w-[1%] text-right">
                {r.suppressed_30d}
              </td>
              <td data-testid="active-suppressions" className="cg-data w-[1%] text-right">
                {r.active_suppressions}
              </td>
              {canManage && (
                <td className="w-[1%]">
                  <RuleStateControl ruleId={r.rule_id} title={r.title} enabled={r.enabled} />
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
