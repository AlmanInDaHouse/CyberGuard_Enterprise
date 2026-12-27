import { EmptyState } from "@/components/incidents-table";
import { Timestamp } from "@/components/ui/badges";
import { type AuditLogItem, type TriageHistoryItem, actionWords } from "@/lib/api/audit";
import type { DetectionHistoryItem } from "@/lib/api/detection";
import { statusLabel } from "@/lib/triage";
import { cn } from "@/lib/utils";
import { CircleAlert, CircleCheck, CircleSlash, type LucideIcon } from "lucide-react";
import Link from "next/link";

// SPEC-026 §Operational §9, phase 4: the audit view's views, `audit_log` and the triage history,
// and SPEC-031's third, the detection controls' history, each a read of its own that the api
// records (§Operational §8). Machine data is not
// translated (dashboard/README.md, *Visual design*).

export type AuditView = "log" | "triage" | "detection";

/** The two views as tabs, the current one marked. */
export function AuditTabs({ view }: { view: AuditView }) {
  const tabs: { view: AuditView; href: string; label: string }[] = [
    { view: "log", href: "/audit", label: "Audit log" },
    { view: "triage", href: "/audit?view=triage", label: "Triage history" },
    // SPEC-031 §Operational §7: the detection controls' history.
    { view: "detection", href: "/audit?view=detection", label: "Detection controls" },
  ];
  return (
    <nav aria-label="Audit views" className="flex gap-1 border-b border-line text-[13px]">
      {tabs.map((t) => {
        const current = t.view === view;
        return (
          <Link
            key={t.view}
            href={t.href}
            aria-current={current ? "page" : undefined}
            className={cn(
              "-mb-px border-b-2 px-3 py-2 font-semibold",
              current
                ? "border-accent text-ink"
                : "border-transparent text-ink-muted hover:text-ink",
            )}
          >
            {t.label}
          </Link>
        );
      })}
    </nav>
  );
}

const OUTCOME_GLYPHS: Record<string, LucideIcon> = {
  ok: CircleCheck,
  denied: CircleSlash,
  error: CircleAlert,
};

/** An audit row's outcome, with a glyph of its own so that it does not rest on colour. */
function Outcome({ outcome }: { outcome: string }) {
  const Glyph = OUTCOME_GLYPHS[outcome] ?? CircleAlert;
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 whitespace-nowrap text-[12.5px] font-medium",
        outcome === "ok" ? "text-ink-muted" : "font-semibold text-ink",
      )}
    >
      <Glyph aria-hidden="true" className="size-3.5" strokeWidth={2.25} />
      {statusLabel(outcome)}
    </span>
  );
}

const none = <span className="text-ink-faint">—</span>;

/** `audit_log`'s rows: time, acting user, action, target, outcome, source address and detail. */
export function AuditLogTable({ items }: { items: AuditLogItem[] }) {
  if (items.length === 0) return <EmptyState testId="audit-empty">No rows.</EmptyState>;
  return (
    <div className="cg-panel overflow-x-auto">
      <table data-testid="audit-log-table" className="cg-table">
        <thead>
          <tr>
            <th>Time</th>
            <th>User</th>
            <th>Action</th>
            <th>Target</th>
            <th>Outcome</th>
            <th>Source address</th>
            <th>Detail</th>
          </tr>
        </thead>
        <tbody>
          {items.map((row) => (
            <tr key={row.id}>
              <td className="w-[1%]">
                <Timestamp value={row.occurred_at} stacked />
              </td>
              <td>
                {row.user_email !== null ? (
                  <span translate="no">{row.user_email}</span>
                ) : row.user_id !== null ? (
                  <span translate="no" className="cg-data text-[11px]">
                    {row.user_id}
                  </span>
                ) : (
                  none
                )}
              </td>
              <td>
                <span translate="no" className="cg-data font-semibold">
                  {row.action}
                </span>
                {actionWords(row.action) !== null && (
                  <span className="block text-[12px] text-ink-muted">
                    {actionWords(row.action)}
                  </span>
                )}
              </td>
              <td>
                {row.target_id === null ? (
                  none
                ) : (
                  <span translate="no" className="cg-data text-[11px]">
                    {row.target_id}
                  </span>
                )}
              </td>
              <td>
                <Outcome outcome={row.outcome} />
              </td>
              <td>
                {row.source_ip === null ? (
                  none
                ) : (
                  <span translate="no" className="cg-data">
                    {row.source_ip}
                  </span>
                )}
              </td>
              <td>
                {row.detail === null ? (
                  none
                ) : (
                  <span translate="no" className="flex flex-col gap-0.5 cg-data text-[11px]">
                    {Object.entries(row.detail).map(([k, v]) => (
                      <span key={k}>{`${k}=${v}`}</span>
                    ))}
                  </span>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** A value of the history: an assignee's email when it names one, else the value. */
function Value({ value, email }: { value: string | null; email: string | null }) {
  if (value === null) return <span className="text-ink-faint">none</span>;
  return (
    <span translate="no" className={email ? undefined : "cg-data"}>
      {email ?? value}
    </span>
  );
}

/** The triage history's rows: time, object, field, the values before and after, and the
 *  database role that made the change. */
export function TriageHistoryTable({ items }: { items: TriageHistoryItem[] }) {
  if (items.length === 0) return <EmptyState testId="audit-empty">No rows.</EmptyState>;
  return (
    <div className="cg-panel overflow-x-auto">
      <table data-testid="triage-history-table" className="cg-table">
        <thead>
          <tr>
            <th>Time</th>
            <th>Object</th>
            <th>Field</th>
            <th>From</th>
            <th>To</th>
            <th>Role</th>
          </tr>
        </thead>
        <tbody>
          {items.map((row) => (
            <tr key={row.history_id}>
              <td className="w-[1%]">
                <Timestamp value={row.changed_at} stacked />
              </td>
              <td>
                <div className="flex flex-col gap-0.5">
                  <span className="text-[12px] text-ink-muted">{statusLabel(row.object_kind)}</span>
                  {row.object_kind === "incident" ? (
                    <Link
                      translate="no"
                      href={`/incidents/${row.object_id}`}
                      className="cg-link cg-data text-[11px]"
                    >
                      {row.object_id}
                    </Link>
                  ) : (
                    <span translate="no" className="cg-data text-[11px]">
                      {row.object_id}
                    </span>
                  )}
                </div>
              </td>
              <td translate="no" className="cg-data">
                {row.field}
              </td>
              <td>
                <Value value={row.old_value} email={row.old_email} />
              </td>
              <td>
                <Value value={row.new_value} email={row.new_email} />
              </td>
              <td translate="no" className="cg-data">
                {row.changed_by_role}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** The detection controls' history's rows (SPEC-031 §Data contracts §1): time, object, field, the
 *  values before and after, the rule state's reason, and the database role that made the change. */
export function DetectionHistoryTable({ items }: { items: DetectionHistoryItem[] }) {
  if (items.length === 0) return <EmptyState testId="audit-empty">No rows.</EmptyState>;
  return (
    <div className="cg-panel overflow-x-auto">
      <table data-testid="detection-history-table" className="cg-table">
        <thead>
          <tr>
            <th>Time</th>
            <th>Object</th>
            <th>Field</th>
            <th>From</th>
            <th>To</th>
            <th>Reason</th>
            <th>Role</th>
          </tr>
        </thead>
        <tbody>
          {items.map((row) => (
            <tr key={row.history_id}>
              <td className="w-[1%]">
                <Timestamp value={row.changed_at} stacked />
              </td>
              <td>
                <div className="flex flex-col gap-0.5">
                  <span className="text-[12px] text-ink-muted">{statusLabel(row.object_kind)}</span>
                  {row.object_kind === "rule" ? (
                    <Link
                      translate="no"
                      href={`/rules/${row.object_id}`}
                      className="cg-link cg-data text-[11px]"
                    >
                      {row.object_id}
                    </Link>
                  ) : (
                    <span translate="no" className="cg-data text-[11px]">
                      {row.object_id}
                    </span>
                  )}
                </div>
              </td>
              <td translate="no" className="cg-data">
                {row.field}
              </td>
              <td>
                <Value value={row.old_value} email={null} />
              </td>
              <td>
                <Value value={row.new_value} email={null} />
              </td>
              <td className="text-[12.5px]">{row.reason === null ? none : row.reason}</td>
              <td translate="no" className="cg-data">
                {row.changed_by_role}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
