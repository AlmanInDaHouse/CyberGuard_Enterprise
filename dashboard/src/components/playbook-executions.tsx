import { EmptyState } from "@/components/incidents-table";
import { Timestamp } from "@/components/ui/badges";
import { Button } from "@/components/ui/button";
import {
  EXECUTION_STATUSES,
  type ExecutionsFilters,
  type OrgPlaybookExecution,
} from "@/lib/api/overview";
import { statusLabel } from "@/lib/triage";
import { cn } from "@/lib/utils";
import Link from "next/link";

// SPEC-033 §Operational §4 — `/playbooks`' parts: the filters by status and playbook, and the
// org's executions, each with its playbook and version, its status, its times, its incident as a
// link and its steps with their outcome and detail; a stalled run is marked in words. Machine data
// (playbook ids, actions, outcomes, ids, times) carries `translate="no"`.

/** The list's filters, a plain form that reads the page again from its first page. */
export function ExecutionsFilter({ filters }: { filters: ExecutionsFilters }) {
  return (
    <form
      method="get"
      action="/playbooks"
      aria-label="Filter executions"
      className="flex flex-wrap items-end gap-3"
    >
      <label className="cg-label" htmlFor="executions-status">
        Status
        <select
          id="executions-status"
          name="status"
          defaultValue={filters.status ?? ""}
          className="cg-input cg-input-sm min-w-[9rem]"
        >
          <option value="">Any</option>
          {EXECUTION_STATUSES.map((s) => (
            <option key={s} value={s}>
              {statusLabel(s)}
            </option>
          ))}
        </select>
      </label>
      <label className="cg-label" htmlFor="executions-playbook">
        Playbook
        <input
          id="executions-playbook"
          name="playbook_id"
          defaultValue={filters.playbook_id ?? ""}
          placeholder="pb_…"
          spellCheck={false}
          autoComplete="off"
          translate="no"
          className="cg-input cg-input-sm min-w-[14rem] font-mono"
        />
      </label>
      <Button type="submit" variant="secondary" size="sm">
        Filter
      </Button>
    </form>
  );
}

/** The org's executions, newest first. */
export function ExecutionsList({ items }: { items: OrgPlaybookExecution[] }) {
  if (items.length === 0) {
    return <EmptyState testId="playbooks-empty">No playbook executions.</EmptyState>;
  }
  return (
    <ul className="flex flex-col gap-2">
      {items.map((x) => (
        <li
          key={x.execution_id}
          data-testid="org-playbook-execution"
          className={cn(
            "cg-panel flex flex-col gap-3 p-4 text-[13px]",
            x.stalled && "border-l-[3px] border-l-ink",
          )}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="flex flex-wrap items-center gap-2">
              <span translate="no" className="cg-data font-semibold">
                {x.playbook_id} v{x.playbook_version}
              </span>
              <span className="rounded-[3px] border border-line px-1.5 text-[11px] font-medium">
                {statusLabel(x.status)}
              </span>
              {x.stalled && (
                <span className="rounded-[3px] bg-ink px-1.5 text-[11px] font-bold uppercase tracking-[0.06em] text-canvas">
                  Stalled
                </span>
              )}
            </p>
            <p className="flex flex-wrap items-center gap-1.5 text-[12px] text-ink-muted">
              Started <Timestamp value={x.started_at} />
              {x.finished_at === null ? null : (
                <>
                  {" · finished "}
                  <Timestamp value={x.finished_at} />
                </>
              )}
            </p>
          </div>
          {x.stalled && (
            <p className="text-[12px] font-medium">
              Still running more than 120 seconds after its start: its process most likely ended.
            </p>
          )}
          <p className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[12px] text-ink-muted">
            <Link href={`/incidents/${x.incident_id}`} className="cg-link">
              Incident <span translate="no">{x.incident_id}</span>
            </Link>
            <span>
              Agent{" "}
              <span translate="no" className="cg-data">
                {x.agent_id}
              </span>
            </span>
          </p>
          {x.steps.length === 0 ? (
            <p className="cg-quiet">No step recorded.</p>
          ) : (
            <ol className="flex flex-col border-l border-line-strong pl-4">
              {x.steps.map((s, n) => (
                <li key={s.step_id} className="relative py-1">
                  <span
                    aria-hidden="true"
                    className="absolute -left-[1.32rem] top-[0.62rem] size-2 rounded-full border border-line-strong bg-surface"
                  />
                  <span className="cg-data mr-2 text-ink-faint">{n + 1}.</span>
                  <span translate="no">
                    <span className="font-semibold">{s.action}</span> ({s.mode}):{" "}
                    <span>{s.outcome}</span>
                  </span>
                  {s.detail === "" ? "" : ` — ${s.detail}`}
                </li>
              ))}
            </ol>
          )}
        </li>
      ))}
    </ul>
  );
}
