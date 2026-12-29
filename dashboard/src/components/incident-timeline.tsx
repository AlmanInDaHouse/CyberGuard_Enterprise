import { EventRows } from "@/components/event-rows";
import { buttonVariants } from "@/components/ui/button";
import { type ExplorerRead, eventsHref, explorerMessage } from "@/lib/api/events";
import type { KnownHost } from "@/lib/api/response";
import { cn } from "@/lib/utils";

// SPEC-032 §Operational §6, an incident's two tabs: *Overview*, its content before the explorer,
// and *Timeline*, its agent's events around its alerts, chosen by the address (`?tab=timeline`),
// so that the timeline is read only when its tab is open. The address holds the tab and the
// timeline's cursor alone (§5).

export type IncidentTab = "overview" | "timeline";

/** The tabs, each a link to the incident's page; the one shown is the current one. */
export function IncidentTabs({ incidentId, tab }: { incidentId: string; tab: IncidentTab }) {
  const tabs: [IncidentTab, string, string][] = [
    ["overview", "Overview", `/incidents/${incidentId}`],
    ["timeline", "Timeline", `/incidents/${incidentId}?tab=timeline`],
  ];
  return (
    <nav aria-label="Incident tabs" className="flex items-stretch gap-1 border-b border-line">
      {tabs.map(([value, label, href]) => (
        <a
          key={value}
          href={href}
          aria-current={value === tab ? "page" : undefined}
          className={cn(
            "relative px-3 py-2 text-[13px] font-semibold tracking-[0.02em]",
            value === tab ? "text-ink" : "text-ink-muted hover:text-ink",
            "after:absolute after:inset-x-3 after:bottom-[-1px] after:h-[2px] after:rounded-full",
            value === tab ? "after:bg-accent" : "after:bg-transparent",
          )}
        >
          {label}
        </a>
      ))}
    </nav>
  );
}

/**
 * The Timeline tab: the incident's agent's events over `window` (its alerts' times widened by 30
 * minutes on each side, at most 7 days), oldest first, the events its alerts cite marked as
 * evidence; *Later* pages through, the cursor in the address; *Open in Events* opens the same
 * window in `/events`'s host timeline. `read` is null when the incident has no alert. With
 * `canOrder`, a process's start can be ended on `host`, the incident's (SPEC-037 §Operational §10);
 * with `canReadLines`, its command line can be shown (SPEC-041 §Operational §6).
 */
export function IncidentTimeline({
  incidentId,
  agentId,
  window,
  read,
  evidence,
  canOrder = false,
  canCopy = false,
  canReadLines = false,
  host,
}: {
  incidentId: string;
  agentId: string;
  window: { from: string; to: string } | null;
  read: ExplorerRead | null;
  evidence: ReadonlySet<string>;
  canOrder?: boolean;
  canCopy?: boolean;
  canReadLines?: boolean;
  host?: KnownHost;
}) {
  return (
    <section aria-label="Timeline" className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-[13px] text-ink-muted">
          {window === null ? (
            "The incident has no alert to place its timeline."
          ) : (
            <>
              The agent's events from <span className="cg-data">{window.from}</span> to{" "}
              <span className="cg-data">{window.to}</span>, oldest first; the events its alerts cite
              are marked. Each read is recorded in the audit log.
            </>
          )}
        </p>
        {window !== null && (
          <a
            className={buttonVariants({ variant: "secondary", size: "sm" })}
            href={eventsHref({ mode: "timeline", agent_id: agentId, ...window })}
          >
            Open in Events
          </a>
        )}
      </div>
      {read !== null && !read.ok && (
        <p role="alert" className="cg-refusal">
          {explorerMessage(read.status, read.error)}
        </p>
      )}
      {read?.ok === true && (
        <>
          <EventRows
            items={read.data.items}
            range={window}
            evidence={evidence}
            canOrder={canOrder}
            canCopy={canCopy}
            canReadLines={canReadLines}
            ofIncident
            hosts={host === undefined ? undefined : { [agentId]: host }}
          />
          {read.data.next_cursor !== null && (
            <nav aria-label="Pages" className="flex items-center justify-end gap-2">
              <a
                className={buttonVariants({ variant: "secondary", size: "sm" })}
                href={`/incidents/${incidentId}?${new URLSearchParams({
                  tab: "timeline",
                  cursor: read.data.next_cursor,
                }).toString()}`}
              >
                Later
              </a>
            </nav>
          )}
        </>
      )}
    </section>
  );
}
