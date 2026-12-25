import { SeverityBadge, Timestamp } from "@/components/ui/badges";
import { buttonVariants } from "@/components/ui/button";
import { listPath } from "@/lib/api/incidents";
import {
  type Overview,
  PERIOD_CHOICES,
  STALE_CHOICES,
  type Times,
  duration,
  lastDays,
} from "@/lib/api/overview";
import { builtInTitle, isBuiltInRule } from "@/lib/api/silence";
import { statusLabel } from "@/lib/triage";

import { FileText } from "lucide-react";
import Link from "next/link";
import type { ReactNode } from "react";

// SPEC-033 §Operational §4 — `/overview`'s parts: the KPIs of §Data contracts §4, two charts drawn
// as inline SVG with their figures also in a table, the period's and the silence threshold's
// choices, and the period report's download. The warm ramp is for the severities alone
// (dashboard/README.md, *Visual design*); machine data carries `translate="no"`.

/** A figure of the overview: its label, its value, and what it is over. */
function Kpi({
  name,
  label,
  value,
  children,
}: {
  name: string;
  label: string;
  value: ReactNode;
  children?: ReactNode;
}) {
  return (
    <div data-testid={`kpi-${name}`} className="cg-panel flex min-w-0 flex-col gap-1.5 p-4">
      <span className="cg-eyebrow text-[10px]">{label}</span>
      <span className="cg-display text-[26px] tabular-nums leading-none">{value}</span>
      {children && <span className="text-[12px] text-ink-muted">{children}</span>}
    </div>
  );
}

/** A titled part of the page. */
function Part({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section aria-label={title} className="flex min-w-0 flex-col gap-3">
      <h2 className="cg-section-title">{title}</h2>
      {children}
    </section>
  );
}

/** A table of `label → count` rows, its labels as row headers. */
function CountTable({
  label,
  rows,
}: {
  label: string;
  rows: { key: string; label: ReactNode; count: number }[];
}) {
  return (
    <div className="cg-panel overflow-x-auto">
      <table aria-label={label} className="cg-table">
        <tbody>
          {rows.map((r) => (
            <tr key={r.key}>
              <th scope="row" className="text-left font-medium">
                {r.label}
              </th>
              <td className="cg-data w-[1%] text-right">{r.count}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** A bar of a chart: its height, a second stacked over it, its title and its fill. */
export interface Bar {
  key: string;
  value: number;
  stacked?: number;
  title: string;
  fill: string;
  stackedFill?: string;
}

const CHART_HEIGHT = 120;
const BAR_GAP = 2;

/**
 * A bar chart drawn as inline SVG, one bar per entry, scaled to the highest. Its figures are in a
 * table beside it; the chart is the picture of that table, named by `label`.
 */
export function BarChart({ label, bars }: { label: string; bars: Bar[] }) {
  const max = Math.max(1, ...bars.map((b) => b.value + (b.stacked ?? 0)));
  const width = Math.max(bars.length * 12, 120);
  const slot = width / Math.max(bars.length, 1);
  const scale = (n: number) => (n / max) * (CHART_HEIGHT - 4);
  return (
    <svg
      role="img"
      aria-label={label}
      viewBox={`0 0 ${width} ${CHART_HEIGHT}`}
      preserveAspectRatio="none"
      className="h-32 w-full"
    >
      <line
        x1={0}
        x2={width}
        y1={CHART_HEIGHT - 0.5}
        y2={CHART_HEIGHT - 0.5}
        className="stroke-line-strong"
        strokeWidth={1}
      />
      {bars.map((b, i) => {
        const x = i * slot + BAR_GAP / 2;
        const w = Math.max(slot - BAR_GAP, 1);
        const h = scale(b.value);
        const hs = scale(b.stacked ?? 0);
        return (
          <g key={b.key} data-bar="">
            <title>{b.title}</title>
            <rect x={x} y={CHART_HEIGHT - h} width={w} height={h} className={b.fill} />
            {hs > 0 && (
              <rect
                x={x}
                y={CHART_HEIGHT - h - hs}
                width={w}
                height={hs}
                className={b.stackedFill}
              />
            )}
          </g>
        );
      })}
    </svg>
  );
}

/** Each severity's fill, from the warm ramp, written out for Tailwind to find. */
const SEVERITY_FILLS: Record<number, string> = {
  0: "fill-sev-0",
  1: "fill-sev-1",
  2: "fill-sev-2",
  3: "fill-sev-3",
  4: "fill-sev-4",
  5: "fill-sev-5",
  6: "fill-sev-6",
};

function SeverityTable({
  label,
  rows,
}: {
  label: string;
  rows: { severity_id: number; count: number }[];
}) {
  return (
    <div className="cg-panel overflow-x-auto">
      <table aria-label={label} className="cg-table">
        <thead>
          <tr>
            <th>Severity</th>
            <th className="text-right">Count</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.severity_id}>
              <td>
                <SeverityBadge severityId={r.severity_id} />
              </td>
              <td className="cg-data w-[1%] text-right">{r.count}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function timesCells(t: Times) {
  return (
    <>
      <td className="cg-data text-right">{t.incidents}</td>
      <td className="cg-data text-right">{duration(t.mean_seconds)}</td>
      <td className="cg-data text-right">{duration(t.median_seconds)}</td>
      <td className="cg-data text-right">{t.pending}</td>
      <td className="cg-data text-right">{t.unrecorded}</td>
    </>
  );
}

/** A link of a choice, marked when it is the one shown. */
function Choice({ href, current, children }: { href: string; current: boolean; children: string }) {
  return (
    <Link
      href={href}
      aria-current={current ? "true" : undefined}
      className={buttonVariants({
        variant: current ? "primary" : "secondary",
        size: "sm",
      })}
    >
      {children}
    </Link>
  );
}

/** The period's choices, the last 7, 30 or 90 days by `now`'s UTC date or two dates, the
 *  silence threshold's, and the report's download for the period shown. */
export function OverviewControls({ overview, now }: { overview: Overview; now: Date }) {
  const { from, to } = overview.period;
  const stale = String(overview.agents.stale_minutes);
  return (
    <div className="flex flex-wrap items-end justify-between gap-4">
      <div className="flex flex-wrap items-end gap-4">
        <nav aria-label="Period" className="flex flex-wrap items-center gap-2">
          {PERIOD_CHOICES.map((days) => {
            const p = lastDays(now, days);
            return (
              <Choice
                key={days}
                href={listPath("/overview", { ...p, stale_minutes: stale })}
                current={p.from === from && p.to === to}
              >
                {`Last ${days} days`}
              </Choice>
            );
          })}
        </nav>
        <form
          method="get"
          action="/overview"
          aria-label="Choose a period"
          className="flex flex-wrap items-end gap-2"
        >
          <label className="cg-label" htmlFor="overview-from">
            From
            <input
              id="overview-from"
              type="date"
              name="from"
              defaultValue={from}
              className="cg-input cg-input-sm"
            />
          </label>
          <label className="cg-label" htmlFor="overview-to">
            To
            <input
              id="overview-to"
              type="date"
              name="to"
              defaultValue={to}
              className="cg-input cg-input-sm"
            />
          </label>
          <input type="hidden" name="stale_minutes" value={stale} />
          <button type="submit" className={buttonVariants({ variant: "secondary", size: "sm" })}>
            Show
          </button>
        </form>
        <nav aria-label="Silence threshold" className="flex flex-wrap items-center gap-2">
          <span className="cg-eyebrow text-[10px]">Silent after</span>
          {STALE_CHOICES.map((c) => (
            <Choice
              key={c.minutes}
              href={listPath("/overview", { from, to, stale_minutes: c.minutes })}
              current={c.minutes === stale}
            >
              {c.label}
            </Choice>
          ))}
        </nav>
      </div>
      <a
        className={buttonVariants({ variant: "secondary", size: "sm" })}
        href={listPath("/api/reports/period", { from, to })}
      >
        <FileText aria-hidden="true" className="size-3.5" />
        Period report (PDF)
      </a>
    </div>
  );
}

/** The overview's figures (§Data contracts §4). */
export function OverviewView({ overview }: { overview: Overview }) {
  const { alerts, incidents, agents, playbooks } = overview;
  const backlog = incidents.backlog.reduce((n, b) => n + b.count, 0);
  const tta = incidents.time_to_acknowledge;
  const ttc = incidents.time_to_close;
  return (
    <div className="flex flex-col gap-8">
      <section
        aria-label="Key figures"
        className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-7"
      >
        <Kpi name="alerts" label="Alerts" value={alerts.total}>
          {alerts.suppressed} suppressed
        </Kpi>
        <Kpi name="incidents" label="Incidents opened" value={incidents.opened}>
          in the period
        </Kpi>
        <Kpi name="backlog" label="Backlog" value={backlog}>
          open now
        </Kpi>
        <Kpi
          name="time-to-acknowledge"
          label="Time to acknowledge"
          value={duration(tta.mean_seconds)}
        >
          mean; median {duration(tta.median_seconds)}, over {tta.incidents} incidents
        </Kpi>
        <Kpi name="time-to-close" label="Time to close" value={duration(ttc.mean_seconds)}>
          mean; median {duration(ttc.median_seconds)}, over {ttc.incidents} incidents
        </Kpi>
        <Kpi name="agents" label="Active agents" value={agents.active}>
          {agents.silent} silent, {agents.silent_announced} of them shut down or asleep
        </Kpi>
        <Kpi name="playbooks" label="Playbook runs" value={playbooks.started}>
          {playbooks.stalled} stalled
        </Kpi>
      </section>

      <div className="grid gap-8 lg:grid-cols-2">
        <Part title="Alerts per day">
          <div className="cg-panel p-4">
            <BarChart
              label="Alerts per day"
              bars={alerts.per_day.map((d) => ({
                key: d.day,
                value: d.count,
                stacked: d.suppressed,
                title: `${d.day}: ${d.count} alerts, ${d.suppressed} suppressed`,
                fill: "fill-ink-muted",
                stackedFill: "fill-line-strong",
              }))}
            />
            <p className="mt-2 text-[11.5px] text-ink-muted">
              Days in UTC; the lighter part of a bar is the day's suppressed alerts.
            </p>
          </div>
          <div className="cg-panel max-h-80 overflow-auto">
            <table aria-label="Alerts per day" className="cg-table">
              <thead>
                <tr>
                  <th>Day (UTC)</th>
                  <th className="text-right">Alerts</th>
                  <th className="text-right">Suppressed</th>
                </tr>
              </thead>
              <tbody>
                {alerts.per_day.map((d) => (
                  <tr key={d.day}>
                    <td translate="no" className="cg-data">
                      {d.day}
                    </td>
                    <td className="cg-data w-[1%] text-right">{d.count}</td>
                    <td className="cg-data w-[1%] text-right">{d.suppressed}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Part>

        <Part title="Incidents by severity">
          <div className="cg-panel p-4">
            <BarChart
              label="Incidents by severity"
              bars={incidents.by_severity.map((s) => ({
                key: String(s.severity_id),
                value: s.count,
                title: `Severity ${s.severity_id}: ${s.count} incidents`,
                fill: SEVERITY_FILLS[s.severity_id] ?? "fill-sev-0",
              }))}
            />
          </div>
          <SeverityTable label="Incidents by severity" rows={incidents.by_severity} />
        </Part>
      </div>

      <div className="grid gap-8 lg:grid-cols-3">
        <Part title="Incidents by status">
          <CountTable
            label="Incidents by status"
            rows={incidents.by_status.map((s) => ({
              key: s.status,
              label: statusLabel(s.status),
              count: s.count,
            }))}
          />
        </Part>
        <Part title="Backlog">
          <CountTable
            label="Backlog"
            rows={incidents.backlog.map((s) => ({
              key: s.status,
              label: statusLabel(s.status),
              count: s.count,
            }))}
          />
          <p className="text-[11.5px] text-ink-muted">Every incident now open, whenever created.</p>
        </Part>
        <Part title="Alerts by severity">
          <SeverityTable label="Alerts by severity" rows={alerts.by_severity} />
        </Part>
      </div>

      <Part title="Triage times">
        <div className="cg-panel overflow-x-auto">
          <table aria-label="Triage times" className="cg-table">
            <thead>
              <tr>
                <th>Measure</th>
                <th className="text-right">Incidents</th>
                <th className="text-right">Mean</th>
                <th className="text-right">Median</th>
                <th className="text-right">Pending</th>
                <th className="text-right">Unrecorded</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <th scope="row" className="text-left font-medium">
                  Time to acknowledge
                </th>
                {timesCells(tta)}
              </tr>
              <tr>
                <th scope="row" className="text-left font-medium">
                  Time to close
                </th>
                {timesCells(ttc)}
              </tr>
            </tbody>
          </table>
        </div>
        <p className="text-[11.5px] text-ink-muted">
          Over the incidents created in the period: to acknowledge, the first change of status away
          from open; to close, the latest change to resolved or false positive. Unrecorded incidents
          changed before the history existed.
        </p>
      </Part>

      <div className="grid gap-8 lg:grid-cols-2">
        <Part title="Agents">
          <CountTable
            label="Agents"
            rows={[
              { key: "active", label: "Active", count: agents.active },
              { key: "silent", label: "Silent", count: agents.silent },
              {
                key: "announced",
                label: "Of them, shut down or asleep",
                count: agents.silent_announced,
              },
              ...(agents.versions === null
                ? []
                : [
                    { key: "current", label: "Current", count: agents.versions.current },
                    { key: "older", label: "Older", count: agents.versions.older },
                    { key: "newer", label: "Newer", count: agents.versions.newer },
                    { key: "unknown", label: "Unknown version", count: agents.versions.unknown },
                  ]),
            ]}
          />
          <p data-testid="agents-versions" className="text-[11.5px] text-ink-muted">
            {agents.release_version === null ? (
              "The server has no release version: the agents' versions are not compared."
            ) : agents.versions === null ? (
              <>
                The server's version, <span translate="no">{agents.release_version}</span>, is not a
                release: the agents' versions are not compared.
              </>
            ) : (
              <>
                Versions against the server's release,{" "}
                <span translate="no">{agents.release_version}</span>.
              </>
            )}{" "}
            An agent is silent when it has sent no heartbeat for {agents.stale_minutes} minutes.
          </p>
        </Part>
        <Part title="Playbook executions">
          <CountTable
            label="Playbook executions"
            rows={[
              { key: "started", label: "Started", count: playbooks.started },
              { key: "completed", label: "Completed", count: playbooks.completed },
              { key: "failed", label: "Failed", count: playbooks.failed },
              { key: "running", label: "Running", count: playbooks.running },
              { key: "stalled", label: "Stalled", count: playbooks.stalled },
            ]}
          />
          <p className="text-[11.5px] text-ink-muted">
            A stalled execution is still running 120 seconds after its start.{" "}
            <Link href="/playbooks" className="cg-link">
              Every execution
            </Link>
          </p>
        </Part>
      </div>

      <Part title="Top rules">
        <div className="cg-panel overflow-x-auto">
          <table aria-label="Top rules" className="cg-table">
            <thead>
              <tr>
                <th>Rule</th>
                <th className="text-right">Alerts</th>
                <th className="text-right">Suppressed</th>
                <th>Last alert</th>
              </tr>
            </thead>
            <tbody>
              {overview.top_rules.length === 0 ? (
                <tr>
                  <td colSpan={4} className="cg-quiet">
                    No alert of a rule in the period.
                  </td>
                </tr>
              ) : (
                overview.top_rules.map((r) => (
                  <tr key={r.rule_id}>
                    <td className="min-w-[16rem]">
                      <div className="flex flex-col gap-0.5">
                        {isBuiltInRule(r.rule_id) ? (
                          <span className="font-semibold">
                            {builtInTitle(r.rule_id)}
                            <span className="block text-[12px] font-normal text-ink-muted">
                              Built into the server
                            </span>
                          </span>
                        ) : r.title === null ? (
                          <span className="text-ink-muted">Not in the catalog</span>
                        ) : (
                          <Link href={`/rules/${r.rule_id}`} className="cg-link font-semibold">
                            {r.title}
                          </Link>
                        )}
                        <span translate="no" className="cg-data text-[11px] text-ink-muted">
                          {r.rule_id}
                        </span>
                      </div>
                    </td>
                    <td className="cg-data w-[1%] text-right">{r.alerts}</td>
                    <td className="cg-data w-[1%] text-right">{r.suppressed}</td>
                    <td className="w-[1%]">
                      <Timestamp value={r.last_alert_at} stacked />
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </Part>
    </div>
  );
}
