import { EmptyState, Tags } from "@/components/incidents-table";
import { Timestamp, railStyle } from "@/components/ui/badges";
import type { Coverage, CoverageRule } from "@/lib/api/overview";
import { statusLabel } from "@/lib/triage";
import { cn } from "@/lib/utils";
import Link from "next/link";
import type { ReactNode } from "react";

// SPEC-033 §Operational §4 — `/coverage`'s parts: the summary, a column per ATT&CK tactic with the
// loaded rules that name it, the techniques, the rules with their state and their alerts in 30
// days, the alerts of rules not loaded, and the note. A disabled rule and a rule fired in the
// window say so in words, not by colour alone; tactic names, technique ids and rule ids carry
// `translate="no"`.

/** The note of SPEC-033 §Data contracts §7, item 9's last sentence. */
export const COVERAGE_NOTE =
  "A technique listed under coverage means a rule names it, not that every procedure of it is detected.";

const fired = (r: CoverageRule) => r.alerts_30d + r.suppressed_30d > 0;

/** A rule's state and whether it fired in the window, in words. */
function RuleMarks({ rule }: { rule: CoverageRule }) {
  return (
    <span className="flex flex-wrap items-center gap-1.5 text-[11.5px]">
      <span className={rule.enabled ? "font-medium" : "font-semibold text-ink"}>
        {rule.enabled ? "Enabled" : "Disabled"}
      </span>
      <span aria-hidden="true" className="text-ink-faint">
        ·
      </span>
      <span className={fired(rule) ? "font-semibold" : "text-ink-muted"}>
        {fired(rule) ? "Fired" : "Not fired"}
      </span>
    </span>
  );
}

/** A tactic's or a technique's coverage, in words. */
function Covered({ covered, fired: hit }: { covered: boolean; fired: boolean }) {
  return (
    <span className="flex flex-wrap items-center gap-1.5 text-[11.5px]">
      <span className={covered ? "font-semibold" : "text-ink-muted"}>
        {covered ? "Covered" : "Not covered"}
      </span>
      {hit && (
        <>
          <span aria-hidden="true" className="text-ink-faint">
            ·
          </span>
          <span className="font-semibold">Fired</span>
        </>
      )}
    </span>
  );
}

function Part({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section aria-label={title} className="flex min-w-0 flex-col gap-3">
      <h2 className="cg-section-title">{title}</h2>
      {children}
    </section>
  );
}

/** The coverage of the loaded rules (§Data contracts §5). */
export function CoverageView({ coverage }: { coverage: Coverage }) {
  const byId = new Map(coverage.rules.map((r) => [r.rule_id, r]));
  const s = coverage.summary;
  return (
    <div className="flex flex-col gap-8">
      {coverage.catalog === null ? (
        <p data-testid="coverage-no-catalog" className="cg-panel px-4 py-3 text-[13px]">
          Ingest loaded no rule at its last start.
        </p>
      ) : (
        <p data-testid="coverage-summary" className="text-[13px]">
          <span className="font-semibold">{s.tactics_covered} of 14 tactics covered</span>,{" "}
          {s.techniques_covered} techniques covered. {s.rules} rules loaded, {s.rules_enabled}{" "}
          enabled, {s.rules_fired} fired in {coverage.window_days} days. Ingest loaded the catalog
          at <Timestamp value={coverage.catalog.loaded_at} />.
        </p>
      )}

      <Part title="Tactics">
        <div className="grid grid-cols-2 gap-2 md:grid-cols-4 xl:grid-cols-7">
          {coverage.tactics.map((t) => (
            <div
              key={t.tactic}
              data-testid="tactic-column"
              data-tactic={t.tactic}
              className={cn("cg-panel flex min-w-0 flex-col gap-2 p-3", !t.covered && "bg-sunken")}
            >
              <div className="flex flex-col gap-1 border-b border-line pb-2">
                <span translate="no" className="cg-data break-words text-[11.5px] font-semibold">
                  {t.tactic}
                </span>
                <Covered covered={t.covered} fired={t.fired} />
              </div>
              {t.rule_ids.length === 0 ? (
                <span className="text-[11.5px] text-ink-muted">No loaded rule</span>
              ) : (
                <ul className="flex flex-col gap-2">
                  {t.rule_ids.map((id) => {
                    const r = byId.get(id);
                    return (
                      <li
                        key={id}
                        className="cg-rail flex flex-col gap-1 pl-2.5"
                        style={railStyle(r?.severity_id ?? 0)}
                      >
                        <span translate="no" className="cg-data break-all text-[10.5px]">
                          {id}
                        </span>
                        {r && (
                          <>
                            <span className="text-[11px] text-ink-muted">
                              {statusLabel(r.level)}
                            </span>
                            <Tags items={r.techniques} />
                            <RuleMarks rule={r} />
                          </>
                        )}
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          ))}
        </div>
      </Part>

      <Part title="Techniques">
        {coverage.techniques.length === 0 ? (
          <EmptyState testId="techniques-empty">No loaded rule names a technique.</EmptyState>
        ) : (
          <div className="cg-panel overflow-x-auto">
            <table aria-label="Techniques" className="cg-table">
              <thead>
                <tr>
                  <th>Technique</th>
                  <th>Rules</th>
                  <th>Coverage</th>
                </tr>
              </thead>
              <tbody>
                {coverage.techniques.map((t) => (
                  <tr key={t.technique}>
                    <td translate="no" className="cg-data w-[1%] whitespace-nowrap">
                      {t.technique}
                    </td>
                    <td>
                      <Tags items={t.rule_ids} />
                    </td>
                    <td className="w-[1%] whitespace-nowrap">
                      <Covered covered={t.covered} fired={t.fired} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Part>

      <Part title="Rules">
        {coverage.rules.length === 0 ? (
          <EmptyState testId="coverage-rules-empty">No rules are loaded.</EmptyState>
        ) : (
          <div className="cg-panel overflow-x-auto">
            <table aria-label="Rules" className="cg-table">
              <thead>
                <tr>
                  <th>Level</th>
                  <th>Rule</th>
                  <th>Tactics</th>
                  <th>Techniques</th>
                  <th>State</th>
                  <th className="text-right">Alerts, {coverage.window_days} days</th>
                  <th className="text-right">Suppressed, {coverage.window_days} days</th>
                  <th>Last alert</th>
                </tr>
              </thead>
              <tbody>
                {coverage.rules.map((r) => (
                  <tr key={r.rule_id}>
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
                    <td>
                      <Tags items={r.tactics} />
                    </td>
                    <td>
                      <Tags items={r.techniques} />
                    </td>
                    <td>
                      <RuleMarks rule={r} />
                    </td>
                    <td className="cg-data w-[1%] text-right">{r.alerts_30d}</td>
                    <td className="cg-data w-[1%] text-right">{r.suppressed_30d}</td>
                    <td className="w-[1%]">
                      {r.last_alert_at === null ? (
                        <span className="text-ink-faint">—</span>
                      ) : (
                        <Timestamp value={r.last_alert_at} stacked />
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Part>

      <Part title="Alerts of rules not loaded">
        <p className="text-[12px] text-ink-muted">
          Alerts of the last {coverage.window_days} days whose rule ingest did not load at its last
          start: a rule since removed, or one the catalog never held.
        </p>
        <div className="cg-panel overflow-x-auto">
          <table aria-label="Alerts of rules not loaded" className="cg-table">
            <thead>
              <tr>
                <th>Rule</th>
                <th className="text-right">Alerts, {coverage.window_days} days</th>
                <th className="text-right">Suppressed, {coverage.window_days} days</th>
                <th>Last alert</th>
              </tr>
            </thead>
            <tbody>
              {coverage.not_loaded.length === 0 ? (
                <tr>
                  <td colSpan={4} className="cg-quiet">
                    None.
                  </td>
                </tr>
              ) : (
                coverage.not_loaded.map((r) => (
                  <tr key={r.rule_id}>
                    <td className="min-w-[16rem]">
                      <div className="flex flex-col gap-0.5">
                        <span className={r.title === null ? "text-ink-muted" : "font-semibold"}>
                          {r.title ?? "Not in the catalog"}
                        </span>
                        <span translate="no" className="cg-data text-[11px] text-ink-muted">
                          {r.rule_id}
                        </span>
                      </div>
                    </td>
                    <td className="cg-data w-[1%] text-right">{r.alerts_30d}</td>
                    <td className="cg-data w-[1%] text-right">{r.suppressed_30d}</td>
                    <td className="w-[1%]">
                      {r.last_alert_at === null ? (
                        <span className="text-ink-faint">—</span>
                      ) : (
                        <Timestamp value={r.last_alert_at} stacked />
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </Part>

      <p
        data-testid="coverage-note"
        className="border-t border-line pt-4 text-[12px] text-ink-muted"
      >
        {COVERAGE_NOTE}
      </p>
    </div>
  );
}
