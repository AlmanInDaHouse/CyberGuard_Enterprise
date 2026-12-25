import { Document, Page, Text, View, renderToBuffer } from "@react-pdf/renderer";
import { type ReactElement, createElement as h } from "react";
import { line, monoLine, section, styles } from "../pdf.js";
import type { Period } from "./params.js";
import {
  ATTACK_TACTICS,
  type LoadedRule,
  type Overview,
  STALLED_AFTER_SECONDS,
  type Times,
  byCodePoint,
  readLoadedRules,
  readOverview,
} from "./queries.js";

// SPEC-033 §Data contracts §7 — the period report: a PDF built as SPEC-013's report is, from the
// same reads as the overview and the coverage, for the period, in one snapshot. It names no
// person: no requester, no assignee, no email, no user name and no host name. Its lines are
// ASCII, so that a reader extracts them as written.

/** The report's note, rendered in the PDF (item 9). */
export const PERIOD_REPORT_NOTE =
  "This report summarises the period as the stores held it when it was generated. It is not " +
  "evidence and carries no seal: an incident's evidence is its forensic export and report. A " +
  "status can change after generation. A technique listed under coverage means a rule names " +
  "it, not that every procedure of it is detected.";

/** The most high-severity incidents the report lists (§Operational §5). */
export const HIGH_SEVERITY_LIMIT = 500;
/** The lowest severity the report lists: High (OCSF 4). */
const HIGH_SEVERITY = 4;

const SEVERITY_NAMES = ["Unknown", "Informational", "Low", "Medium", "High", "Critical", "Fatal"];

interface HighIncident {
  incident_id: string;
  created_at: Date;
  title: string;
  severity_id: number;
  status: string;
}

interface PlaybookCounts {
  playbook_id: string;
  playbook_version: number;
  started: number;
  completed: number;
  failed: number;
  running: number;
  stalled: number;
}

/** Everything the report renders, from one snapshot. */
export interface PeriodReportData {
  overview: Overview;
  rules: LoadedRule[];
  high: { items: HighIncident[]; total: number };
  playbooks: PlaybookCounts[];
}

type Db = Parameters<typeof readLoadedRules>[0];

/** The report's reads for `period`, on `db` inside its snapshot. */
export async function readPeriodReport(
  db: Db,
  orgId: string,
  period: Period,
  staleMinutes: number,
  releaseVersion: string | null,
): Promise<PeriodReportData> {
  const overview = await readOverview(db, orgId, period, staleMinutes, releaseVersion);
  const rules = await readLoadedRules(db, orgId, period);
  const high = await db.query<HighIncident & { total: number }>(
    `SELECT incident_id, created_at, title, severity_id, status, (count(*) OVER ())::int AS total
       FROM ingest.incidents
      WHERE org_id = $1 AND created_at >= $2::timestamptz AND created_at < $3::timestamptz
        AND severity_id >= $4
      ORDER BY created_at DESC, incident_id DESC
      LIMIT $5`,
    [orgId, period.start, period.end, HIGH_SEVERITY, HIGH_SEVERITY_LIMIT],
  );
  const playbooks = await db.query<PlaybookCounts>(
    `SELECT playbook_id, playbook_version, count(*)::int AS started,
            (count(*) FILTER (WHERE status = 'completed'))::int AS completed,
            (count(*) FILTER (WHERE status = 'failed'))::int AS failed,
            (count(*) FILTER (WHERE status = 'running'))::int AS running,
            (count(*) FILTER (WHERE status = 'running'
                                AND started_at < now() - make_interval(secs => $4)))::int
              AS stalled
       FROM ingest.playbook_executions
      WHERE org_id = $1 AND started_at >= $2::timestamptz AND started_at < $3::timestamptz
      GROUP BY playbook_id, playbook_version
      ORDER BY playbook_id COLLATE "C", playbook_version`,
    [orgId, period.start, period.end, STALLED_AFTER_SECONDS],
  );
  return {
    overview,
    rules,
    high: { items: high.rows, total: high.rows[0]?.total ?? 0 },
    playbooks: playbooks.rows,
  };
}

const severityName = (id: number): string => SEVERITY_NAMES[id] ?? "Unknown";

function seconds(value: number | null): string {
  return value === null ? "none" : `${value} s`;
}

function timesLine(key: string, label: string, t: Times): ReactElement {
  return line(
    key,
    `${label}: ${t.incidents} incidents, mean ${seconds(t.mean_seconds)}, median ${seconds(t.median_seconds)}, pending ${t.pending}, unrecorded ${t.unrecorded}`,
  );
}

function alertLines(o: Overview): ReactElement[] {
  const a = o.alerts;
  return [
    line("al-total", `Alerts: ${a.total} not suppressed, ${a.suppressed} suppressed`),
    h(Text, { key: "al-days-h", style: styles.note }, "By day (UTC)"),
    ...a.per_day.map((d) =>
      monoLine(`al-day-${d.day}`, `${d.day}: ${d.count} alerts, ${d.suppressed} suppressed`),
    ),
    h(Text, { key: "al-sev-h", style: styles.note }, "By severity, not suppressed"),
    ...a.by_severity.map((s) =>
      line(
        `al-sev-${s.severity_id}`,
        `Alerts of severity ${s.severity_id} (${severityName(s.severity_id)}): ${s.count}`,
      ),
    ),
  ];
}

function incidentLines(o: Overview): ReactElement[] {
  const i = o.incidents;
  return [
    line("in-opened", `Incidents opened: ${i.opened}`),
    ...i.by_severity.map((s) =>
      line(
        `in-sev-${s.severity_id}`,
        `Incidents of severity ${s.severity_id} (${severityName(s.severity_id)}): ${s.count}`,
      ),
    ),
    ...i.by_status.map((s) => line(`in-st-${s.status}`, `Incidents ${s.status}: ${s.count}`)),
    h(
      Text,
      { key: "in-bl-h", style: styles.note },
      "Backlog: every incident now open, whenever created",
    ),
    ...i.backlog.map((s) => line(`in-bl-${s.status}`, `Backlog ${s.status}: ${s.count}`)),
    timesLine("in-tta", "Time to acknowledge", i.time_to_acknowledge),
    timesLine("in-ttc", "Time to close", i.time_to_close),
  ];
}

/** The built-in rules' titles (SPEC-036), as ingest writes them in `services/ingest/src/silence/rules.ts`:
 *  the catalog holds none of them, so the overview answers a null title. */
const BUILT_IN_TITLES: Readonly<Record<string, string>> = {
  "cg.agent_silent": "Agent stopped reporting",
  "cg.agent_stopped": "Agent stopped while the computer was on",
};

/** A rule's title, or why it has none in the catalog: it is built into the server, or it is gone. */
function ruleTitle(r: Overview["top_rules"][number]): string {
  if (r.title !== null) return r.title;
  if (!r.rule_id.startsWith("cg.")) return "not in the catalog";
  const title = BUILT_IN_TITLES[r.rule_id];
  return title === undefined ? "built into the server" : `${title}, built into the server`;
}

function topRuleLines(o: Overview): ReactElement[] {
  if (o.top_rules.length === 0) return [line("tr-none", "No alert of a rule in the period.")];
  return o.top_rules.map((r) =>
    line(
      `tr-${r.rule_id}`,
      `${r.rule_id}: ${ruleTitle(r)}, ${r.alerts} alerts, ${r.suppressed} suppressed`,
    ),
  );
}

function highLines(high: PeriodReportData["high"]): ReactElement[] {
  if (high.total === 0) return [line("hi-none", "None.")];
  const lines = high.items.map((x) =>
    monoLine(
      `hi-${x.incident_id}`,
      `${x.created_at.toISOString()}  ${x.incident_id}  ${x.severity_id} ${severityName(x.severity_id)}  ${x.status}  ${x.title}`,
    ),
  );
  const more = high.total - high.items.length;
  if (more > 0) lines.push(line("hi-more", `and ${more} more`));
  return lines;
}

function ruleLine(key: string, r: LoadedRule): ReactElement {
  return line(
    key,
    `${r.rule_id} (${r.level}): ${r.techniques.join(", ") || "no technique"}, ${r.enabled ? "enabled" : "disabled"}, ${r.alerts} alerts, ${r.suppressed} suppressed in the period`,
  );
}

function coverageLines(rules: LoadedRule[]): ReactElement[] {
  if (rules.length === 0) return [line("cv-none", "Ingest loaded no rule at its last start.")];
  const out: ReactElement[] = [];
  for (const tactic of ATTACK_TACTICS) {
    const named = rules.filter((r) => r.tactics.includes(tactic));
    if (named.length === 0) {
      out.push(line(`cv-${tactic}`, `${tactic}: no loaded rule`));
      continue;
    }
    out.push(line(`cv-${tactic}`, `${tactic}:`));
    for (const r of named) out.push(ruleLine(`cv-${tactic}-${r.rule_id}`, r));
  }
  const known: readonly string[] = ATTACK_TACTICS;
  const untagged = rules.filter((r) => !r.tactics.some((t) => known.includes(t)));
  if (untagged.length > 0) {
    out.push(line("cv-none-tactic", "No tactic of ATT&CK's fourteen:"));
    for (const r of untagged) out.push(ruleLine(`cv-none-${r.rule_id}`, r));
  }
  return out;
}

function agentLines(o: Overview): ReactElement[] {
  const a = o.agents;
  return [
    line("ag-active", `Active agents: ${a.active}`),
    line(
      "ag-silent",
      `Silent agents: ${a.silent} (no heartbeat for ${a.stale_minutes} minutes), ${a.silent_announced} of them shut down or asleep`,
    ),
    a.versions === null
      ? line("ag-versions", "Versions: not compared, the server has no release version X.Y.Z")
      : line(
          "ag-versions",
          `Versions against ${a.release_version}: current ${a.versions.current}, older ${a.versions.older}, newer ${a.versions.newer}, unknown ${a.versions.unknown}`,
        ),
  ];
}

function playbookLines(o: Overview, playbooks: PlaybookCounts[]): ReactElement[] {
  const p = o.playbooks;
  return [
    line(
      "pb-total",
      `Executions started: ${p.started}, completed ${p.completed}, failed ${p.failed}, running ${p.running}, stalled ${p.stalled}`,
    ),
    h(
      Text,
      { key: "pb-stalled-h", style: styles.note },
      `A stalled execution is still running ${STALLED_AFTER_SECONDS} seconds after its start.`,
    ),
    ...playbooks
      .slice()
      .sort(
        (x, y) =>
          byCodePoint(x.playbook_id, y.playbook_id) || x.playbook_version - y.playbook_version,
      )
      .map((x) =>
        line(
          `pb-${x.playbook_id}-${x.playbook_version}`,
          `${x.playbook_id} v${x.playbook_version}: started ${x.started}, completed ${x.completed}, failed ${x.failed}, running ${x.running}, stalled ${x.stalled}`,
        ),
      ),
  ];
}

function reportDocument(data: PeriodReportData) {
  const o = data.overview;
  return h(
    Document,
    { title: `CyberGuard period report ${o.period.from} to ${o.period.to}` },
    h(
      Page,
      { size: "A4", style: styles.page },
      h(Text, { style: styles.h1 }, "CyberGuard period report"),
      h(
        View,
        { style: styles.section },
        line(
          "hd-period",
          `Period: ${o.period.from} to ${o.period.to} (UTC), ${o.period.days} day${o.period.days === 1 ? "" : "s"}`,
        ),
        line("hd-generated", `Generated: ${o.generated_at}`),
        line("hd-version", `Release version: ${o.agents.release_version ?? "unknown"}`),
        h(Text, { key: "hd-note", style: styles.note }, PERIOD_REPORT_NOTE),
      ),
      section("Alerts", alertLines(o)),
      section("Incidents", incidentLines(o)),
      section("Top rules", topRuleLines(o)),
      section("High-severity incidents", highLines(data.high)),
      section("Coverage", coverageLines(data.rules)),
      section("Agents", agentLines(o)),
      section("Playbook executions", playbookLines(o, data.playbooks)),
    ),
  );
}

/** Render the report's data to a PDF. Pure: no I/O. */
export async function renderPeriodReport(data: PeriodReportData): Promise<Buffer> {
  return renderToBuffer(reportDocument(data));
}
