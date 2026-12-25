import type { Pool, PoolClient } from "pg";
import { before, encodeCursor } from "../fleet/paging.js";
import type { Page, PlaybookExecutionStep } from "../read/types.js";
import { asStore, inTransaction } from "../stores.js";
import type { ExecutionsQuery, Period } from "./params.js";

/**
 * SPEC-033 §Data contracts §4 to §6 and §Operational §2 — the overview's figures, the ATT&CK
 * coverage and the org's playbook executions, read from Postgres through the api's grants. Every
 * read is the session's org's, but the catalog, which is the installation's. The time axis is the
 * server's `created_at` of an alert or an incident and the `started_at` of an execution; the days
 * are UTC days. Each route reads its figures in one transaction at `REPEATABLE READ`, so its parts
 * agree with one another; `now()` there is the transaction's time, the answer's `generated_at`.
 */

/** SPEC-016's fourteen ATT&CK tactics, in ATT&CK's order (`services/ingest/src/detect/engine.ts`). */
export const ATTACK_TACTICS = [
  "reconnaissance",
  "resource-development",
  "initial-access",
  "execution",
  "persistence",
  "privilege-escalation",
  "defense-evasion",
  "credential-access",
  "discovery",
  "lateral-movement",
  "collection",
  "command-and-control",
  "exfiltration",
  "impact",
] as const;

/** An incident's statuses, in their order (`incidents.status`), and the four still open. */
export const INCIDENT_STATUSES = [
  "open",
  "acknowledged",
  "investigating",
  "contained",
  "resolved",
  "false_positive",
] as const;
export const BACKLOG_STATUSES = ["open", "acknowledged", "investigating", "contained"] as const;

/** OCSF's severities, 0 to 6. */
export const SEVERITY_IDS = [0, 1, 2, 3, 4, 5, 6] as const;
/** The most rules `top_rules` answers. */
export const TOP_RULES = 10;
/** The coverage's window, in days, ending at the database's time of the read. */
export const COVERAGE_WINDOW_DAYS = 30;
/** A running execution started this long before the read is stalled: four times the run's bound
 *  of 30 seconds (SPEC-022 §Operational §6). */
export const STALLED_AFTER_SECONDS = 120;

export interface Times {
  incidents: number;
  mean_seconds: number | null;
  median_seconds: number | null;
  pending: number;
  unrecorded: number;
}

export interface Versions {
  current: number;
  older: number;
  newer: number;
  unknown: number;
}

export interface TopRule {
  rule_id: string;
  title: string | null;
  alerts: number;
  suppressed: number;
  last_alert_at: string;
}

/** The overview's answer (§Data contracts §4). */
export interface Overview {
  period: { from: string; to: string; days: number };
  generated_at: string;
  alerts: {
    total: number;
    suppressed: number;
    per_day: { day: string; count: number; suppressed: number }[];
    by_severity: { severity_id: number; count: number }[];
  };
  incidents: {
    opened: number;
    by_severity: { severity_id: number; count: number }[];
    by_status: { status: string; count: number }[];
    backlog: { status: string; count: number }[];
    time_to_acknowledge: Times;
    time_to_close: Times;
  };
  top_rules: TopRule[];
  agents: {
    active: number;
    silent: number;
    /** Of the silent ones, those whose last request said `shutdown` or `suspend` (SPEC-036
     *  Amendment 2026-12-25 §5). */
    silent_announced: number;
    stale_minutes: number;
    release_version: string | null;
    versions: Versions | null;
  };
  playbooks: {
    started: number;
    completed: number;
    failed: number;
    running: number;
    stalled: number;
  };
}

export interface CoverageRule {
  rule_id: string;
  title: string;
  level: string;
  severity_id: number;
  category: string;
  class_uid: number;
  tactics: string[];
  techniques: string[];
  enabled: boolean;
  alerts_30d: number;
  suppressed_30d: number;
  last_alert_at: string | null;
}

interface Named {
  rule_ids: string[];
  covered: boolean;
  fired: boolean;
}

/** The coverage's answer (§Data contracts §5). */
export interface Coverage {
  catalog: { rules: number; loaded_at: string } | null;
  window_days: number;
  rules: CoverageRule[];
  tactics: (Named & { tactic: string })[];
  techniques: (Named & { technique: string })[];
  not_loaded: {
    rule_id: string;
    title: string | null;
    alerts_30d: number;
    suppressed_30d: number;
    last_alert_at: string | null;
  }[];
  summary: {
    tactics_covered: number;
    techniques_covered: number;
    rules: number;
    rules_enabled: number;
    rules_fired: number;
  };
}

/** An execution of the org's list (§Data contracts §6). */
export interface OrgPlaybookExecution {
  execution_id: string;
  incident_id: string;
  agent_id: string;
  playbook_id: string;
  playbook_version: number;
  status: string;
  started_at: string;
  finished_at: string | null;
  chain_head: string | null;
  steps: PlaybookExecutionStep[];
  stalled: boolean;
}

/** A read's client, inside its transaction. */
type Db = PoolClient;

/**
 * Run `work` in one read-only transaction at `REPEATABLE READ` on one client of `pool`: every
 * statement reads the same snapshot, and `now()` is the same time. A store that cannot answer
 * fails as the store's (503).
 */
export function inSnapshot<T>(pool: Pool, work: (db: Db) => Promise<T>): Promise<T> {
  return inTransaction(asStore(pool), async (db) => {
    await db.query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY");
    return work(db);
  });
}

/** Code point order, as the rule ids and technique ids are ordered. */
export function byCodePoint(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

const iso = (d: Date | null): string | null => (d === null ? null : d.toISOString());

/** The database's time of the read: the transaction's. */
export async function readNow(db: Db): Promise<Date> {
  const r = await db.query<{ now: Date }>("SELECT now() AS now");
  return r.rows[0]?.now as Date;
}

async function readAlerts(db: Db, orgId: string, p: Period): Promise<Overview["alerts"]> {
  const r = await db.query<{ day: string; severity_id: number; suppressed: boolean; n: number }>(
    `SELECT to_char((created_at AT TIME ZONE 'UTC')::date, 'YYYY-MM-DD') AS day, severity_id,
            suppression_id IS NOT NULL AS suppressed, count(*)::int AS n
       FROM ingest.alerts
      WHERE org_id = $1 AND created_at >= $2::timestamptz AND created_at < $3::timestamptz
      GROUP BY 1, 2, 3`,
    [orgId, p.start, p.end],
  );
  const days = new Map<string, { count: number; suppressed: number }>();
  const severities = new Map<number, number>();
  let total = 0;
  let suppressed = 0;
  for (const row of r.rows) {
    const day = days.get(row.day) ?? { count: 0, suppressed: 0 };
    if (row.suppressed) {
      day.suppressed += row.n;
      suppressed += row.n;
    } else {
      day.count += row.n;
      total += row.n;
      severities.set(row.severity_id, (severities.get(row.severity_id) ?? 0) + row.n);
    }
    days.set(row.day, day);
  }
  const startMs = Date.parse(p.start);
  const per_day = Array.from({ length: p.days }, (_, i) => {
    const day = new Date(startMs + i * 86_400_000).toISOString().slice(0, 10);
    return { day, ...(days.get(day) ?? { count: 0, suppressed: 0 }) };
  });
  return {
    total,
    suppressed,
    per_day,
    by_severity: SEVERITY_IDS.map((id) => ({ severity_id: id, count: severities.get(id) ?? 0 })),
  };
}

function timesOf(row: Record<string, number | null>, prefix: "ack" | "close"): Times {
  return {
    incidents: row[`${prefix}_incidents`] ?? 0,
    mean_seconds: row[`${prefix}_mean`] ?? null,
    median_seconds: row[`${prefix}_median`] ?? null,
    pending: row[`${prefix}_pending`] ?? 0,
    unrecorded: row[`${prefix}_unrecorded`] ?? 0,
  };
}

async function readIncidents(db: Db, orgId: string, p: Period): Promise<Overview["incidents"]> {
  const opened = await db.query<{ severity_id: number; status: string; n: number }>(
    `SELECT severity_id, status, count(*)::int AS n
       FROM ingest.incidents
      WHERE org_id = $1 AND created_at >= $2::timestamptz AND created_at < $3::timestamptz
      GROUP BY 1, 2`,
    [orgId, p.start, p.end],
  );
  const backlog = await db.query<{ status: string; n: number }>(
    `SELECT status, count(*)::int AS n
       FROM ingest.incidents
      WHERE org_id = $1 AND status IN ('open', 'acknowledged', 'investigating', 'contained')
      GROUP BY 1`,
    [orgId],
  );
  // §Operational §2: to acknowledge, the first status change away from `open`; to close, the
  // latest change to `resolved` or `false_positive` of an incident closed now. Mean and median
  // by Postgres, then rounded.
  const times = await db.query<Record<string, number | null>>(
    `WITH inc AS (
       SELECT incident_id, status, created_at
         FROM ingest.incidents
        WHERE org_id = $1 AND created_at >= $2::timestamptz AND created_at < $3::timestamptz
     ), t AS (
       SELECT i.status,
              extract(epoch FROM (a.changed_at - i.created_at))::float8 AS ack,
              extract(epoch FROM (c.changed_at - i.created_at))::float8 AS closed
         FROM inc i
         LEFT JOIN LATERAL (
           SELECT h.changed_at FROM ingest.triage_history h
            WHERE h.org_id = $1 AND h.object_kind = 'incident' AND h.object_id = i.incident_id
              AND h.field = 'status' AND h.old_value = 'open'
            ORDER BY h.history_id LIMIT 1) a ON true
         LEFT JOIN LATERAL (
           SELECT h.changed_at FROM ingest.triage_history h
            WHERE h.org_id = $1 AND h.object_kind = 'incident' AND h.object_id = i.incident_id
              AND h.field = 'status' AND h.new_value IN ('resolved', 'false_positive')
            ORDER BY h.history_id DESC LIMIT 1) c
           ON i.status IN ('resolved', 'false_positive')
     )
     SELECT count(ack)::int AS ack_incidents,
            round(avg(ack)::numeric)::float8 AS ack_mean,
            round((percentile_cont(0.5) WITHIN GROUP (ORDER BY ack))::numeric)::float8
              AS ack_median,
            (count(*) FILTER (WHERE ack IS NULL AND status = 'open'))::int AS ack_pending,
            (count(*) FILTER (WHERE ack IS NULL AND status <> 'open'))::int AS ack_unrecorded,
            count(closed)::int AS close_incidents,
            round(avg(closed)::numeric)::float8 AS close_mean,
            round((percentile_cont(0.5) WITHIN GROUP (ORDER BY closed))::numeric)::float8
              AS close_median,
            (count(*) FILTER (WHERE status NOT IN ('resolved', 'false_positive')))::int
              AS close_pending,
            (count(*) FILTER (WHERE closed IS NULL AND status IN ('resolved', 'false_positive')))::int
              AS close_unrecorded
       FROM t`,
    [orgId, p.start, p.end],
  );
  const severities = new Map<number, number>();
  const statuses = new Map<string, number>();
  let count = 0;
  for (const row of opened.rows) {
    count += row.n;
    severities.set(row.severity_id, (severities.get(row.severity_id) ?? 0) + row.n);
    statuses.set(row.status, (statuses.get(row.status) ?? 0) + row.n);
  }
  const open = new Map(backlog.rows.map((row) => [row.status, row.n]));
  const t = times.rows[0] ?? {};
  return {
    opened: count,
    by_severity: SEVERITY_IDS.map((id) => ({ severity_id: id, count: severities.get(id) ?? 0 })),
    by_status: INCIDENT_STATUSES.map((s) => ({ status: s, count: statuses.get(s) ?? 0 })),
    backlog: BACKLOG_STATUSES.map((s) => ({ status: s, count: open.get(s) ?? 0 })),
    time_to_acknowledge: timesOf(t, "ack"),
    time_to_close: timesOf(t, "close"),
  };
}

async function readTopRules(db: Db, orgId: string, p: Period): Promise<TopRule[]> {
  const r = await db.query<{
    rule_id: string;
    title: string | null;
    alerts: number;
    suppressed: number;
    last_alert_at: Date;
  }>(
    `SELECT a.rule_id,
            (SELECT r.title FROM ingest.detection_rules r WHERE r.rule_id = a.rule_id) AS title,
            (count(*) FILTER (WHERE a.suppression_id IS NULL))::int AS alerts,
            (count(*) FILTER (WHERE a.suppression_id IS NOT NULL))::int AS suppressed,
            max(a.created_at) AS last_alert_at
       FROM ingest.alerts a
      WHERE a.org_id = $1 AND a.created_at >= $2::timestamptz AND a.created_at < $3::timestamptz
        AND a.rule_id IS NOT NULL
      GROUP BY a.rule_id
      ORDER BY alerts DESC, a.rule_id COLLATE "C"
      LIMIT $4`,
    [orgId, p.start, p.end, TOP_RULES],
  );
  return r.rows.map((row) => ({
    rule_id: row.rule_id,
    title: row.title,
    alerts: row.alerts,
    suppressed: row.suppressed,
    last_alert_at: row.last_alert_at.toISOString(),
  }));
}

const RELEASE = /^(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)$/;

/** An `X.Y.Z` version's three numbers, or null for any other text. */
function releaseParts(version: string | null): bigint[] | null {
  const m = version === null ? null : RELEASE.exec(version);
  return m ? [BigInt(m[1] as string), BigInt(m[2] as string), BigInt(m[3] as string)] : null;
}

/** An agent's version against the release's: compared component by component as numbers; a
 *  `NULL`, a `-dev` build or any other text is unknown. */
export function compareVersion(agentVersion: string | null, release: bigint[]): keyof Versions {
  const parts = releaseParts(agentVersion);
  if (parts === null) return "unknown";
  for (let i = 0; i < 3; i++) {
    const [a, b] = [parts[i] as bigint, release[i] as bigint];
    if (a < b) return "older";
    if (a > b) return "newer";
  }
  return "current";
}

async function readAgents(
  db: Db,
  orgId: string,
  staleMinutes: number,
  releaseVersion: string | null,
): Promise<Overview["agents"]> {
  const counts = await db.query<{ active: number; silent: number; announced: number }>(
    `SELECT (count(*) FILTER (WHERE revoked_at IS NULL))::int AS active,
            (count(*) FILTER (WHERE revoked_at IS NULL
                                AND (last_seen IS NULL
                                     OR last_seen < now() - make_interval(mins => $2))))::int
              AS silent,
            (count(*) FILTER (WHERE revoked_at IS NULL
                                AND last_seen < now() - make_interval(mins => $2)
                                AND leaving IN ('shutdown', 'suspend')))::int
              AS announced
       FROM ingest.agents WHERE org_id = $1`,
    [orgId, staleMinutes],
  );
  const release = releaseParts(releaseVersion);
  let versions: Versions | null = null;
  if (release !== null) {
    const r = await db.query<{ agent_version: string | null; n: number }>(
      `SELECT agent_version, count(*)::int AS n
         FROM ingest.agents WHERE org_id = $1 AND revoked_at IS NULL
        GROUP BY agent_version`,
      [orgId],
    );
    versions = { current: 0, older: 0, newer: 0, unknown: 0 };
    for (const row of r.rows) versions[compareVersion(row.agent_version, release)] += row.n;
  }
  return {
    active: counts.rows[0]?.active ?? 0,
    silent: counts.rows[0]?.silent ?? 0,
    silent_announced: counts.rows[0]?.announced ?? 0,
    stale_minutes: staleMinutes,
    release_version: releaseVersion,
    versions,
  };
}

async function readPlaybooks(db: Db, orgId: string, p: Period): Promise<Overview["playbooks"]> {
  const r = await db.query<Overview["playbooks"]>(
    `SELECT count(*)::int AS started,
            (count(*) FILTER (WHERE status = 'completed'))::int AS completed,
            (count(*) FILTER (WHERE status = 'failed'))::int AS failed,
            (count(*) FILTER (WHERE status = 'running'))::int AS running,
            (count(*) FILTER (WHERE status = 'running'
                                AND started_at < now() - make_interval(secs => $4)))::int
              AS stalled
       FROM ingest.playbook_executions
      WHERE org_id = $1 AND started_at >= $2::timestamptz AND started_at < $3::timestamptz`,
    [orgId, p.start, p.end, STALLED_AFTER_SECONDS],
  );
  return r.rows[0] ?? { started: 0, completed: 0, failed: 0, running: 0, stalled: 0 };
}

/** The overview's figures for `period`, read on `db` inside its snapshot. */
export async function readOverview(
  db: Db,
  orgId: string,
  period: Period,
  staleMinutes: number,
  releaseVersion: string | null,
): Promise<Overview> {
  const now = await readNow(db);
  return {
    period: { from: period.from, to: period.to, days: period.days },
    generated_at: now.toISOString(),
    alerts: await readAlerts(db, orgId, period),
    incidents: await readIncidents(db, orgId, period),
    top_rules: await readTopRules(db, orgId, period),
    agents: await readAgents(db, orgId, staleMinutes, releaseVersion),
    playbooks: await readPlaybooks(db, orgId, period),
  };
}

/** A loaded rule of the catalog with the org's state and its alerts in a window. */
export interface LoadedRule {
  rule_id: string;
  title: string;
  level: string;
  severity_id: number;
  category: string;
  class_uid: number;
  tactics: string[];
  techniques: string[];
  last_loaded_at: Date;
  enabled: boolean;
  alerts: number;
  suppressed: number;
  last_alert_at: Date | null;
}

/**
 * The catalog's loaded rules, by `rule_id`, with the org's state (enabled without a row, SPEC-031
 * §Data contracts §1) and their alerts, without and with a suppression, in the window `window`
 * names: the coverage's 30 days by the database's clock, or a period. `last_alert_at` is the
 * latest of the org's alerts of the rule, suppressed or not, whatever the window.
 */
export async function readLoadedRules(
  db: Db,
  orgId: string,
  window: Period | "coverage",
): Promise<LoadedRule[]> {
  const inWindow =
    window === "coverage"
      ? `a.created_at > now() - make_interval(days => ${COVERAGE_WINDOW_DAYS})`
      : "a.created_at >= $2::timestamptz AND a.created_at < $3::timestamptz";
  const r = await db.query<
    Omit<LoadedRule, "tactics" | "techniques"> & {
      cg_mitre: { tactics?: unknown; techniques?: unknown } | null;
    }
  >(
    `SELECT r.rule_id, r.title, r.level, r.severity_id, r.category, r.class_uid, r.cg_mitre,
            r.last_loaded_at, coalesce(s.enabled, true) AS enabled, c.alerts, c.suppressed,
            l.last_alert_at
       FROM ingest.detection_rules r
       LEFT JOIN ingest.rule_states s ON s.org_id = $1 AND s.rule_id = r.rule_id
       CROSS JOIN LATERAL (
         SELECT (count(*) FILTER (WHERE a.suppression_id IS NULL))::int AS alerts,
                (count(*) FILTER (WHERE a.suppression_id IS NOT NULL))::int AS suppressed
           FROM ingest.alerts a
          WHERE a.org_id = $1 AND a.rule_id = r.rule_id AND ${inWindow}) c
       CROSS JOIN LATERAL (
         SELECT max(a.created_at) AS last_alert_at
           FROM ingest.alerts a
          WHERE a.org_id = $1 AND a.rule_id = r.rule_id) l
      WHERE r.loaded
      ORDER BY r.rule_id COLLATE "C"`,
    window === "coverage" ? [orgId] : [orgId, window.start, window.end],
  );
  const names = (v: unknown): string[] =>
    Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
  return r.rows.map(({ cg_mitre, ...row }) => ({
    ...row,
    tactics: names(cg_mitre?.tactics),
    techniques: names(cg_mitre?.techniques),
  }));
}

/** The coverage of the catalog's loaded rules for the org (§Data contracts §5). A built-in rule's
 *  alerts are in none of it (Amendment 2026-12-18): it is loaded with ingest's code and is no rule
 *  of the catalog. */
export async function readCoverage(db: Db, orgId: string): Promise<Coverage> {
  const loaded = await readLoadedRules(db, orgId, "coverage");
  const others = await db.query<{
    rule_id: string;
    title: string | null;
    alerts_30d: number;
    suppressed_30d: number;
    last_alert_at: Date | null;
  }>(
    `SELECT a.rule_id, r.title,
            (count(*) FILTER (WHERE a.suppression_id IS NULL))::int AS alerts_30d,
            (count(*) FILTER (WHERE a.suppression_id IS NOT NULL))::int AS suppressed_30d,
            (SELECT max(b.created_at) FROM ingest.alerts b
              WHERE b.org_id = $1 AND b.rule_id = a.rule_id) AS last_alert_at
       FROM ingest.alerts a
       LEFT JOIN ingest.detection_rules r ON r.rule_id = a.rule_id
      WHERE a.org_id = $1 AND a.rule_id IS NOT NULL
        AND a.created_at > now() - make_interval(days => ${COVERAGE_WINDOW_DAYS})
        AND (r.rule_id IS NULL OR NOT r.loaded)
        AND a.rule_id !~ '^cg[.][a-z0-9_]+$'
      GROUP BY a.rule_id, r.title
      ORDER BY a.rule_id COLLATE "C"`,
    [orgId],
  );

  const rules: CoverageRule[] = loaded.map((r) => ({
    rule_id: r.rule_id,
    title: r.title,
    level: r.level,
    severity_id: r.severity_id,
    category: r.category,
    class_uid: r.class_uid,
    tactics: r.tactics,
    techniques: r.techniques,
    enabled: r.enabled,
    alerts_30d: r.alerts,
    suppressed_30d: r.suppressed,
    last_alert_at: iso(r.last_alert_at),
  }));
  const fired = (r: CoverageRule) => r.alerts_30d + r.suppressed_30d > 0;
  const entry = (named: CoverageRule[]): Named => ({
    rule_ids: named.map((r) => r.rule_id),
    covered: named.some((r) => r.enabled),
    fired: named.some(fired),
  });
  const tactics = ATTACK_TACTICS.map((tactic) => ({
    tactic,
    ...entry(rules.filter((r) => r.tactics.includes(tactic))),
  }));
  const techniqueIds = [...new Set(rules.flatMap((r) => r.techniques))].sort(byCodePoint);
  const techniques = techniqueIds.map((technique) => ({
    technique,
    ...entry(rules.filter((r) => r.techniques.includes(technique))),
  }));
  const loadedAt = loaded.reduce<Date | null>(
    (latest, r) => (latest === null || r.last_loaded_at > latest ? r.last_loaded_at : latest),
    null,
  );
  return {
    catalog: loadedAt === null ? null : { rules: rules.length, loaded_at: loadedAt.toISOString() },
    window_days: COVERAGE_WINDOW_DAYS,
    rules,
    tactics,
    techniques,
    not_loaded: others.rows.map((row) => ({
      rule_id: row.rule_id,
      title: row.title,
      alerts_30d: row.alerts_30d,
      suppressed_30d: row.suppressed_30d,
      last_alert_at: iso(row.last_alert_at),
    })),
    summary: {
      tactics_covered: tactics.filter((t) => t.covered).length,
      techniques_covered: techniques.filter((t) => t.covered).length,
      rules: rules.length,
      rules_enabled: rules.filter((r) => r.enabled).length,
      rules_fired: rules.filter(fired).length,
    },
  };
}

interface ExecutionRow {
  execution_id: string;
  incident_id: string;
  agent_id: string;
  playbook_id: string;
  playbook_version: number;
  status: string;
  started_at: Date;
  finished_at: Date | null;
  chain_head: string | null;
  steps: PlaybookExecutionStep[];
  stalled: boolean;
  micros: string;
}

/** The org's executions, `(started_at, execution_id)` descending, by the list's filters and page
 *  (§Data contracts §6). */
export async function listExecutions(
  db: Db,
  orgId: string,
  q: ExecutionsQuery,
): Promise<Page<OrgPlaybookExecution>> {
  const args: unknown[] = [orgId, STALLED_AFTER_SECONDS];
  const where = ["org_id = $1"];
  if (q.status !== undefined) {
    args.push(q.status);
    where.push(`status = $${args.length}`);
  }
  if (q.playbookId !== undefined) {
    args.push(q.playbookId);
    where.push(`playbook_id = $${args.length}`);
  }
  if (q.since !== undefined) {
    args.push(q.since);
    where.push(`started_at >= $${args.length}::timestamptz`);
  }
  if (q.until !== undefined) {
    args.push(q.until);
    where.push(`started_at < $${args.length}::timestamptz`);
  }
  if (q.cursor !== null) {
    args.push(q.cursor.t, q.cursor.id);
    where.push(before("started_at", "execution_id", args.length - 1));
  }
  args.push(q.limit + 1);
  const r = await db.query<ExecutionRow>(
    `SELECT execution_id, incident_id, agent_id, playbook_id, playbook_version, status,
            started_at, finished_at, chain_head, steps,
            (status = 'running' AND started_at < now() - make_interval(secs => $2)) AS stalled,
            (extract(epoch FROM started_at) * 1000000)::bigint::text AS micros
       FROM ingest.playbook_executions
      WHERE ${where.join(" AND ")}
      ORDER BY started_at DESC, execution_id DESC
      LIMIT $${args.length}`,
    args,
  );
  const rows = r.rows.slice(0, q.limit);
  const last = rows.at(-1);
  return {
    items: rows.map((row) => ({
      execution_id: row.execution_id,
      incident_id: row.incident_id,
      agent_id: row.agent_id,
      playbook_id: row.playbook_id,
      playbook_version: row.playbook_version,
      status: row.status,
      started_at: row.started_at.toISOString(),
      finished_at: iso(row.finished_at),
      chain_head: row.chain_head,
      steps: row.steps,
      stalled: row.stalled,
    })),
    next_cursor:
      r.rows.length > q.limit && last ? encodeCursor(last.micros, last.execution_id) : null,
  };
}
