import type { ApiClient } from "./client";
import { listPath } from "./incidents";
import type { ReadResult } from "./result";
import type { Page, PlaybookExecutionStep } from "./types";

// SPEC-033 §Data contracts §4 to §6 — the SOC overview as the dashboard reads it: the KPIs, the
// ATT&CK coverage and the org's playbook executions, every role's (§Operational §1). A page
// sends the api only the parameters it would take; the api's checks decide.

export interface Times {
  incidents: number;
  mean_seconds: number | null;
  median_seconds: number | null;
  pending: number;
  unrecorded: number;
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
  top_rules: {
    rule_id: string;
    title: string | null;
    alerts: number;
    suppressed: number;
    last_alert_at: string;
  }[];
  agents: {
    active: number;
    silent: number;
    /** Of the silent ones, those that said they were shutting down or going to sleep (SPEC-036
     *  Amendment 2026-12-25 §5). */
    silent_announced: number;
    stale_minutes: number;
    release_version: string | null;
    versions: { current: number; older: number; newer: number; unknown: number } | null;
  };
  playbooks: {
    started: number;
    completed: number;
    failed: number;
    running: number;
    stalled: number;
  };
}

/** A loaded rule as the coverage answers it. */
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

/** The page's period and silence threshold, each as the api reads it. */
export interface OverviewQuery {
  from?: string;
  to?: string;
  stale_minutes?: string;
}

/** The periods a page offers, in days ending today (UTC), and the silence thresholds, in
 *  minutes (§Operational §4). */
export const PERIOD_CHOICES = [7, 30, 90] as const;
export const STALE_CHOICES = [
  { minutes: "15", label: "15 minutes" },
  { minutes: "60", label: "1 hour" },
  { minutes: "1440", label: "1 day" },
] as const;
export const DEFAULT_STALE_MINUTES = "15";

/** The executions' statuses (SPEC-022 §Data contracts §2), and a playbook's id. */
export const EXECUTION_STATUSES = ["running", "completed", "failed"] as const;
export const PLAYBOOK_ID = /^pb_[a-z0-9_]{1,60}$/;

const DATE = /^([0-9]{4})-([0-9]{2})-([0-9]{2})$/;
const STALE = /^[0-9]{1,5}$/;

/** A calendar date `YYYY-MM-DD`, as the api takes it. */
export function isCalendarDate(value: string): boolean {
  const m = DATE.exec(value);
  if (!m) return false;
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  const back = new Date(Date.UTC(y, mo - 1, d));
  return back.getUTCFullYear() === y && back.getUTCMonth() === mo - 1 && back.getUTCDate() === d;
}

/** The UTC date `days` days before `now`'s. */
export function utcDateBefore(now: Date, days: number): string {
  const today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  return new Date(today - days * 86_400_000).toISOString().slice(0, 10);
}

/** The period of the last `days` days, today included, by `now`'s UTC date. */
export function lastDays(now: Date, days: number): { from: string; to: string } {
  return { from: utcDateBefore(now, days - 1), to: utcDateBefore(now, 0) };
}

/** The overview's parameters a page's address gives: two calendar dates together, and a silence
 *  threshold of digits; the others left out. */
export function overviewQuery(raw: Record<string, string | undefined>): OverviewQuery {
  const both =
    raw.from !== undefined &&
    raw.to !== undefined &&
    isCalendarDate(raw.from) &&
    isCalendarDate(raw.to);
  return {
    from: both ? raw.from : undefined,
    to: both ? raw.to : undefined,
    stale_minutes:
      raw.stale_minutes !== undefined && STALE.test(raw.stale_minutes)
        ? raw.stale_minutes
        : undefined,
  };
}

/** A count of seconds for people: `45 s`, `12 min 34 s`, `2 h 1 min`, `3 d 4 h`; `—` for none. */
export function duration(seconds: number | null): string {
  if (seconds === null) return "—";
  const s = Math.max(0, Math.round(seconds));
  const parts = (big: number, bigUnit: string, small: number, smallUnit: string) =>
    small === 0 ? `${big} ${bigUnit}` : `${big} ${bigUnit} ${small} ${smallUnit}`;
  if (s < 60) return `${s} s`;
  if (s < 3600) return parts(Math.floor(s / 60), "min", s % 60, "s");
  if (s < 86_400) return parts(Math.floor(s / 3600), "h", Math.floor((s % 3600) / 60), "min");
  return parts(Math.floor(s / 86_400), "d", Math.floor((s % 86_400) / 3600), "h");
}

/** A read of the api: its 401, 403, 404, 400 and 503 as a page decides them. */
async function read<T>(
  client: ApiClient,
  cookieHeader: string | undefined,
  path: string,
): Promise<ReadResult<T>> {
  const res = await client.get(path, cookieHeader);
  if (res.status === 401) return { ok: false, reason: "unauthenticated" };
  if (res.status === 403) return { ok: false, reason: "forbidden" };
  if (res.status === 404) return { ok: false, reason: "not_found" };
  if (res.status === 400) return { ok: false, reason: "bad_request" };
  if (res.status === 503) return { ok: false, reason: "unavailable" };
  if (res.status !== 200) throw new Error(`read-API GET ${path.split("?")[0]}: ${res.status}`);
  return { ok: true, data: res.body as T };
}

/** `GET /v1/overview`: the KPIs of the period, with the silence threshold. */
export function getOverview(
  client: ApiClient,
  cookieHeader: string | undefined,
  query: OverviewQuery,
): Promise<ReadResult<Overview>> {
  return read(client, cookieHeader, listPath("/v1/overview", { ...query }));
}

/** `GET /v1/overview/coverage`: the ATT&CK coverage of the loaded rules. */
export function getCoverage(
  client: ApiClient,
  cookieHeader: string | undefined,
): Promise<ReadResult<Coverage>> {
  return read(client, cookieHeader, "/v1/overview/coverage");
}

/** The executions list's filters, each as the api reads it. */
export interface ExecutionsFilters {
  status?: string;
  playbook_id?: string;
}

/** The filters a page's address gives, those the api would refuse left out. */
export function executionsFilters(raw: Record<string, string | undefined>): ExecutionsFilters {
  return {
    status:
      raw.status !== undefined && (EXECUTION_STATUSES as readonly string[]).includes(raw.status)
        ? raw.status
        : undefined,
    playbook_id:
      raw.playbook_id !== undefined && PLAYBOOK_ID.test(raw.playbook_id)
        ? raw.playbook_id
        : undefined,
  };
}

/** `GET /v1/playbook-executions`: a page of the org's executions, newest first. */
export function getPlaybookExecutions(
  client: ApiClient,
  cookieHeader: string | undefined,
  query: ExecutionsFilters & { cursor?: string },
): Promise<ReadResult<Page<OrgPlaybookExecution>>> {
  return read(client, cookieHeader, listPath("/v1/playbook-executions", { ...query }));
}
