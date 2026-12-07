import type { ClickHouseClient } from "@clickhouse/client";
import type pg from "pg";
import type { Config } from "../config.js";
import type { ConditionAst } from "./condition.js";

/**
 * SPEC-016 §Operational §1 parent-resolution look-back (seconds): a child's parent
 * is the most recent Launch of its parent pid on the same agent at most this long
 * before the child. Its own constant — decoupled from the 300 s dedup bucket
 * (ADR-0012 §8, alerts.ts) and from the 1800 s incident window below; not
 * per-org configurable (roadmap §F).
 */
export const PARENT_LOOKBACK_SECONDS = 86_400;

/**
 * SPEC-007 / ADR-0013 §2 incident correlation window (seconds). Incident grouping's
 * OWN tunable — distinct from and wider than the 300 s dedup bucket (ADR-0013 §2),
 * event-time windowed (ADR-0013 §1), per-org configurable (NFR-007-001). 1800 s
 * (30 min) groups a multi-step intrusion of distinct alerts while staying under an
 * hour.
 */
export const INCIDENT_CORRELATION_WINDOW_SECONDS = 1800;

/**
 * SPEC-018 §Operational §2 settle margin (ms, NFR-018-001): the forward read takes
 * only rows whose `arrived_at` is at least this much older than ClickHouse's
 * `now64(3)`, so the cursor stays behind inserts still in flight. A constant, not
 * an environment variable: the production driver always uses it.
 */
export const SETTLE_MARGIN_MS = 5000;

/** Inputs for one detection cycle (SPEC-006 §Operational §1). */
export interface DetectConfig {
  ingest: Config;
  orgId: string;
  rulesDir: string;
  /**
   * The rule set the production driver loaded at its start (SPEC-016 Amendment
   * 2026-10-16). When it is absent, as in the tests' and the marquee's explicit
   * cycles, the cycle loads `rulesDir` itself.
   */
  rules?: readonly SigmaRule[];
  /**
   * Overrides SETTLE_MARGIN_MS for tests (SPEC-018 §Operational §2). The
   * production driver leaves it unset (driver.ts buildDetectConfig).
   */
  settleMarginMs?: number;
  /**
   * The service's clients, which the production driver passes (ADR-0012 Amendment
   * 2026-06-07; debt #25): the cycle runs on them and leaves them open. When they are
   * absent, as in the tests' and the marquee's explicit cycles, each call opens a
   * client of its own and ends it (stores.ts).
   */
  stores?: DetectStores;
}

/** The service's Postgres pool and ClickHouse client, shared by every cycle. */
export interface DetectStores {
  pool: pg.Pool;
  ch: ClickHouseClient;
}

/**
 * An org's detection cursor (SPEC-018 §Data contracts): the `(arrived_at,
 * event_id)` of the last row read, both as ClickHouse prints them. ClickHouse
 * orders and compares the pair; the service only stores and passes it back.
 */
export interface DetectCursor {
  /** `arrived_at`, a DateTime64(3) string ("YYYY-MM-DD HH:MM:SS.fff", UTC). */
  arrivedAt: string;
  eventId: string;
}

/** A comparison modifier for a field matcher (SPEC-015 §Scope). */
export type SigmaModifier = "exact" | "endswith" | "startswith" | "contains";

/**
 * One `Field|modifier: values` matcher within a detection block. `values` are
 * lowercased at parse time (case-insensitive matching, SPEC-015 §Data contracts).
 */
export interface SigmaFieldMatcher {
  field: "Image" | "ParentImage";
  modifier: SigmaModifier;
  values: string[];
}

/** A named detection block: the AND of its field matchers (SPEC-015 §Data contracts). */
export interface SigmaBlock {
  name: string;
  fields: SigmaFieldMatcher[];
}

/**
 * A rule the generalized SPEC-015 evaluator understands: named detection blocks
 * over `Image` / `ParentImage` with exact match (no modifier), `endswith`,
 * `startswith`, and `contains`, combined by a parsed boolean `condition` and
 * dispatched by `logsourceCategory`. Carries the CyberGuard `cg:` scoring/severity/MITRE
 * block. Supersedes SPEC-006's single-`selection`, `|endswith`-only shape by
 * scope (SPEC-015); the SPEC-006 MVP rule remains valid and evaluates identically.
 */
export interface SigmaRule {
  id: string;
  title: string;
  level: string;
  logsourceCategory: string;
  blocks: SigmaBlock[];
  condition: ConditionAst;
  heuristicScore: number;
  severityId: number;
  cgMitre: { tactics: string[]; techniques: string[] };
}

/** A cges_events row normalized into the Sigma process_creation shape (SPEC-006 §Data contracts). */
export interface NormalizedProcessEvent {
  eventId: string;
  agentId: string;
  activityId: number;
  pid: number;
  uid: string;
  processName: string;
  imageFileName: string;
  parentPid: number | null;
  /**
   * Resolved per child (SPEC-016 §Operational §1); null when no Launch of the
   * parent pid lies within the look-back, or that process terminated before the child.
   */
  parentImage: string | null;
  time: string;
}

/** Score signals present for an alert; absent fields renormalize out (SPEC-006 §Operational §3). */
export interface ScoreSignals {
  heuristicScore?: number;
  uebaScore?: number;
  mlScore?: number;
}

/** Result of one detection cycle. */
export interface DetectCycleResult {
  /** The cursor the cycle advanced to: its last row read (null when the read was empty). */
  processedThrough: DetectCursor | null;
  eventsEvaluated: number;
  alertsWritten: number;
}

/**
 * The 5c evaluator's output: the matching rule's contribution to an alert,
 * BEFORE scoring (5d) and alert assembly/persist (5e). Carries no dedup_key,
 * no final_score, no alert_id — the scorer (5d) consumes heuristicScore and the
 * persist step (5e) builds the alert from this + the final score.
 */
export interface RuleMatch {
  ruleId: string;
  heuristicScore: number;
  severityId: number;
  cgMitre: { tactics: string[]; techniques: string[] };
  sourceEvent: NormalizedProcessEvent;
}

/**
 * The persisted-alert fields the SPEC-007 incident-grouping step (§Operational §6)
 * consumes — enough to compute the grouping_key (org + agent + canonical tactic-set
 * + event-time window, §Data contracts §4) and append the alert to its incident.
 */
export interface IncidentGroupingInput {
  alertId: string;
  orgId: string;
  agentId: string;
  cgMitre: { tactics: string[]; techniques: string[] };
  /** The alert's `event_time` (event-occurrence; ADR-0013 §1) — the windowing basis. */
  eventTime: string;
  /**
   * The alert's OCSF severity ordinal 0–6 (SPEC-011 §Data contracts §2). Required and
   * non-nullable: it sources from `RuleMatch.severityId` (`:140`), always present on the
   * path that reaches grouping, so the incident's `GREATEST` aggregation never sees NULL.
   */
  severityId: number;
}
