import type { ClickHouseClient } from "@clickhouse/client";
import type pg from "pg";
import type { Config } from "../config.js";
import type { IpPrefix } from "./address.js";
import type { LineValue } from "./command-line.js";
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
  /**
   * Where the cycle logs what it does not throw (SPEC-031 §Operational §2: a capped read of the
   * suppressions, `detect_suppressions_capped`). The production driver passes its log; a cycle
   * without one logs nothing.
   */
  log?: DetectLog;
}

/** A detection cycle's log line: its event's name and fields. */
export type DetectLog = (event: string, fields: Record<string, unknown>) => void;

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

/**
 * A comparison modifier for a field matcher (SPEC-015 §Scope; SPEC-030 §Data
 * contracts §4 adds `cidr` and `exists`, SPEC-040 §Data contracts §2 `contains|all`, on
 * CommandLine alone). No modifier is `exact`.
 */
export type SigmaModifier =
  | "exact"
  | "endswith"
  | "startswith"
  | "contains"
  | "contains|all"
  | "cidr"
  | "exists";

/** The string modifiers: exact match and the three that compare part of a string. */
export type TextModifier = "exact" | "endswith" | "startswith" | "contains";

/** The logsource categories with an evaluator (SPEC-030 §Data contracts §3). */
export type SigmaCategory = "process_creation" | "network_connection" | "authentication";

/**
 * A field's type (SPEC-030 §Data contracts §3): what its values are and which
 * modifiers it takes (§4). `line` is CommandLine's (SPEC-040 §Data contracts §1).
 */
export type SigmaFieldType = "string" | "flag" | "number" | "port" | "code" | "address" | "line";

/**
 * One `Field|modifier: values` matcher within a detection block, by kind:
 * - `text`, a string, flag or code field with no modifier or a string modifier;
 *   `values` are lowercased at parse time (case-insensitive matching, SPEC-015 §Data
 *   contracts);
 * - `number`, a number or port field: integer equality with one of `values`;
 * - `address`, an address field: `exact` holds each value as a prefix of its full
 *   length, `cidr` the prefixes as written;
 * - `line`, CommandLine: each of `values` is looked for in the folded line
 *   (command-line.ts), lowercased as it is;
 * - `exists`: `values` holds the one boolean, the presence the matcher tests.
 * A value list is the OR of its values (SPEC-015, unchanged), but under `contains|all`,
 * where it is their AND (SPEC-040 §Data contracts §2).
 */
export type SigmaFieldMatcher =
  | { kind: "text"; field: string; type: SigmaFieldType; modifier: TextModifier; values: string[] }
  | { kind: "number"; field: string; type: SigmaFieldType; modifier: "exact"; values: number[] }
  | {
      kind: "address";
      field: string;
      type: SigmaFieldType;
      modifier: "exact" | "cidr";
      values: IpPrefix[];
    }
  | {
      kind: "line";
      field: string;
      type: SigmaFieldType;
      modifier: "contains" | "contains|all";
      values: LineValue[];
    }
  | { kind: "exists"; field: string; type: SigmaFieldType; modifier: "exists"; values: [boolean] };

/** A named detection block: the AND of its field matchers (SPEC-015 §Data contracts). */
export interface SigmaBlock {
  name: string;
  fields: SigmaFieldMatcher[];
}

/** SPEC-034 §Data contracts §2: the correlation types a rule may carry, after Sigma's. */
export type CorrelationType = "event_count" | "value_count" | "temporal_ordered";

/**
 * A rule's top-level `correlation` block (SPEC-034 §Data contracts §2): what its `detection`
 * block selects is counted, within one agent and its group-by values, over a window of
 * `timespanSeconds` ending at each selected event of the batch (§3).
 * - `event_count`: at least `gte` events;
 * - `value_count`: at least `gte` distinct values of `field`;
 * - `temporal_ordered`: at least `gte` events of the block `first`, then one of `second`.
 */
export type SigmaCorrelation =
  | {
      type: "event_count";
      groupBy: string[];
      timespanSeconds: number;
      gte: number;
    }
  | {
      type: "value_count";
      groupBy: string[];
      timespanSeconds: number;
      gte: number;
      field: string;
    }
  | {
      type: "temporal_ordered";
      groupBy: string[];
      timespanSeconds: number;
      gte: number;
      first: string;
      second: string;
    };

/**
 * A rule the generalized SPEC-015 evaluator understands: named detection blocks
 * over the fields of its category (SPEC-030 §Data contracts §3), with the modifiers
 * their types allow (§4), combined by a parsed boolean `condition` and dispatched by
 * `logsourceCategory` to the events of that category's class (§Operational §1).
 * Carries the CyberGuard `cg:` scoring/severity/MITRE block. Supersedes SPEC-006's
 * single-`selection`, `|endswith`-only shape by scope (SPEC-015); the SPEC-006 MVP
 * rule remains valid and evaluates identically. A rule that carries `correlation`
 * (SPEC-034 §Data contracts §2) raises no alert per event: its `detection` selects
 * what the correlation counts.
 */
export interface SigmaRule {
  id: string;
  title: string;
  level: string;
  /** Its file's `logsource.product`: the platform whose events it reads (SPEC-042 §Data contracts §5). */
  product: string;
  logsourceCategory: SigmaCategory;
  blocks: SigmaBlock[];
  condition: ConditionAst;
  heuristicScore: number;
  severityId: number;
  cgMitre: { tactics: string[]; techniques: string[] };
  /** SPEC-034's correlation block; absent for a single-event rule. */
  correlation?: SigmaCorrelation;
}

/** The members every normalized event has (SPEC-030 §Data contracts §2). */
interface NormalizedEventBase {
  eventId: string;
  agentId: string;
  activityId: number;
  time: string;
  /** What the event's agent enrolled as: `windows`, `linux` or `other` (SPEC-042 §Data contracts §2). */
  platform: string;
}

/** A cges_events row of class 1007 normalized into the Sigma process_creation shape (SPEC-006 §Data contracts). */
export interface NormalizedProcessEvent extends NormalizedEventBase {
  classUid: 1007;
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
  /**
   * The process's command line, its secrets replaced on the agent, and the SID of the user it
   * runs as (SPEC-021 §Data contracts §6); each null when its column is ''. Held in memory for
   * the cycle: a rule's CommandLine reads the line, folded (SPEC-040 §Data contracts §1), no rule
   * field maps to the SID, and nothing kept in Postgres or logged takes either.
   */
  commandLine: string | null;
  processUserUid: string | null;
  /** The agent replaced a value in the line; the line may lack its end. */
  cmdLineRedacted: boolean;
  cmdLinePossiblyTruncated: boolean;
  /** The line and the user are unknown, where without it a null line was empty or has expired. */
  kernelRecordUnavailable: boolean;
}

/**
 * A row of class 4001, a TCP connection opened (SPEC-030 §Data contracts §2). The
 * source is the initiator and the destination the acceptor in both directions
 * (ADR-0018 §4). An address that does not parse is null; a port or the logon type of
 * a hand-built event may be null, absent, which a stored row never is.
 */
export interface NormalizedNetworkEvent extends NormalizedEventBase {
  classUid: 4001;
  /** The actor's pid, and its uid; null when the column is ''. */
  pid: number;
  uid: string | null;
  /**
   * The actor's `image_file_name` and `process_name`, from the Launch of its pid and uid
   * (SPEC-034 §Data contracts §1); null when the connection has no uid or that Launch does
   * not resolve inside the look-back.
   */
  image: string | null;
  processName: string | null;
  /** `net_direction` as stored: `outbound` or `inbound`. */
  direction: string;
  srcIp: string | null;
  srcPort: number | null;
  dstIp: string | null;
  dstPort: number | null;
  /** `net_protocol`; null when the column is ''. */
  protocol: string | null;
}

/**
 * A row of class 3002, a logon that succeeded or failed (SPEC-030 §Data contracts
 * §2). Each string member is null when its column is ''; an address that does not
 * parse is null. No member that a rule reads holds a logon's SID, name or domain:
 * `userUid` and `userName` are SPEC-031's, outside the rule vocabulary.
 */
export interface NormalizedLogonEvent extends NormalizedEventBase {
  classUid: 3002;
  /** `status_id`: 1 a success, 2 a failure. */
  statusId: number;
  logonTypeId: number | null;
  statusCode: string | null;
  statusDetail: string | null;
  srcIp: string | null;
  srcHostname: string | null;
  authProtocol: string | null;
  /**
   * The logon's SID and user name (SPEC-031 §Operational §2 step 2, SPEC-030 §Data
   * contracts §1): read for a suppression's `user_name` condition and an alert's
   * matched attributes alone; no rule field maps to them. The name is held in memory
   * for the cycle and never persisted (SPEC-031 §Data contracts §3).
   */
  userUid: string | null;
  userName: string | null;
}

/** One normalized event of the forward read, told apart by `classUid` (SPEC-030 §Data contracts §2). */
export type NormalizedEvent =
  | NormalizedProcessEvent
  | NormalizedNetworkEvent
  | NormalizedLogonEvent;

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
  /** The alerts inserted, suppressed or not; a match its dedup key collapses counts in neither. */
  alertsWritten: number;
  /** The alerts inserted with a suppression (SPEC-031 §Operational §2). */
  alertsSuppressed: number;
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
  sourceEvent: NormalizedEvent;
  /**
   * A correlation's match (SPEC-034 §Data contracts §5): the ids the alert cites, its end
   * (`sourceEvent`) first, then the newest other events its window counts, at most 20.
   * Absent for a single-event match, which cites its event alone.
   */
  sourceEvents?: readonly string[];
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
