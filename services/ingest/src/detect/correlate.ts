import { correlationKey, ruleSelects } from "./engine.js";
import type { NormalizedEvent, SigmaCorrelation, SigmaRule } from "./types.js";

// SPEC-034 §Data contracts §3 — the correlator: a pure correlate(rule, rows, ends) that counts,
// for each end of the batch, the events of its window, and says which ends fire. SQL runs no
// rule: the window read (read-model.ts readCorrelationWindow) returns rows normalized as the
// forward read's, and the rule's blocks run here by SPEC-015's evaluator (engine.ts
// ruleSelects).
//
// - An end is an event of the batch that the rule's condition selects (for temporal_ordered,
//   its second step's block too) whose group-by values are all present (and, for value_count,
//   its counted value).
// - Its group is its agent and its group-by values: strings lowercased, addresses parsed,
//   numbers as integers (engine.ts correlationKey).
// - Its window: its group's events the condition selects (for temporal_ordered, the first
//   step's block) with `E.time − timespan ≤ time ≤ E.time`, or `< E.time` for the first step,
//   each (agent, event id) once. The count is by time: a row that arrived after the end counts
//   when its time is in the window; what the rows are is the window read's bound.
// - It fires when the window meets the condition: at least gte events (event_count), distinct
//   values of the field (value_count), or first-step events (temporal_ordered).

/** The most event ids a correlation's alert cites (SPEC-034 §Data contracts §5). */
export const MAX_CITED_EVENTS = 20;

/** An end at which a rule fires, and the ids its alert cites, the end first. */
export interface CorrelationFiring {
  end: NormalizedEvent;
  sourceEvents: string[];
}

/** An event a window may count: its group, its time in nanoseconds, its counted value's key. */
interface Member {
  event: NormalizedEvent;
  group: string;
  nanos: bigint;
  value: string | null;
}

const NANOS_PER_SECOND = 1_000_000_000n;

/**
 * `time` ("YYYY-MM-DD HH:MM:SS.fffffffff", as ClickHouse prints a DateTime64(9)) as
 * nanoseconds since the epoch: the precision the store keeps, which a JavaScript number does
 * not hold.
 */
export function timeNanos(time: string): bigint {
  const seconds = Date.parse(`${time.slice(0, 10)}T${time.slice(11, 19)}Z`) / 1000;
  const fraction = time.slice(20, 29).padEnd(9, "0");
  return BigInt(seconds) * NANOS_PER_SECOND + BigInt(fraction);
}

function correlationOf(rule: SigmaRule): SigmaCorrelation {
  if (rule.correlation === undefined) {
    throw new Error(`rule ${rule.id} carries no correlation`);
  }
  return rule.correlation;
}

/** `event`'s group under `rule`: its agent and its group-by values; null when one is absent. */
function groupOf(rule: SigmaRule, correlation: SigmaCorrelation, event: NormalizedEvent) {
  const parts = [event.agentId.toLowerCase()];
  for (const field of correlation.groupBy) {
    const key = correlationKey(rule.logsourceCategory, field, event);
    if (key === null) return null;
    parts.push(key);
  }
  return JSON.stringify(parts);
}

/** value_count's counted value of `event`, its key; null for the other types or when absent. */
function countedValue(rule: SigmaRule, correlation: SigmaCorrelation, event: NormalizedEvent) {
  return correlation.type === "value_count"
    ? correlationKey(rule.logsourceCategory, correlation.field, event)
    : null;
}

/** Whether a window of `rule` counts `event`: what its condition selects, or its first step. */
function counted(rule: SigmaRule, correlation: SigmaCorrelation, event: NormalizedEvent) {
  return correlation.type === "temporal_ordered"
    ? ruleSelects(rule, event, correlation.first)
    : ruleSelects(rule, event);
}

/** `event` as a member of `rule`'s windows; null when no window of the rule counts it. */
function memberOf(rule: SigmaRule, correlation: SigmaCorrelation, event: NormalizedEvent) {
  if (!counted(rule, correlation, event)) return null;
  const group = groupOf(rule, correlation, event);
  if (group === null) return null;
  const value = countedValue(rule, correlation, event);
  if (correlation.type === "value_count" && value === null) return null;
  return { event, group, nanos: timeNanos(event.time), value };
}

/**
 * Whether `event` is an end of `rule` (SPEC-034 §Data contracts §3): its condition selects it
 * (for temporal_ordered, the second step's block too), with every group-by value present and,
 * for value_count, its counted value.
 */
function isEnd(rule: SigmaRule, correlation: SigmaCorrelation, event: NormalizedEvent) {
  if (correlation.type === "temporal_ordered") {
    return (
      ruleSelects(rule, event, correlation.second) && groupOf(rule, correlation, event) !== null
    );
  }
  return memberOf(rule, correlation, event) !== null;
}

/** The events of `events`, in their order, that are ends of `rule`. */
export function correlationEnds(
  rule: SigmaRule,
  events: readonly NormalizedEvent[],
): NormalizedEvent[] {
  const correlation = correlationOf(rule);
  return events.filter((event) => isEnd(rule, correlation, event));
}

/** Newest first, then by event id: the order the window read returns rows in (§4). */
function newestFirst(a: Member, b: Member): number {
  if (a.nanos !== b.nanos) return a.nanos > b.nanos ? -1 : 1;
  return a.event.eventId < b.event.eventId ? -1 : a.event.eventId > b.event.eventId ? 1 : 0;
}

/** An (agent, event id) pair: a copy of an event is the same pair, another agent's id not. */
const identity = (event: NormalizedEvent): string =>
  `${event.agentId.toLowerCase()}/${event.eventId.toLowerCase()}`;

/**
 * Count each end's window over `rows` and the ends themselves, each (agent, event id) once, and
 * return the ends that fire, in the order of `ends`, each with the ids its alert cites: the end,
 * then the newest other events its window counts, at most MAX_CITED_EVENTS in all; for
 * value_count the newest event of each other value, for temporal_ordered first-step events
 * (SPEC-034 §Data contracts §5). A rule without a correlation throws.
 */
export function correlate(
  rule: SigmaRule,
  rows: readonly NormalizedEvent[],
  ends: readonly NormalizedEvent[],
): CorrelationFiring[] {
  const correlation = correlationOf(rule);
  const spanNanos = BigInt(correlation.timespanSeconds) * NANOS_PER_SECOND;

  // Every event a window may count, each (agent, event id) once, by group, newest first.
  const seen = new Set<string>();
  const groups = new Map<string, Member[]>();
  for (const event of [...rows, ...ends]) {
    const id = identity(event);
    if (seen.has(id)) continue;
    seen.add(id);
    const member = memberOf(rule, correlation, event);
    if (member === null) continue;
    const list = groups.get(member.group);
    if (list === undefined) groups.set(member.group, [member]);
    else list.push(member);
  }
  for (const list of groups.values()) list.sort(newestFirst);

  const firings: CorrelationFiring[] = [];
  for (const end of ends) {
    if (!isEnd(rule, correlation, end)) continue;
    const group = groupOf(rule, correlation, end) as string;
    const at = timeNanos(end.time);
    const from = at - spanNanos;
    // The first step is strictly before its end; the other types count the end itself.
    const strictlyBefore = correlation.type === "temporal_ordered";
    const window = (groups.get(group) ?? []).filter(
      (m) => m.nanos >= from && (strictlyBefore ? m.nanos < at : m.nanos <= at),
    );
    const others = window.filter((m) => identity(m.event) !== identity(end));

    let fires: boolean;
    let cited: Member[];
    if (correlation.type === "value_count") {
      const endValue = countedValue(rule, correlation, end);
      const values = new Set(window.map((m) => m.value));
      fires = values.size >= correlation.gte;
      // The newest event of each other value, newest first.
      const byValue = new Map<string | null, Member>();
      for (const m of others) {
        if (m.value !== endValue && !byValue.has(m.value)) byValue.set(m.value, m);
      }
      cited = [...byValue.values()];
    } else {
      fires = window.length >= correlation.gte;
      cited = others;
    }
    if (!fires) continue;
    firings.push({
      end,
      sourceEvents: [
        end.eventId,
        ...cited.slice(0, MAX_CITED_EVENTS - 1).map((m) => m.event.eventId),
      ],
    });
  }
  return firings;
}
