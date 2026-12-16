import { v7 as uuidv7 } from "uuid";
import { withPool } from "./stores.js";
import type { DetectConfig, RuleMatch, SigmaRule } from "./types.js";

// SPEC-006 5e — alert assembly + persist. Builds a CGES Alert (class_uid 10001)
// from a 5c RuleMatch + the 5d final score and upserts it into the Postgres
// alerts table (ADR-0012 §6). Dedup is declarative: ON CONFLICT (dedup_key) DO
// NOTHING — a re-fire in the same (agent, rule, subject, 5-min bucket) is a
// no-op and never resets a triaged status.

/** Dedup bucket width = the ADR-0012 §8 correlation window (5 minutes). */
const DEDUP_BUCKET_SECONDS = 300;

/**
 * Event-occurrence time as integer Unix seconds (UTC), parsed from the ClickHouse
 * `time` string ("YYYY-MM-DD HH:MM:SS.fffffffff"). The shared basis for BOTH the
 * dedup bucket (below) and the alert's `event_time` column (SPEC-007 §Data contracts
 * §1; ADR-0013 §1 event-time windowing), so the two never diverge.
 */
export function eventUnixSeconds(time: string): number {
  return Math.floor(Date.parse(`${time.slice(0, 10)}T${time.slice(11, 19)}Z`) / 1000);
}

/**
 * ADR-0012 §5's subject discriminator, per class (SPEC-030 §Data contracts §10): a
 * process's `process_name` (unchanged), `net/<net_direction>/<dst_port>` for a
 * connection, `logon/<logon_type_id>/<status_id>` for a logon. Each component is the
 * event's stored column, so a resent event gives the same key; none is data about a
 * person (no address, SID, user name, domain or host name), and a `process_name`
 * holds no `/`, so the subjects of the three classes never meet.
 *
 * SPEC-034 §Data contracts §5 (ADR-0012 Amendment 2026-12-16): a correlation rule's subject is
 * `corr/<class_uid>`, so its alerts are one per agent, rule and bucket, whatever the groups
 * (an address or an account enters no key); a class 4001 rule that reads `Image` appends the
 * actor's `process_name`, `net/<net_direction>/<dst_port>/<process_name>`, empty when the actor
 * did not resolve.
 */
function dedupSubject(match: RuleMatch, rule: Pick<SigmaRule, "correlation" | "blocks">): string {
  const event = match.sourceEvent;
  if (rule.correlation !== undefined) return `corr/${event.classUid}`;
  if (event.classUid === 4001) {
    const subject = `net/${event.direction}/${event.dstPort ?? ""}`;
    return readsImage(rule) ? `${subject}/${event.processName ?? ""}` : subject;
  }
  if (event.classUid === 3002) return `logon/${event.logonTypeId ?? ""}/${event.statusId}`;
  return event.processName;
}

/** Whether a block of `rule` reads `Image`. */
const readsImage = (rule: Pick<SigmaRule, "blocks">): boolean =>
  rule.blocks.some((b) => b.fields.some((f) => f.field === "Image"));

/**
 * dedup_key = `<agent_id>::<rule_id>::<subject>::<bucket_5min>` (ADR-0012 §5;
 * SPEC-030 §Data contracts §10 and SPEC-034 §Data contracts §5 for the subject). The bucket is
 * derived from the EVENT's `time` (not `now()`), so events are bucketed by when they occurred;
 * a correlation's event is its end. Sub-second precision is irrelevant to a 5-minute bucket, so
 * the seconds-granularity parse is sufficient.
 */
export function buildDedupKey(
  match: RuleMatch,
  rule: Pick<SigmaRule, "correlation" | "blocks">,
): string {
  const bucket = Math.floor(eventUnixSeconds(match.sourceEvent.time) / DEDUP_BUCKET_SECONDS);
  return `${match.sourceEvent.agentId}::${match.ruleId}::${dedupSubject(match, rule)}::${bucket}`;
}

/**
 * Persist an alert for a rule match. Returns the new `alert_id` if a row was
 * inserted, or null if the dedup_key already existed (ON CONFLICT DO NOTHING) — the
 * caller (runDetectionCycle) groups the new alert into an incident only when a row
 * was actually inserted (SPEC-007 §Operational §6). The CGES base fields
 * (category_uid 10, class_uid 10001, activity_id 1, cg_kind 'alert'), status ('new'),
 * created_at and updated_at come from the column defaults (migration 0002);
 * event_time (migration 0004) is set explicitly from the source event time. SPEC-031
 * §Operational §2 step 5: `suppressionId` is the suppression that marks the alert, or null,
 * and `matchFields` its matched attributes (migration 0013), both written at the insert alone.
 */
export async function upsertAlert(
  config: DetectConfig,
  match: RuleMatch,
  rule: SigmaRule,
  finalScore: number,
  suppressionId: string | null,
  matchFields: Record<string, string>,
): Promise<string | null> {
  return withPool(config, async (pool) => {
    const alertId = uuidv7();
    const result = await pool.query(
      `INSERT INTO alerts
         (alert_id, org_id, agent_id, title, severity_id, cg_detection_source, rule_id,
          source_events, heuristic_score, final_score, cg_mitre, dedup_key, event_time,
          suppression_id, match_fields)
       VALUES ($1, $2, $3, $4, $5, 'rule', $6, $7::uuid[], $8, $9, $10::jsonb, $11, to_timestamp($12),
               $13, $14::jsonb)
       ON CONFLICT (dedup_key) DO NOTHING`,
      [
        alertId,
        config.orgId,
        match.sourceEvent.agentId,
        rule.title,
        match.severityId,
        match.ruleId,
        // A correlation's match cites its end, then the events its window counts (SPEC-034 §5).
        match.sourceEvents ?? [match.sourceEvent.eventId],
        match.heuristicScore,
        finalScore,
        JSON.stringify(match.cgMitre),
        buildDedupKey(match, rule),
        eventUnixSeconds(match.sourceEvent.time),
        suppressionId,
        JSON.stringify(matchFields),
      ],
    );
    return result.rowCount === 1 ? alertId : null;
  });
}
