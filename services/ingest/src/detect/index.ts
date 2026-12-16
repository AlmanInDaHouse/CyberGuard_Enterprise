import { type NotifyConfig, notifyIncidentCreated } from "../notify/index.js";
import { runPlaybooks } from "../soar/run.js";
import type { SoarConfig } from "../soar/types.js";
import { eventUnixSeconds, upsertAlert } from "./alerts.js";
import { ruleClassUid } from "./catalog.js";
import {
  type DetectionControls,
  SUPPRESSIONS_READ_LIMIT,
  eventAttributes,
  findSuppression,
  matchFields,
  readDetectionControls,
} from "./controls.js";
import { correlate, correlationEnds } from "./correlate.js";
import { evaluateRule, loadRules } from "./engine.js";
import { upsertIncident } from "./incidents.js";
import { advanceCursor, getCursor, readCorrelationWindow, readNewEvents } from "./read-model.js";
import { scoreAlert } from "./scorer.js";
import type {
  DetectConfig,
  DetectCursor,
  DetectCycleResult,
  NormalizedEvent,
  RuleMatch,
  SigmaRule,
} from "./types.js";

/**
 * Per-cycle read cap (SPEC-006 NFR-006-002, amended by SPEC-018 NFR-018-002 and as
 * SPEC-030 restates it: rows read, of classes 1007, 4001 and 3002 together, Launch
 * and Terminate alike, duplicates included). Exported so the
 * production driver (driver.ts, ADR-0012 Amendment 2026-06-07) can detect a full
 * batch (`eventsEvaluated === BATCH_LIMIT`) and drain forward — without
 * re-declaring the constant. The cycle body below evaluates the driver's rule set
 * when it is handed one (SPEC-016 Amendment 2026-10-16).
 */
export const BATCH_LIMIT = 1000;

/**
 * Run one detection cycle (SPEC-006 §Operational; ADR-0012 §7, amended
 * 2026-10-09): poll `cges_events` forward by the per-org arrival cursor (SPEC-018
 * §Operational §1, no FINAL), over classes 1007, 4001 and 3002 (SPEC-030 §Data
 * contracts §1), resolve each process child's parent image, evaluate the loaded
 * rules — each event against the rules of its class's category alone (SPEC-030
 * §Operational §1) — score each match (renormalized), and upsert the resulting alerts
 * into Postgres (ON CONFLICT DO NOTHING), and group each newly-persisted alert into
 * an incident (SPEC-007 §Operational §6). After processing, the cursor advances to
 * the `(arrived_at, event_id)` of the batch's last row; an empty read leaves it
 * where it was.
 *
 * Loop structure (a DECISION, not a side effect of ordering): every event is
 * evaluated against EVERY rule — each rule is an independent detector (ADR-0005),
 * so an event matching N rules yields N alerts (one per (rule, event) match),
 * collapsed by dedup_key (which includes rule_id). No early-exit on first match.
 *
 * SPEC-014 — `notify` is an OPTIONAL, SEPARATE carrier (DetectConfig is untouched,
 * so the existing detect_ac cycles are unaffected). When present and a NEW incident
 * is created, an email, a webhook post or both (its Amendment 2026-12-15) are sent
 * fire-and-forget AFTER the upsert committed (ADR-0017 §2). `notifyIncidentCreated`
 * self-swallows + logs any send failure, so a flaky relay or receiver can never abort
 * this cycle — which has no surrounding try/catch.
 *
 * SPEC-022 — `soar` is a third OPTIONAL carrier (ADR-0021). When present and a NEW
 * incident is created, the matching playbooks run AFTER SPEC-014's notification,
 * awaited; `runPlaybooks` never throws, so it cannot abort the cycle either.
 *
 * SPEC-031 §Operational §2 — the org's detection controls, read once before the events: the
 * rules evaluated are the loaded ones less those the org disabled, and a match is persisted with
 * the first suppression of its rule whose conditions hold, if any, and its matched attributes. A
 * new alert that a suppression marks goes no further: it is not grouped, so no incident, no
 * notification and no playbook follows it. A failure of the controls' read throws before any
 * event is evaluated, and the cursor does not move.
 *
 * SPEC-034 §Operational §1 — the correlation rules. After the forward read, each enabled
 * correlation rule with an end in the batch reads its windows (read-model.ts
 * readCorrelationWindow), before any alert of the cycle is written: a failed read throws, the
 * cursor stays, and the next pass reads the same batch. Then, per event in arrival order, the
 * single-event rules, and each correlation rule at which it is a firing end, a match whose
 * source event is the end and which cites its window's events. A correlation alert's
 * suppression conditions hold for its end's attributes, but `user_name`, which holds for none.
 */
export async function runDetectionCycle(
  config: DetectConfig,
  notify?: NotifyConfig,
  soar?: SoarConfig,
): Promise<DetectCycleResult> {
  // The driver's rule set, loaded once at its start (SPEC-016 Amendment 2026-10-16);
  // a caller that passes none has the directory read here.
  const loaded = config.rules ?? loadRules(config.rulesDir);
  const controls = await readDetectionControls(config);
  if (controls.capped) {
    // The suppressions past the read's limit do not apply in this cycle: their matches alert.
    config.log?.("detect_suppressions_capped", {
      orgId: config.orgId,
      limit: SUPPRESSIONS_READ_LIMIT,
    });
  }
  const rules = loaded.filter((rule) => !controls.disabledRules.has(rule.id));
  // Each rule's class, which names the attributes its matches carry (§Data contracts §2, §3); a
  // rule whose category has none throws here, before any event is read.
  const classOf = new Map(rules.map((rule) => [rule.id, ruleClassUid(rule)]));
  const cursor = await getCursor(config);
  const { events, cursor: processedThrough } = await readNewEvents(config, cursor, BATCH_LIMIT);
  if (processedThrough === null) {
    return { processedThrough: null, eventsEvaluated: 0, alertsWritten: 0, alertsSuppressed: 0 };
  }

  // SPEC-034 §Operational §1 step 2: every window read before any alert is written.
  const firings = await correlationMatches(config, rules, events, processedThrough);

  let alertsWritten = 0;
  let alertsSuppressed = 0;
  for (const event of events) {
    const matches: [SigmaRule, RuleMatch][] = [];
    for (const rule of rules) {
      const match = evaluateRule(rule, event);
      if (match !== null) matches.push([rule, match]);
    }
    // Step 3: then each correlation rule at which the event is a firing end.
    matches.push(...(firings.get(event) ?? []));
    for (const [rule, match] of matches) {
      const written = await persistMatch(config, controls, classOf, rule, match, notify, soar);
      if (written === "written" || written === "suppressed") alertsWritten += 1;
      if (written === "suppressed") alertsSuppressed += 1;
    }
  }

  await advanceCursor(config, processedThrough);
  return { processedThrough, eventsEvaluated: events.length, alertsWritten, alertsSuppressed };
}

/**
 * SPEC-034 §Operational §1 step 2 and §Data contracts §3: for each correlation rule of `rules`
 * with an end among `events`, its window read, bounded by `last`, the batch's last row, and
 * the ends at which it fires; each firing end's matches, in the order of `rules`. The reads run
 * together, which shortens the cycle (corr_ac_012): none needs another's rows, and step 2 asks
 * only that all end before any alert is written. A failed read rejects, before any alert of the
 * cycle is written.
 */
async function correlationMatches(
  config: DetectConfig,
  rules: readonly SigmaRule[],
  events: readonly NormalizedEvent[],
  last: DetectCursor,
): Promise<Map<NormalizedEvent, [SigmaRule, RuleMatch][]>> {
  const withEnds = rules.flatMap((rule) => {
    if (rule.correlation === undefined) return [];
    const ends = correlationEnds(rule, events);
    return ends.length === 0 ? [] : [{ rule, ends }];
  });
  const reads = await Promise.all(
    withEnds.map(({ rule, ends }) => readCorrelationWindow(config, rule, ends, last)),
  );
  const byEnd = new Map<NormalizedEvent, [SigmaRule, RuleMatch][]>();
  for (const [i, { rule, ends }] of withEnds.entries()) {
    const rows = reads[i]?.rows ?? [];
    for (const firing of correlate(rule, rows, ends)) {
      const match: RuleMatch = {
        ruleId: rule.id,
        heuristicScore: rule.heuristicScore,
        severityId: rule.severityId,
        cgMitre: rule.cgMitre,
        sourceEvent: firing.end,
        sourceEvents: firing.sourceEvents,
      };
      const list = byEnd.get(firing.end);
      if (list === undefined) byEnd.set(firing.end, [[rule, match]]);
      else list.push([rule, match]);
    }
  }
  return byEnd;
}

/**
 * Score one match, find its suppression, upsert its alert and, for a new alert no suppression
 * marks, group it, notify and run the playbooks (SPEC-006, SPEC-007, SPEC-014, SPEC-022,
 * SPEC-031 §Operational §2). Says whether a new alert was written, and whether a suppression
 * marked it; a match its dedup key collapses writes nothing.
 */
async function persistMatch(
  config: DetectConfig,
  controls: DetectionControls,
  classOf: ReadonlyMap<string, number>,
  rule: SigmaRule,
  match: RuleMatch,
  notify: NotifyConfig | undefined,
  soar: SoarConfig | undefined,
): Promise<"collapsed" | "written" | "suppressed"> {
  const finalScore = scoreAlert({ heuristicScore: match.heuristicScore });
  // The source event's attributes a condition reads, a logon's user name among them, held
  // here alone; the alert keeps those of its matched attributes (§Data contracts §3). A
  // correlation's end holds no user name for a condition (SPEC-034 §Operational §2).
  const classUid = classOf.get(rule.id) as number;
  const attributes = eventAttributes(classUid, match.sourceEvent, rule.correlation !== undefined);
  const suppression = findSuppression(controls, rule.id, match.sourceEvent.agentId, attributes);
  const alertId = await upsertAlert(
    config,
    match,
    rule,
    finalScore,
    suppression?.suppressionId ?? null,
    matchFields(classUid, attributes),
  );
  if (alertId === null) return "collapsed";
  // SPEC-031 §Operational §2 step 6: a suppressed alert is stored, and goes no further.
  if (suppression !== null) return "suppressed";
  // SPEC-007 §Operational §6 — sibling step: group the NEWLY persisted alert
  // into an incident. Rides the new-alert insert (a dedup-collapsed re-fire
  // returns null and was grouped at its first insert). The alert exists before
  // the incident references its alert_id (order-causal).
  const incident = await upsertIncident(config, {
    alertId,
    orgId: config.orgId,
    agentId: match.sourceEvent.agentId,
    cgMitre: match.cgMitre,
    eventTime: match.sourceEvent.time,
    // SPEC-011 §Operational §2 — the alert's OCSF severity feeds the incident's
    // MAX aggregation. `match.severityId` is the same always-present value
    // upsertAlert persisted two lines up (NOT NULL, range-checked).
    severityId: match.severityId,
  });
  // SPEC-014 Amendment 2026-12-15 §6 — the creating alert's rule id and its
  // event_time, as upsertAlert stored it (whole seconds), which the webhook's
  // body carries as `rule_ids` and `first_seen`.
  const fields = {
    incidentId: incident.incidentId,
    orgId: incident.orgId,
    agentId: match.sourceEvent.agentId,
    title: incident.title,
    severityId: incident.severityId,
    ruleId: match.ruleId,
    eventTime: new Date(eventUnixSeconds(match.sourceEvent.time) * 1000),
  };
  // SPEC-014 — notify-on-CREATE only (never a correlated DO UPDATE). The
  // incident row already committed; the await cannot abort the cycle because
  // notifyIncidentCreated never throws (fire-and-forget, ADR-0017 §2).
  if (notify !== undefined && incident.created) {
    await notifyIncidentCreated(notify, fields);
  }
  // SPEC-022 §Operational §2 — the playbooks of a newly created incident, after
  // the notification. Every MVP rule's cg_detection_source is `rule` (the
  // engine refuses any other, engine.ts), so the creating alert's is too.
  if (soar !== undefined && incident.created) {
    await runPlaybooks(soar, notify, { ...fields, detectionSource: "rule" });
  }
  return "written";
}
