import { v7 as uuidv7 } from "uuid";
import { isSendTimeout, sendFailureCode } from "../notify/errors.js";
import type { NotifyConfig } from "../notify/index.js";
import { webhookBody, webhookPayload } from "../notify/webhook.js";
import { type UnlinkedStep, chainSteps } from "./chain.js";
import { type TemplateContext, renderSubject, renderTemplate } from "./template.js";
import {
  DEFAULT_SOAR_BOUNDS,
  type IncidentCreated,
  type Playbook,
  type PlaybookStep,
  type SoarBounds,
  type SoarConfig,
  type StepOutcome,
} from "./types.js";

// SPEC-022 §Operational §2–§6 / ADR-0021 — run the matching playbooks of a newly
// created incident. Called by runDetectionCycle after SPEC-014's notification and
// awaited; it never throws (ADR-0017 §2's fire-and-forget terms).

const DETAIL_MAX_CODE_POINTS = 500;
/** The webhook step's cuts of its title and its text (SPEC-022 Amendment 2026-12-15). */
const WEBHOOK_TITLE_MAX_CODE_POINTS = 200;
const WEBHOOK_TEXT_MAX_CODE_POINTS = 3000;

/** Cut to `max` Unicode code points. */
function cutTo(text: string, max: number): string {
  const points = Array.from(text);
  return points.length <= max ? text : points.slice(0, max).join("");
}

/** Cut to 500 Unicode code points (SPEC-022 §Data contracts §2). */
function cut(text: string): string {
  return cutTo(text, DETAIL_MAX_CODE_POINTS);
}

/** In the MVP only a rule-sourced incident matches, through `rule` (§Operational §2). */
export function playbookMatches(playbook: Playbook, incident: IncidentCreated): boolean {
  return (
    playbook.trustSources.includes("rule") &&
    incident.detectionSource === "rule" &&
    incident.severityId >= playbook.severityIdGte
  );
}

interface StepResult {
  outcome: StepOutcome;
  detail: string;
}

const TIMED_OUT = Symbol("timed out");

/** Race `work` against `ms`; the loser is left to settle on its own. */
async function withLimit<T>(work: Promise<T>, ms: number): Promise<T | typeof TIMED_OUT> {
  let timer: NodeJS.Timeout | undefined;
  const limit = new Promise<typeof TIMED_OUT>((resolve) => {
    timer = setTimeout(() => resolve(TIMED_OUT), ms);
  });
  try {
    return await Promise.race([work, limit]);
  } finally {
    clearTimeout(timer);
  }
}

/** How a send's failure reads: cut at its limit, or failed with its code. */
function sendFailed(err: unknown): StepResult | typeof TIMED_OUT {
  if (isSendTimeout(err)) return TIMED_OUT;
  return { outcome: "failed", detail: `send failed: ${sendFailureCode(err)}` };
}

async function emailStep(
  step: Extract<PlaybookStep, { action: "notify.email" }>,
  ctx: TemplateContext,
  notify: NotifyConfig | undefined,
  limitMs: number,
): Promise<StepResult | typeof TIMED_OUT> {
  const subject = renderSubject(step.params.subject, ctx);
  if (step.mode === "dry_run") return { outcome: "would_do", detail: `would send: ${subject}` };
  // A carrier with no email part is an absent one (SPEC-022 Amendment 2026-12-15).
  const email = notify?.email;
  if (email === undefined) {
    return { outcome: "skipped", detail: "notification is not configured" };
  }
  try {
    await email.mailer.sendMail(
      {
        from: email.from,
        to: email.recipient,
        subject,
        text: renderTemplate(step.params.body, ctx),
      },
      limitMs,
    );
    return { outcome: "done", detail: "sent" };
  } catch (err) {
    return sendFailed(err);
  }
}

/**
 * SPEC-022 Amendment 2026-12-15 — the step posts SPEC-014's body, kind
 * `playbook.notify`, to the deployment's URL, the carrier's webhook part; a playbook
 * names no URL. Its `text` is the rendered title cut to 200 code points, LF, then the
 * rendered text cut to 3000, so that no body can reach the send's bound.
 */
async function webhookStep(
  step: Extract<PlaybookStep, { action: "notify.webhook" }>,
  ctx: TemplateContext,
  notify: NotifyConfig | undefined,
  limitMs: number,
): Promise<StepResult | typeof TIMED_OUT> {
  const title = renderSubject(step.params.title, ctx);
  if (step.mode === "dry_run") return { outcome: "would_do", detail: `would post: ${title}` };
  // The step reads its own part alone, so its detail names the webhook.
  const webhook = notify?.webhook;
  if (webhook === undefined) return { outcome: "skipped", detail: "webhook is not configured" };
  try {
    const text = `${cutTo(title, WEBHOOK_TITLE_MAX_CODE_POINTS)}\n${cutTo(
      renderTemplate(step.params.text, ctx),
      WEBHOOK_TEXT_MAX_CODE_POINTS,
    )}`;
    const body = webhookBody(text, "playbook.notify", ctx.incident, {
      playbook_id: ctx.playbookId,
      playbook_version: ctx.playbookVersion,
      execution_id: ctx.executionId,
      step_id: step.id,
    });
    // In the deployment's shape, as SPEC-014's notification posts; the four ids
    // become facts there.
    await webhook.sender.post(webhookPayload(body, webhook.format), limitMs);
    return { outcome: "done", detail: "posted" };
  } catch (err) {
    return sendFailed(err);
  }
}

async function executeStep(
  step: PlaybookStep,
  ctx: TemplateContext,
  notify: NotifyConfig | undefined,
  limitMs: number,
): Promise<StepResult | typeof TIMED_OUT> {
  switch (step.action) {
    case "agent.isolate":
      // dry_run only (ADR-0021 §3; the loader refuses a live one). Nothing leaves: the agent's
      // orders are a person's (SPEC-037).
      return {
        outcome: "would_do",
        detail: `would isolate agent ${ctx.incident.agentId}; playbooks isolate in dry run only`,
      };
    case "notify.email":
      return emailStep(step, ctx, notify, limitMs);
    case "notify.webhook":
      return webhookStep(step, ctx, notify, limitMs);
  }
}

async function runOne(
  soar: SoarConfig,
  notify: NotifyConfig | undefined,
  playbook: Playbook,
  incident: IncidentCreated,
  bounds: SoarBounds,
): Promise<void> {
  const ids = { playbook_id: playbook.id, incident_id: incident.incidentId };
  const executionId = uuidv7();

  // 1. Claim: the unique key is the idempotency key (§Operational §3).
  let claimed: boolean;
  try {
    const claim = await soar.pg.query<{ execution_id: string }>(
      `INSERT INTO playbook_executions
         (execution_id, org_id, incident_id, agent_id, playbook_id, playbook_version)
       VALUES ($1, $2, $3, $4, $5, $6)
       ON CONFLICT (org_id, playbook_id, incident_id) DO NOTHING
       RETURNING execution_id`,
      [
        executionId,
        incident.orgId,
        incident.incidentId,
        incident.agentId,
        playbook.id,
        playbook.version,
      ],
    );
    claimed = claim.rows.length === 1;
  } catch (err) {
    soar.log.warn(
      { event: "soar_run_claim_failed", ...ids, code: sendFailureCode(err) },
      "SOAR run not claimed",
    );
    return;
  }
  if (!claimed) {
    soar.log.debug({ event: "soar_run_skipped_claimed", ...ids }, "SOAR run already claimed");
    return;
  }

  // 2. Steps, each under its bound; a failed step ends the run.
  const now = soar.now ?? Date.now;
  const runDeadline = now() + bounds.runMs;
  const steps: UnlinkedStep[] = [];
  let failed = false;
  for (const step of playbook.steps) {
    const started = new Date(now()).toISOString();
    const record = (outcome: StepOutcome, detail: string): void => {
      steps.push({
        step_id: step.id,
        action: step.action,
        mode: step.mode,
        outcome,
        detail: cut(detail),
        started_at: started,
        finished_at: new Date(now()).toISOString(),
      });
    };
    if (failed) {
      record("skipped", "an earlier step failed");
      continue;
    }
    const remaining = runDeadline - now();
    if (remaining <= 0) {
      failed = true;
      record("failed", `run timed out after ${bounds.runMs} ms`);
      continue;
    }
    const cutByRun = remaining < bounds.stepMs;
    const limitMs = Math.min(bounds.stepMs, remaining);
    const ctx: TemplateContext = {
      incident,
      playbookId: playbook.id,
      playbookVersion: playbook.version,
      executionId,
      stepsSoFar: [...steps],
    };
    const result = await withLimit(executeStep(step, ctx, notify, limitMs), limitMs);
    if (result === TIMED_OUT) {
      failed = true;
      record(
        "failed",
        cutByRun ? `run timed out after ${bounds.runMs} ms` : `timed out after ${bounds.stepMs} ms`,
      );
      continue;
    }
    if (result.outcome === "failed") failed = true;
    record(result.outcome, result.detail);
  }

  // 3. Complete, once.
  const chained = chainSteps(steps);
  const status = failed ? "failed" : "completed";
  let recorded = true;
  try {
    await soar.pg.query(
      `UPDATE playbook_executions
          SET status = $2, finished_at = now(), steps = $3::jsonb, chain_head = $4
        WHERE execution_id = $1`,
      [executionId, status, JSON.stringify(chained.steps), chained.head],
    );
  } catch (err) {
    soar.log.warn(
      {
        event: "soar_run_record_failed",
        ...ids,
        execution_id: executionId,
        code: sendFailureCode(err),
      },
      "SOAR run record not completed",
    );
    recorded = false;
  }

  // 4. Log, whether or not the record was completed.
  soar.log.info(
    {
      event: "soar_run",
      ...ids,
      execution_id: executionId,
      status,
      recorded,
      steps: chained.steps.map((s) => `${s.step_id}:${s.outcome}`),
    },
    "SOAR run",
  );
}

/**
 * Run each matching playbook of a newly created incident, one after another in id
 * order. Never throws.
 */
export async function runPlaybooks(
  soar: SoarConfig,
  notify: NotifyConfig | undefined,
  incident: IncidentCreated,
): Promise<void> {
  const bounds: SoarBounds = { ...DEFAULT_SOAR_BOUNDS, ...soar.bounds };
  const playbooks = [...soar.playbooks].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  for (const playbook of playbooks) {
    if (!playbookMatches(playbook, incident)) continue;
    try {
      await runOne(soar, notify, playbook, incident, bounds);
    } catch (err) {
      soar.log.warn(
        {
          event: "soar_run_error",
          playbook_id: playbook.id,
          incident_id: incident.incidentId,
          code: sendFailureCode(err),
        },
        "SOAR run failed unexpectedly",
      );
    }
  }
}
