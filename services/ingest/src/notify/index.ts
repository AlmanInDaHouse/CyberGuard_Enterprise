// SPEC-014 / ADR-0017 — incident notification (notify-only, on incident CREATE), by
// email and, since their Amendments 2026-12-15, by webhook. This module is the ingest
// detection pipeline's FIRST external (network) side-effect; ADR-0017 §2 bounds it to
// fire-and-forget AFTER the incident upsert has committed. It carries NO transport
// library import — the transports are injected (NotifyConfig.email.mailer,
// NotifyConfig.webhook.sender), so the detection-cycle tests inject an in-memory fake
// and never load nodemailer (the real transports live in ./transport.ts,
// ./bounded-send.ts and ./webhook.ts). An incident is notified on its CREATE alone; the one
// email tied to none, the daily summary of silent computers, is ./summary.ts's.

import type { WebhookFormat } from "../config.js";
import { sendFailureCode } from "./errors.js";
import { incidentCreatedText, webhookBody, webhookPayload } from "./webhook.js";

/**
 * SPEC-022 §Operational §6 — the time limit of SPEC-014's send. The bounded send
 * closes its connection at it, so the notification never outlives it.
 */
export const NOTIFY_SEND_LIMIT_MS = 15_000;

/**
 * The minimal mail surface a transport must expose: a send with its time limit
 * (SPEC-022 §Operational §6). Production uses the bounded SMTP send
 * (./bounded-send.ts); a test injects a spy.
 */
export interface NotifyMailer {
  sendMail(message: NotifyMessage, timeoutMs: number): Promise<unknown>;
}

export interface NotifyMessage {
  from: string;
  to: string;
  subject: string;
  text: string;
}

/**
 * The webhook's send: one POST of `body`, JSON text, ended at `timeoutMs`
 * (SPEC-014 Amendment 2026-12-15 §4). Production uses ./webhook.ts's.
 */
export interface WebhookSender {
  post(body: string, timeoutMs: number): Promise<void>;
}

/**
 * The minimal log surface (pino's `Logger` satisfies it). The detect path has no
 * logger of its own; the fire-and-forget failure path writes here.
 */
export interface NotifyLogSink {
  warn(obj: Record<string, unknown>, msg: string): void;
}

/** The email part: the SMTP block's mailer, sender and recipient. */
export interface NotifyEmail {
  mailer: NotifyMailer;
  from: string;
  recipient: string;
}

/**
 * The webhook part: the send to INGEST_NOTIFY_WEBHOOK_URL, and the shape it posts in,
 * INGEST_NOTIFY_WEBHOOK_FORMAT's (§3).
 */
export interface NotifyWebhook {
  sender: WebhookSender;
  format: WebhookFormat;
}

/**
 * The notify dependency, injected as a SEPARATE carrier (DetectConfig is untouched).
 * It holds the email part, the webhook part, or both (SPEC-014 Amendment 2026-12-15
 * §6), and is absent when neither is configured. Constructed once at boot in prod
 * (./transport.ts `buildNotifyConfig`, mirroring api's `forensicKey`), or as a fake in
 * a test.
 */
export interface NotifyConfig {
  email?: NotifyEmail;
  webhook?: NotifyWebhook;
  log: NotifyLogSink;
  /**
   * Each send's time limit, the email's and the webhook's apart; NOTIFY_SEND_LIMIT_MS
   * unless a test shortens it (debt #76).
   */
  sendLimitMs?: number;
}

/**
 * The incident fields a notification carries — all available at the upsert seam, no
 * extra read: the incident's, and the creating alert's rule id and event time, which
 * the webhook's body carries (SPEC-014 Amendment 2026-12-15 §3, §6).
 */
export interface IncidentNotification {
  incidentId: string;
  severityId: number;
  title: string;
  orgId: string;
  /** The incident's agent. */
  agentId: string;
  /** The id of the rule whose alert created the incident. */
  ruleId: string;
  /** The creating alert's event_time (ADR-0013 §1), as alerts.ts stores it. */
  eventTime: Date;
}

/** How a channel's failure is logged: its code and the incident's id, never a message. */
function logFailure(
  notify: NotifyConfig,
  channel: "email" | "webhook",
  incident: IncidentNotification,
  err: unknown,
): void {
  // The error's code only, never its message, which can quote the recipient
  // (SPEC-022 §Operational §6, amending SPEC-014 by scope) or the webhook's host.
  notify.log.warn(
    { channel, code: sendFailureCode(err), incident_id: incident.incidentId },
    "incident notification send failed",
  );
}

async function sendEmail(
  notify: NotifyConfig,
  email: NotifyEmail,
  incident: IncidentNotification,
  limitMs: number,
): Promise<void> {
  try {
    const subject = `[CyberGuard] New incident (severity ${incident.severityId}): ${incident.title}`;
    const text = [
      "A new CyberGuard incident was created.",
      "",
      `Incident: ${incident.incidentId}`,
      `Severity: ${incident.severityId}`,
      `Title:    ${incident.title}`,
      `Org:      ${incident.orgId}`,
    ].join("\n");
    await email.mailer.sendMail({ from: email.from, to: email.recipient, subject, text }, limitMs);
  } catch (err) {
    logFailure(notify, "email", incident, err);
  }
}

async function sendWebhook(
  notify: NotifyConfig,
  webhook: NotifyWebhook,
  incident: IncidentNotification,
  limitMs: number,
): Promise<void> {
  try {
    const body = webhookBody(incidentCreatedText(incident), "incident.created", incident);
    await webhook.sender.post(webhookPayload(body, webhook.format), limitMs);
  } catch (err) {
    logFailure(notify, "webhook", incident, err);
  }
}

/**
 * Notify once, best-effort, of a newly-created incident (SPEC-014 §AC
 * notify_ac_001/004; its Amendment 2026-12-15, notify_ac_005): the configured sends,
 * the email's and the webhook's, start together, each under the carrier's limit, and
 * the call awaits them all. Neither waits for the other, and one's failure changes
 * nothing of the other.
 *
 * Fire-and-forget (ADR-0017 §2): this function NEVER throws. A send failure (SMTP
 * unreachable, auth rejected, a receiver's refusal, timeout) is caught, logged to the
 * sink with its channel, and swallowed — runDetectionCycle has no surrounding catch,
 * so propagating would abort the detection cycle, which the
 * persisted-incident-is-the-truth contract forbids. The caller awaits this
 * (deterministic for tests); awaiting cannot abort the cycle because no error escapes.
 */
export async function notifyIncidentCreated(
  notify: NotifyConfig,
  incident: IncidentNotification,
): Promise<void> {
  const limitMs = notify.sendLimitMs ?? NOTIFY_SEND_LIMIT_MS;
  const sends: Promise<void>[] = [];
  if (notify.email) sends.push(sendEmail(notify, notify.email, incident, limitMs));
  if (notify.webhook) sends.push(sendWebhook(notify, notify.webhook, incident, limitMs));
  await Promise.all(sends);
}
