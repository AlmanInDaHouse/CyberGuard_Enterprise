import type { ClientRequest } from "node:http";
import { type RequestOptions, request } from "node:https";
import type { WebhookFormat } from "../config.js";
import { SEND_TIMEOUT_CODE, WEBHOOK_CODES, isWebhookCode } from "./errors.js";
import type { WebhookSender } from "./index.js";

// SPEC-014 Amendment 2026-12-15 / ADR-0017 Amendment 2026-12-15 — the webhook beside
// the email: the body it posts (§3) and the send that posts it (§4). The send is
// Node's own HTTPS client, no new dependency: one POST, the receiver's certificate
// verified, no proxy, no redirect followed, the answer's status read and its body
// never, each bound of §4 held. The URL is a credential (§5): no error this module
// gives holds it or any part of it.

/** The body's bound in bytes (§4); a larger body is refused before any connection. */
export const WEBHOOK_BODY_MAX_BYTES = 32_768;
/** The connection, TCP and TLS together (§4). */
export const WEBHOOK_CONNECTION_TIMEOUT_MS = 5000;
/** The silence the socket may keep once connected (§4). */
export const WEBHOOK_SOCKET_TIMEOUT_MS = 10_000;

/** OCSF's captions of `severity_id` 0 to 6 (§3). */
const SEVERITY_CAPTIONS = [
  "Unknown",
  "Informational",
  "Low",
  "Medium",
  "High",
  "Critical",
  "Fatal",
] as const;

/** OCSF's caption of a severity id; `Unknown` outside 0 to 6, which no incident holds. */
export function severityCaption(severityId: number): string {
  return SEVERITY_CAPTIONS[severityId] ?? "Unknown";
}

/** What the body says of an incident: all known at the seam, with no extra read (§3). */
export interface WebhookIncident {
  incidentId: string;
  orgId: string;
  title: string;
  severityId: number;
  /** The id of the rule whose alert created the incident. */
  ruleId: string;
  agentId: string;
  /** The creating alert's event_time (ADR-0013 §1). */
  eventTime: Date;
}

/** A member's value: text, a number, or a list of text (`rule_ids`). */
export type WebhookValue = string | number | string[];

/** The generic body: one JSON object of CyberGuard's own, its members in §3's order. */
export interface WebhookBody {
  text: string;
  kind: string;
  [member: string]: WebhookValue;
}

/**
 * The generic body of §3 for `incident`, with `text` and `kind`, then the incident's
 * members, then `extra`'s (SPEC-022's step adds the run's and the step's ids). It holds
 * no field an endpoint writes: the title names tactics and the agent's id alone.
 */
export function webhookBody(
  text: string,
  kind: string,
  incident: WebhookIncident,
  extra: Record<string, WebhookValue> = {},
): WebhookBody {
  return {
    text,
    kind,
    incident_id: incident.incidentId,
    org_id: incident.orgId,
    title: incident.title,
    severity_id: incident.severityId,
    severity: severityCaption(incident.severityId),
    rule_ids: [incident.ruleId],
    agent_id: incident.agentId,
    first_seen: incident.eventTime.toISOString(),
    ...extra,
  };
}

/** SPEC-014's one line: the incident's severity, title and id (§3, `text`). */
export function incidentCreatedText(incident: WebhookIncident): string {
  return `[CyberGuard] New incident ${incident.incidentId}, severity ${severityCaption(incident.severityId)} (${incident.severityId}): ${incident.title}`;
}

/**
 * The body's facts: one per member but `text` and `kind`, in the body's order, titled
 * with the member's name and holding its value as text (§3, *Two fixed shapes*).
 */
function facts(body: WebhookBody): { title: string; value: string }[] {
  return Object.entries(body)
    .filter(([name]) => name !== "text" && name !== "kind")
    .map(([name, value]) => ({
      title: name,
      value: Array.isArray(value) ? value.join(", ") : String(value),
    }));
}

/**
 * The card of Microsoft's example for a Teams Workflows webhook: `text`'s first line in
 * a bold TextBlock, the rest of it, where SPEC-022's step gives more lines, in a second,
 * then the facts.
 */
function teamsCard(body: WebhookBody): unknown {
  const newline = body.text.indexOf("\n");
  const first = newline === -1 ? body.text : body.text.slice(0, newline);
  const rest = newline === -1 ? "" : body.text.slice(newline + 1);
  return {
    type: "message",
    attachments: [
      {
        contentType: "application/vnd.microsoft.card.adaptive",
        contentUrl: null,
        content: {
          $schema: "http://adaptivecards.io/schemas/adaptive-card.json",
          type: "AdaptiveCard",
          version: "1.2",
          body: [
            { type: "TextBlock", text: first, weight: "Bolder", wrap: true },
            ...(rest === "" ? [] : [{ type: "TextBlock", text: rest, wrap: true }]),
            { type: "FactSet", facts: facts(body) },
          ],
        },
      },
    ],
  };
}

/**
 * A Slack incoming webhook's message: `text`, then a line per fact, with `&`, `<` and
 * `>` written as Slack requires, so that no part of it reads as a link or a mention.
 */
function slackMessage(body: WebhookBody): unknown {
  const lines = [body.text, ...facts(body).map((f) => `${f.title}: ${f.value}`)];
  const text = lines
    .join("\n")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
  return { text };
}

/**
 * The text the send posts: the body as JSON, in the shape `format` names (§3). Each
 * shape carries the generic body's values and no other; none is a template.
 */
export function webhookPayload(body: WebhookBody, format: WebhookFormat): string {
  switch (format) {
    case "generic":
      return JSON.stringify(body);
    case "teams":
      return JSON.stringify(teamsCard(body));
    case "slack":
      return JSON.stringify(slackMessage(body));
  }
}

/**
 * A failed webhook send: one of §5's codes, or none (`unknown`), and the receiver's
 * status where it answered, which `sendFailureCode` writes after the code. Its message
 * names the code alone, never the URL or the cause's message, which can quote the host.
 */
export class WebhookSendError extends Error {
  readonly code: string | undefined;
  readonly responseCode: number | undefined;

  constructor(code: string | undefined, responseCode?: number) {
    super(
      `webhook send failed: ${code ?? "unknown"}${responseCode === undefined ? "" : ` ${responseCode}`}`,
    );
    this.name = "WebhookSendError";
    this.code = code;
    this.responseCode = responseCode;
  }
}

export interface WebhookTarget {
  /** INGEST_NOTIFY_WEBHOOK_URL, which config.ts checked: an https URL with a host. */
  url: string;
  /**
   * Trusted roots for the receiver's certificate, which only the tests pass. Absent,
   * Node's roots apply, with those NODE_EXTRA_CA_CERTS adds (§4).
   */
  tls?: { ca: string | string[] };
}

/**
 * The send to `target.url` (§4). Each post opens its own connection (`agent: false`,
 * so no proxy variable is read and nothing is pooled) and ends it once the answer's
 * status is in.
 */
export function createWebhookSender(target: WebhookTarget): WebhookSender {
  const url = new URL(target.url);
  const options: RequestOptions = {
    // An IPv6 host is written in brackets in a URL, and without them to connect.
    hostname: url.hostname.replace(/^\[(.*)\]$/, "$1"),
    port: url.port === "" ? 443 : Number(url.port),
    path: `${url.pathname}${url.search}`,
    method: "POST",
    agent: false,
    rejectUnauthorized: true,
    ...(target.tls === undefined ? {} : { ca: target.tls.ca }),
  };
  return { post: (body, timeoutMs) => post(options, body, timeoutMs) };
}

/**
 * The request, with §4's three headers beside those Node's client writes itself, or null
 * when Node refuses its options at once; Node's error, which can quote the path, stays
 * here.
 */
function openRequest(options: RequestOptions, length: number): ClientRequest | null {
  try {
    return request({
      ...options,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Length": length,
        "User-Agent": "CyberGuard",
      },
    });
  } catch {
    return null;
  }
}

function post(options: RequestOptions, body: string, timeoutMs: number): Promise<void> {
  const bytes = Buffer.from(body, "utf8");
  if (bytes.length > WEBHOOK_BODY_MAX_BYTES) {
    return Promise.reject(new WebhookSendError(WEBHOOK_CODES.bodyTooLarge));
  }
  return new Promise<void>((resolve, reject) => {
    const req = openRequest(options, bytes.length);
    if (req === null) return reject(new WebhookSendError(undefined));
    let settled = false;
    // Destroying the request ends its connection: no send outlives its limit.
    const finish = (err?: WebhookSendError): void => {
      if (settled) return;
      settled = true;
      clearTimeout(limit);
      clearTimeout(connecting);
      req.destroy();
      if (err) reject(err);
      else resolve();
    };
    // The send's limit, and the connection's, TCP and TLS together.
    const limit = setTimeout(() => finish(new WebhookSendError(SEND_TIMEOUT_CODE)), timeoutMs);
    const connecting = setTimeout(
      () => finish(new WebhookSendError(WEBHOOK_CODES.timedOut)),
      WEBHOOK_CONNECTION_TIMEOUT_MS,
    );
    req.once("socket", (socket) => {
      socket.once("secureConnect", () => {
        clearTimeout(connecting);
        socket.setTimeout(WEBHOOK_SOCKET_TIMEOUT_MS, () =>
          finish(new WebhookSendError(WEBHOOK_CODES.timedOut)),
        );
      });
    });
    // Node's error is reduced to its code, one of §5's or none: its message can quote
    // the host, and a certificate's names.
    req.on("error", (err) => {
      const code = (err as { code?: unknown }).code;
      finish(new WebhookSendError(isWebhookCode(code) ? code : undefined));
    });
    req.once("response", (res) => {
      // The answer's body is never read; the connection closes with the status in.
      res.on("error", () => {});
      res.destroy();
      const status = res.statusCode ?? 0;
      if (status >= 200 && status < 300) return finish();
      const code = status >= 300 && status < 400 ? WEBHOOK_CODES.redirect : WEBHOOK_CODES.http;
      finish(new WebhookSendError(code, status));
    });
    req.end(bytes);
  });
}
