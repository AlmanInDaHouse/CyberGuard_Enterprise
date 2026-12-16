import { readFileSync } from "node:fs";
import { pino } from "pino";
import type { Config } from "../config.js";
import { type SmtpServer, createBoundedSmtpMailer } from "./bounded-send.js";
import type { NotifyConfig, NotifyEmail, NotifyWebhook } from "./index.js";
import { createWebhookSender } from "./webhook.js";

// This module is imported ONLY by services.ts (the boot graph), never by the
// detect-cycle tests, so the tests never load nodemailer. The send is the bounded
// one of ./bounded-send.ts (SPEC-022 §Operational §6), one SMTP connection per
// send, closed at its time limit; the webhook's is ./webhook.ts's.

/**
 * The email part, from the optional SMTP block (SPEC-014 §Data contracts §3).
 * config.ts's superRefine guarantees the block is all-or-nothing, so a single present
 * field implies all are present.
 */
function buildEmail(config: Config, tlsOption: SmtpServer["tls"] | undefined): NotifyEmail | null {
  const host = config.INGEST_SMTP_HOST;
  const port = config.INGEST_SMTP_PORT;
  const user = config.INGEST_SMTP_USER;
  const pass = config.INGEST_SMTP_PASS;
  const from = config.INGEST_SMTP_FROM;
  const recipient = config.INGEST_NOTIFY_RECIPIENT;
  if (
    host === undefined ||
    port === undefined ||
    user === undefined ||
    pass === undefined ||
    from === undefined ||
    recipient === undefined
  ) {
    return null;
  }

  // Generic SMTP (ADR-0017 §Decision §1) — Gmail is reached as one SMTP host
  // (smtp.gmail.com) among many, never the Gmail REST API / OAuth.
  const caFile = config.INGEST_SMTP_CA_FILE;
  const tls =
    tlsOption ?? (caFile === undefined ? undefined : { ca: readFileSync(caFile, "utf8") });
  const mailer = createBoundedSmtpMailer({
    host,
    port,
    user,
    pass,
    ...(tls === undefined ? {} : { tls }),
  });
  return { mailer, from, recipient };
}

/**
 * The webhook part, from INGEST_NOTIFY_WEBHOOK_URL (SPEC-014 Amendment 2026-12-15 §2),
 * independent of the SMTP block, posting in INGEST_NOTIFY_WEBHOOK_FORMAT's shape (§3).
 * It never reads INGEST_SMTP_CA_FILE, the relay's CA: the receiver's certificate is
 * verified against Node's roots (§4).
 */
function buildWebhook(config: Config, tls: SmtpServer["tls"] | undefined): NotifyWebhook | null {
  const url = config.INGEST_NOTIFY_WEBHOOK_URL;
  if (url === undefined) return null;
  return {
    sender: createWebhookSender({ url, ...(tls === undefined ? {} : { tls }) }),
    format: config.INGEST_NOTIFY_WEBHOOK_FORMAT,
  };
}

/**
 * Build the production NotifyConfig: the email part from the optional SMTP block, the
 * webhook part from INGEST_NOTIFY_WEBHOOK_URL, either, both or neither (SPEC-014
 * Amendment 2026-12-15 §1).
 *
 * Returns `null` when neither is configured — notification is then disabled
 * cleanly and the boot does NOT fail (ADR-0017: test-validated altitude,
 * resolved by the prod-driver — the production detection driver now consumes
 * this). Constructed once per process,
 * mirroring api's `forensicKey` (ADR-0017 §Decision §2).
 *
 * The SMTP send trusts, for the relay's certificate, the certificates of
 * `INGEST_SMTP_CA_FILE` when it is set, and Node's roots otherwise (SPEC-023
 * §Operational §14, debt #78; SPEC-022 Amendment 2026-10-15); the webhook's send,
 * Node's roots. `options.tls`, which only the tests pass, takes the place of each.
 */
export function buildNotifyConfig(
  config: Config,
  options: { tls?: SmtpServer["tls"] } = {},
): NotifyConfig | null {
  const email = buildEmail(config, options.tls);
  const webhook = buildWebhook(config, options.tls);
  if (email === null && webhook === null) return null;
  const log = pino({ name: "ingest-notify", level: config.INGEST_LOG_LEVEL });

  return {
    ...(email === null ? {} : { email }),
    ...(webhook === null ? {} : { webhook }),
    log,
  };
}
