// SPEC-022 §Operational §4 / NFR-022-003 — how a failed send is reported. A pure
// module: notify/index.ts and the SOAR run use it without loading nodemailer.

/** The code a send rejects with when its time limit runs out. */
export const SEND_TIMEOUT_CODE = "ESENDLIMIT";

/**
 * Node's codes for a certificate its TLS client did not verify, those a send that checks
 * no revocation list can meet: the X509_V_ERR names Node gives, `UNSPECIFIED` for the
 * errors it has no name for (a signature digest too weak, a key too small), and the name
 * check's. The SMTP send reports one of them instead of nodemailer's ESOCKET (SPEC-023
 * §Operational §14, debt #78), and the webhook's as Node gives it (SPEC-014 Amendment
 * 2026-12-15 §5).
 */
export const CERT_VERIFY_CODES: ReadonlySet<string> = new Set([
  "UNABLE_TO_GET_ISSUER_CERT",
  "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
  "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
  "UNABLE_TO_DECRYPT_CERT_SIGNATURE",
  "UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY",
  "CERT_SIGNATURE_FAILURE",
  "CERT_NOT_YET_VALID",
  "CERT_HAS_EXPIRED",
  "ERROR_IN_CERT_NOT_BEFORE_FIELD",
  "ERROR_IN_CERT_NOT_AFTER_FIELD",
  "DEPTH_ZERO_SELF_SIGNED_CERT",
  "SELF_SIGNED_CERT_IN_CHAIN",
  "CERT_CHAIN_TOO_LONG",
  "CERT_REVOKED",
  "INVALID_CA",
  "PATH_LENGTH_EXCEEDED",
  "INVALID_PURPOSE",
  "CERT_UNTRUSTED",
  "CERT_REJECTED",
  "UNSPECIFIED",
  "ERR_TLS_CERT_ALTNAME_INVALID",
]);

/**
 * The codes of a failed webhook send (SPEC-014 Amendment 2026-12-15 §5) beside a
 * certificate's: Node's for a host that does not resolve, a refused or reset
 * connection, and the send's own for a connection or a socket that times out, an
 * answer outside `2xx` (with its status), a body over its bound, and the send's limit.
 */
export const WEBHOOK_CODES = {
  timedOut: "ETIMEDOUT",
  redirect: "EREDIRECT",
  http: "EHTTP",
  bodyTooLarge: "EBODYTOOLARGE",
} as const;

const WEBHOOK_NODE_CODES: ReadonlySet<string> = new Set([
  "ENOTFOUND",
  "EAI_AGAIN",
  "ECONNREFUSED",
  "ECONNRESET",
  WEBHOOK_CODES.timedOut,
]);

/** Whether `code` is one of §5's codes, which a webhook send reports as it is. */
export function isWebhookCode(code: unknown): code is string {
  return (
    typeof code === "string" &&
    (WEBHOOK_NODE_CODES.has(code) ||
      CERT_VERIFY_CODES.has(code) ||
      code === SEND_TIMEOUT_CODE ||
      code === WEBHOOK_CODES.redirect ||
      code === WEBHOOK_CODES.http ||
      code === WEBHOOK_CODES.bodyTooLarge)
  );
}

/**
 * How a failed send is reported, in a record or a log line: the error's code and
 * the server's numeric response code, never the message, which can quote the
 * recipient (SPEC-022 §Operational §4, NFR-022-003).
 */
export function sendFailureCode(err: unknown): string {
  if (err === null || typeof err !== "object") return "unknown";
  const { code, responseCode } = err as { code?: unknown; responseCode?: unknown };
  const parts: string[] = [];
  // 40: the longest certificate verification code is 34 (SPEC-023 §Operational §14).
  if (typeof code === "string" && /^[A-Z0-9_]{1,40}$/.test(code)) parts.push(code);
  if (typeof responseCode === "number" && Number.isInteger(responseCode)) {
    parts.push(String(responseCode));
  }
  return parts.length > 0 ? parts.join(" ") : "unknown";
}

/** Whether a send failed because its time limit ran out. */
export function isSendTimeout(err: unknown): boolean {
  return (
    err !== null &&
    typeof err === "object" &&
    (err as { code?: unknown }).code === SEND_TIMEOUT_CODE
  );
}
