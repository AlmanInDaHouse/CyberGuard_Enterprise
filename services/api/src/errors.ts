/** Authentication failed — mapped to 401. Generic by design (no oracle, NFR-008-003). Its
 *  `code` is the body's `error`, `unauthorized` unless a route names another (SPEC-026's
 *  `invitation_rejected`). */
export class AuthError extends Error {
  constructor(
    message = "authentication failed",
    readonly code = "unauthorized",
  ) {
    super(message);
    this.name = "AuthError";
  }
}

/** Too many attempts — mapped to 429 (rate-limit, SPEC-008 §Operational §3). Its `code` is the
 *  body's `error`: `rate_limited`, or `busy` for the explorer's searches in flight (SPEC-032
 *  §Data contracts §4). */
export class RateLimitError extends Error {
  constructor(
    message = "too many attempts",
    readonly code: "rate_limited" | "busy" = "rate_limited",
  ) {
    super(message);
    this.name = "RateLimitError";
  }
}

/** A query ClickHouse stopped at one of the explorer's limits — mapped to 422 (SPEC-032 §Data
 *  contracts §4): `too_many_rows` at the rows read, `timeout` at the time. No row is answered.
 *  The ClickHouse error is the `cause`, logged without its message. */
export class QueryLimitError extends Error {
  constructor(
    readonly code: "too_many_rows" | "timeout",
    cause: unknown,
  ) {
    super(`query stopped at a limit (${code})`, { cause });
    this.name = "QueryLimitError";
  }
}

/** Authorization / CSRF denied — mapped to 403 (RBAC §5, CSRF §4). A refusal of a known
 *  principal carries its reason, which the `access.denied` row records (SPEC-008
 *  Amendment 2026-10-16 item 1). Its `code` is the body's `error`: `forbidden`, or
 *  `totp_rejected` for a refused code (SPEC-037 §Operational §2), which carries no reason,
 *  since its own row is already written. */
export class ForbiddenError extends Error {
  constructor(
    message = "forbidden",
    readonly reason?: "role" | "csrf",
    readonly code: "forbidden" | "totp_rejected" = "forbidden",
  ) {
    super(message);
    this.name = "ForbiddenError";
  }
}

/** A malformed request parameter — mapped to 400 (SPEC-009 Amendment 2026-10-14 §2). Its
 *  `code` is the body's `error`: `bad_request`, or the reason SPEC-026 §Data contracts §3 names
 *  (`invalid_assignee`). */
export class BadRequestError extends Error {
  constructor(
    message = "bad request",
    readonly code = "bad_request",
  ) {
    super(message);
    this.name = "BadRequestError";
  }
}

/** A store that could not answer — mapped to 503 (SPEC-009 Amendment 2026-10-14 §3).
 *  The store client's error is the `cause`, logged and never sent. Its `code` is the body's
 *  `error`: `unavailable`, or `ai_unavailable` for the AI's schema (SPEC-039 §Operational §10). */
export class StoreUnavailableError extends Error {
  constructor(
    cause: unknown,
    readonly code: "unavailable" | "ai_unavailable" = "unavailable",
  ) {
    super("store unavailable", { cause });
    this.name = "StoreUnavailableError";
  }
}

/** An object that does not exist for the caller — mapped to 404 (SPEC-008 Amendment
 *  2026-10-15 item 5). */
export class NotFoundError extends Error {
  constructor(message = "not found") {
    super(message);
    this.name = "NotFoundError";
  }
}

/** A change the current state refuses — mapped to 409 (SPEC-008 Amendment 2026-10-15
 *  items 5 and 10). Its `code` is the body's `error`: `conflict`, or the reason SPEC-026
 *  §Data contracts §3 names (`user_has_credentials`, `user_disabled`, ...). */
export class ConflictError extends Error {
  constructor(
    message = "conflict",
    readonly code = "conflict",
  ) {
    super(message);
    this.name = "ConflictError";
  }
}
