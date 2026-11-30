/** The result of a server-side read against the read-API. `unauthenticated`
 *  (no/invalid/revoked session, surfaced as a read-API 401) is the signal the RSC
 *  page turns into a `redirect("/login")`; `not_found` (a read-API 404, e.g. an
 *  incident id outside the session's org — no existence oracle, SPEC-009 §Security)
 *  the page turns into `notFound()`; `forbidden` (a 403, a role the read is not for) and
 *  `bad_request` (a 400, a cursor the api did not issue) are the users' page's (SPEC-026);
 *  `unavailable` (any other answer) is a part of a page the api could not answer, which the
 *  page says, its other parts shown (an incident's events, its playbook records, the assignee's
 *  picker).
 *  Keeping these decisions in the page (Next runtime) leaves the auth→read mapping testable
 *  in plain code. */
export type ReadResult<T> =
  | { ok: true; data: T }
  | {
      ok: false;
      reason: "unauthenticated" | "not_found" | "forbidden" | "bad_request" | "unavailable";
    };
