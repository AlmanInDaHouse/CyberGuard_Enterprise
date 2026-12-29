import type { AuthPath } from "../auth/api";
import { API_SESSION_COOKIE } from "../auth/cookies";
import { type Answer, browserCookies, forwardedFor, respond } from "../auth/handlers";
import { UUID } from "../auth/mutations";
import type { ExplorerApi, ExplorerApiResponse } from "./explorer-handler";

// The dashboard's handlers of a read that the browser makes by an id: of the AI (SPEC-039 §Operational
// §10) and of the command lines (SPEC-041 §Operational §6). Each calls the api on the server with the
// session alone; nothing here logs a body or a token.

export const FORBIDDEN: Answer = { status: 403, body: { error: "forbidden" } };
export const UNAUTHORIZED: Answer = { status: 401, body: { error: "unauthorized" } };
const NOT_FOUND: Answer = { status: 404, body: { error: "not_found" } };
const UNAVAILABLE: Answer = { status: 503, body: { error: "unavailable" } };
const UPSTREAM: Answer = { status: 502, body: { error: "upstream" } };

/** The api's refusals, passed on by their status and their code alone. */
const PASSED_THROUGH = [400, 401, 403, 404, 429, 503];

/** Call the api's route and answer with its JSON object, `no-store`. */
export async function pass(
  req: Request,
  api: ExplorerApi,
  session: string,
  path: AuthPath,
): Promise<Response> {
  let res: ExplorerApiResponse;
  try {
    res = await api.get(path, {
      cookie: `${API_SESSION_COOKIE}=${session}`,
      ...forwardedFor(req),
    });
  } catch {
    return respond(UNAVAILABLE);
  }
  let body: unknown;
  try {
    body = JSON.parse(res.text);
  } catch {
    body = null;
  }
  if (typeof body !== "object" || body === null || Array.isArray(body)) return respond(UPSTREAM);
  if (res.status === 200) return respond({ status: 200, body: body as Record<string, unknown> });
  const { error } = body as { error?: unknown };
  return PASSED_THROUGH.includes(res.status) && typeof error === "string"
    ? respond({ status: res.status, body: { error } })
    : respond(UPSTREAM);
}

/** A read of one thing by its id. A browser's `GET` carries no `Origin`, so another site is told by
 *  `Sec-Fetch-Site`, besides the session's `SameSite=Strict`: the read of a copy and that of a command
 *  line are each a row of the audit log. */
export async function handleRead(
  req: Request,
  api: ExplorerApi,
  path: (id: string) => AuthPath,
  id: string,
): Promise<Response> {
  const site = req.headers.get("sec-fetch-site");
  if (site !== null && site !== "same-origin") return respond(FORBIDDEN);
  const { session } = browserCookies(req);
  if (!session) return respond(UNAUTHORIZED);
  if (!UUID.test(id)) return respond(NOT_FOUND);
  return pass(req, api, session, path(id));
}

/** A `HEAD` of a read that the api records: Next would answer it with the `GET`, which writes the
 *  audit row, and show nothing. */
export function noHead(): Response {
  return new Response(null, {
    status: 405,
    headers: { allow: "GET", "cache-control": "no-store" },
  });
}
