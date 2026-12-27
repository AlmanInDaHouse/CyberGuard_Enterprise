import type { AuthPath } from "../auth/api";
import { API_SESSION_COOKIE } from "../auth/cookies";
import {
  type Answer,
  boundedText,
  browserCookies,
  forwardedFor,
  isSameOrigin,
  respond,
} from "../auth/handlers";
import { UUID } from "../auth/mutations";
import { MARKS_PER_REQUEST } from "./ai";
import type { ExplorerApi, ExplorerApiResponse } from "./explorer-handler";

// SPEC-039 §Operational §10: the dashboard's handlers of the AI's reads that a page makes once it is
// shown, so that no page waits for the AI. Each calls the api on the server with the session alone;
// nothing here logs a body or a token.

const FORBIDDEN: Answer = { status: 403, body: { error: "forbidden" } };
const UNAUTHORIZED: Answer = { status: 401, body: { error: "unauthorized" } };
const NOT_FOUND: Answer = { status: 404, body: { error: "not_found" } };
const BAD_REQUEST: Answer = { status: 400, body: { error: "bad_request" } };
const UNAVAILABLE: Answer = { status: 503, body: { error: "unavailable" } };
const UPSTREAM: Answer = { status: 502, body: { error: "upstream" } };

/** 100 pairs take some 7.7 KiB. */
const MARKS_BODY_LIMIT = 16 * 1024;

/** The api's refusals, passed on by their status and their code alone. */
const PASSED_THROUGH = [400, 401, 403, 404, 429, 503];

/** Call the api's route and answer with its JSON object, `no-store`. */
async function pass(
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

/** A body of `{ "pairs": ["<agent_id>.<event_id>", …] }`, 1 to 100 of them, as the api's query has
 *  them; null for any other. */
async function readPairs(req: Request): Promise<string | null> {
  let parsed: unknown;
  try {
    parsed = JSON.parse((await boundedText(req, MARKS_BODY_LIMIT)) ?? "");
  } catch {
    return null;
  }
  if (typeof parsed !== "object" || parsed === null) return null;
  const { pairs, ...more } = parsed as { pairs?: unknown };
  if (Object.keys(more).length > 0 || !Array.isArray(pairs)) return null;
  if (pairs.length === 0 || pairs.length > MARKS_PER_REQUEST) return null;
  const isPair = (p: unknown) => {
    const ids = typeof p === "string" ? p.split(".") : [];
    return ids.length === 2 && ids.every((id) => UUID.test(id));
  };
  return pairs.every(isPair) ? pairs.join(",") : null;
}

/** `POST /api/ai/marks`: the marks of the events a page shows. The pairs are in the body, as the
 *  explorer's filters are, and in a query string on the internal leg alone. */
export async function handleMarks(req: Request, api: ExplorerApi): Promise<Response> {
  if (!isSameOrigin(req)) return respond(FORBIDDEN);
  const { session } = browserCookies(req);
  if (!session) return respond(UNAUTHORIZED);
  const pairs = await readPairs(req);
  if (pairs === null) return respond(BAD_REQUEST);
  return pass(req, api, session, `/v1/ai/marks?pairs=${pairs}`);
}

/** A read of one thing by its id. A browser's `GET` carries no `Origin`, so another site is told by
 *  `Sec-Fetch-Site`, besides the session's `SameSite=Strict`: a copy's read is a row of the audit
 *  log. */
export async function handleAiRead(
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
