import { AUTH_CALL_BOUND_MS, type AuthPath } from "../auth/api";
import { API_SESSION_COOKIE } from "../auth/cookies";
import {
  type Answer,
  boundedText,
  browserCookies,
  forwardedFor,
  isSameOrigin,
  respond,
} from "../auth/handlers";

// SPEC-032 §Data contracts §8: the explorer's two handlers on the dashboard's origin. The
// browser posts a search's parameters in a JSON body, so that no filter is in a URL the browser
// sends or the proxy logs (§Operational §5); the handler calls the api's route with them in its
// query string, on the internal leg alone, with the session cookie and `X-Forwarded-For`. The
// api's reads take no CSRF token; the handler refuses a cross-site request before it reads the
// body. Nothing here logs a body, a parameter or a token.

/** A body is read up to this many bytes. */
export const EXPLORER_BODY_LIMIT = 16 * 1024;

export interface ExplorerApiResponse {
  status: number;
  /** The JSON body, or `undefined` when it is not JSON. */
  body: unknown;
}

/** The api's explorer routes, read from a handler. Production uses `httpExplorerApi`; the tests
 *  stub `fetch`. */
export interface ExplorerApi {
  /** Rejects when the api does not answer: a connection refused or reset, or no answer within
   *  the bound. */
  get(path: AuthPath, headers: Record<string, string>): Promise<ExplorerApiResponse>;
}

/** Each call is bounded to 30 seconds, as the login's are: past a query's 15 s and its wait. */
export function httpExplorerApi(
  baseUrl: string,
  boundMs: number = AUTH_CALL_BOUND_MS,
): ExplorerApi {
  return {
    async get(path, headers) {
      const res = await fetch(new URL(path, baseUrl), {
        headers,
        cache: "no-store",
        redirect: "manual",
        signal: AbortSignal.timeout(boundMs),
      });
      const text = await res.text();
      let body: unknown;
      try {
        body = JSON.parse(text);
      } catch {
        body = undefined;
      }
      return { status: res.status, body };
    },
  };
}

export interface ExplorerRoute {
  readonly path: AuthPath;
  /** The members the body may hold, the api route's parameters. */
  readonly members: readonly string[];
}

/** §Data contracts §1's and §2's parameters, by handler. */
export const EXPLORER_ROUTES = {
  search: {
    path: "/v1/events",
    members: [
      "from",
      "to",
      "agent_id",
      "class_uid",
      "image",
      "parent_image",
      "ip",
      "port",
      "process_uid",
      "logon_type_id",
      "user_uid",
      "user_name",
      "user_domain",
      "limit",
      "cursor",
    ],
  },
  timeline: { path: "/v1/events/timeline", members: ["agent_id", "from", "to", "limit", "cursor"] },
} as const satisfies Record<string, ExplorerRoute>;

const FORBIDDEN: Answer = { status: 403, body: { error: "forbidden" } };
const BAD_REQUEST: Answer = { status: 400, body: { error: "bad_request" } };
const UNAVAILABLE: Answer = { status: 503, body: { error: "unavailable" } };
const UPSTREAM: Answer = { status: 502, body: { error: "upstream" } };

/** A member's value as the query string carries it: a string, or an integer; `class_uid` a list
 *  of them. */
function scalar(value: unknown): string | null {
  if (typeof value === "string") return value;
  if (typeof value === "number" && Number.isSafeInteger(value)) return String(value);
  return null;
}

/** `application/json` (any parameters), up to the limit, an object whose members the route
 *  takes, each a string or an integer, `class_uid` a list of them: as the api's query string,
 *  `class_uid` repeated. Null for any other body. */
async function readQuery(req: Request, route: ExplorerRoute): Promise<string | null> {
  const mediaType = (req.headers.get("content-type") ?? "").split(";")[0]?.trim().toLowerCase();
  if (mediaType !== "application/json") return null;
  let text: string | null;
  try {
    text = await boundedText(req, EXPLORER_BODY_LIMIT);
  } catch {
    // The client stopped sending its body.
    return null;
  }
  if (text === null) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return null;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return null;
  const query = new URLSearchParams();
  for (const [name, value] of Object.entries(parsed as Record<string, unknown>)) {
    if (!route.members.includes(name)) return null;
    const values = name === "class_uid" && Array.isArray(value) ? value : [value];
    for (const v of values) {
      const s = scalar(v);
      if (s === null) return null;
      query.append(name, s);
    }
  }
  return query.toString();
}

/**
 * An explorer handler (§Data contracts §8). In order: the same-origin check (`403`, before the
 * body or a cookie is read); the body (`400`); then the api's route with the body's members in
 * its query string, `Cookie: cgsess=<token>` alone when the browser holds a session, and the
 * request's `X-Forwarded-For`. The api's status and body are answered as they are, `no-store`;
 * an answer that is not a JSON object, `502`; no answer, `503`.
 */
export async function handleExplorer(
  req: Request,
  api: ExplorerApi,
  route: ExplorerRoute,
): Promise<Response> {
  if (!isSameOrigin(req)) return respond(FORBIDDEN);
  const query = await readQuery(req, route);
  if (query === null) return respond(BAD_REQUEST);

  const headers: Record<string, string> = { ...forwardedFor(req) };
  const { session } = browserCookies(req);
  if (session) headers.cookie = `${API_SESSION_COOKIE}=${session}`;

  let res: ExplorerApiResponse;
  try {
    res = await api.get(query === "" ? route.path : `${route.path}?${query}`, headers);
  } catch {
    return respond(UNAVAILABLE);
  }
  const body = res.body;
  if (typeof body !== "object" || body === null || Array.isArray(body)) return respond(UPSTREAM);
  return respond({ status: res.status, body: body as Record<string, unknown> });
}
