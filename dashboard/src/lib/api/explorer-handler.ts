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
  /** The body as the api sent it. */
  text: string;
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
      return { status: res.status, text: await res.text() };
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
const NULL_BODY = new Set([204, 205, 304]);

/** A member's value as the query string carries it: a string, or an integer; `class_uid` a list
 *  of them. */
function scalar(value: unknown): string | null {
  if (typeof value === "string") return value;
  if (typeof value === "number" && Number.isSafeInteger(value)) return String(value);
  return null;
}

/** A body up to the limit that is a JSON object whose members the route takes, each a string or
 *  an integer, `class_uid` an array of them: as the api's query string, `class_uid` repeated.
 *  Null for any other body. The body is refused by what it holds, whatever its media type says
 *  (§8). */
async function readQuery(req: Request, route: ExplorerRoute): Promise<string | null> {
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
    const list = name === "class_uid";
    if (list !== Array.isArray(value)) return null;
    const values: unknown[] = list ? (value as unknown[]) : [value];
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
 * request's `X-Forwarded-For`. The api's status and body are answered as they are, `no-store`,
 * a body that is not a JSON object as text, so that nothing the api sends is served as a page;
 * no answer, `503`.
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
  const body = jsonObject(res.text);
  if (body !== null) return respond({ status: res.status, body });
  // A status that carries no body (204, 205, 304) is answered without one.
  return new Response(NULL_BODY.has(res.status) ? null : res.text, {
    status: res.status,
    headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
  });
}

/** `text` as a JSON object, or null when it is not one. */
function jsonObject(text: string): Record<string, unknown> | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return null;
  }
  return typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)
    ? (parsed as Record<string, unknown>)
    : null;
}
