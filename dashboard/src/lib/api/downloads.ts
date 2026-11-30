import { AUTH_CALL_BOUND_MS, type AuthPath } from "../auth/api";
import { API_SESSION_COOKIE } from "../auth/cookies";
import { type Answer, browserCookies, forwardedFor, respond } from "../auth/handlers";
import { UUID } from "../auth/mutations";

// SPEC-026 §Operational §9, phase 2: an incident's forensic export and report are downloaded
// through route handlers on the dashboard's origin that stream the api's answer to the browser,
// the browser reaching the dashboard alone (ADR-0022 §2). They are reads that record a source
// address, so they forward `X-Forwarded-For` as the login does (SPEC-009's second Amendment
// 2026-10-15, item 5), with the session cookie alone (item 6): the api's reads take no CSRF
// token. Nothing here logs a body or a token.

/** The api's answer to a download, read as its head arrives. Production uses `httpDownloadApi`;
 *  the tests pass an adapter over services/api's `app.inject`, or stub `fetch`. */
export interface DownloadApi {
  /** Resolves with the api's answer, its body still streaming; rejects when the api does not
   *  answer: a connection refused or reset, or no head within the bound. */
  get(path: AuthPath, headers: Record<string, string>): Promise<Response>;
}

/** The bound covers the wait for the answer's head, as each call of the login's is bounded
 *  (item 1); the body then streams for as long as the browser reads it. */
export function httpDownloadApi(
  baseUrl: string,
  boundMs: number = AUTH_CALL_BOUND_MS,
): DownloadApi {
  return {
    async get(path, headers) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), boundMs);
      try {
        return await fetch(new URL(path, baseUrl), {
          headers,
          cache: "no-store",
          redirect: "manual",
          signal: controller.signal,
        });
      } finally {
        clearTimeout(timer);
      }
    },
  };
}

export interface Download {
  /** The api's path; `id` is the route's `[id]`, already checked as a UUID. */
  readonly path: (id: string) => AuthPath;
  /** The file name the browser saves the document under. */
  readonly filename: (id: string) => string;
}

export const DOWNLOADS = {
  forensicExport: {
    path: (id) => `/v1/incidents/${id}/forensic-export`,
    filename: (id) => `incident-${id}-forensic-export.json`,
  },
  report: {
    path: (id) => `/v1/incidents/${id}/report`,
    filename: (id) => `incident-${id}-report.pdf`,
  },
} as const satisfies Record<string, Download>;

const UNAUTHORIZED: Answer = { status: 401, body: { error: "unauthorized" } };
const NOT_FOUND: Answer = { status: 404, body: { error: "not_found" } };
const UNAVAILABLE: Answer = { status: 503, body: { error: "unavailable" } };
const UPSTREAM: Answer = { status: 502, body: { error: "upstream" } };

/** The api's refusals, passed on by their status. */
const PASSED_THROUGH: Record<number, string> = {
  400: "bad_request",
  401: "unauthorized",
  403: "forbidden",
  404: "not_found",
  503: "unavailable",
};

/**
 * A download's handler. In order: the session cookie (`401` without one); the `[id]` (`404`
 * unless a UUID); then the api's route, with `Cookie: cgsess=<token>` and the request's
 * `X-Forwarded-For`. Its `200` is streamed on as an attachment with its `Content-Type`; its
 * refusals are answered with their status and code, and its body is not read; any other
 * answer, `502`; no answer, `503`. Every answer is `no-store`.
 */
export async function handleDownload(
  req: Request,
  api: DownloadApi,
  download: Download,
  id: string,
): Promise<Response> {
  const { session } = browserCookies(req);
  if (!session) return respond(UNAUTHORIZED);
  if (!UUID.test(id)) return respond(NOT_FOUND);
  const incident = id.toLowerCase();

  let res: Response;
  try {
    res = await api.get(download.path(incident), {
      cookie: `${API_SESSION_COOKIE}=${session}`,
      ...forwardedFor(req),
    });
  } catch {
    return respond(UNAVAILABLE);
  }

  if (res.status === 200 && res.body !== null) {
    return new Response(res.body, {
      status: 200,
      headers: {
        "content-type": res.headers.get("content-type") ?? "application/octet-stream",
        "content-disposition": `attachment; filename="${download.filename(incident)}"`,
        "cache-control": "no-store",
      },
    });
  }
  await res.body?.cancel().catch(() => undefined);
  const code = PASSED_THROUGH[res.status];
  return respond(code === undefined ? UPSTREAM : { status: res.status, body: { error: code } });
}
