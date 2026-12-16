import { AUTH_CALL_BOUND_MS, type AuthPath } from "../auth/api";
import { API_SESSION_COOKIE } from "../auth/cookies";
import { type Answer, browserCookies, forwardedFor, respond } from "../auth/handlers";
import { UUID } from "../auth/mutations";
import { isCalendarDate } from "./overview";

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

/** A period report's file name (SPEC-033 §Data contracts §7). */
export function periodReportFilename(from: string, to: string): string {
  return `cyberguard-period-report-${from}-to-${to}.pdf`;
}

const BAD_REQUEST: Answer = { status: 400, body: { error: "bad_request" } };

/** The period report's refusals the handler passes on (SPEC-033 §Operational §4). */
const REPORT_PASSED_THROUGH: Record<number, string> = {
  400: "bad_request",
  401: "unauthorized",
  503: "unavailable",
};

/** A date parameter given once, a calendar date `YYYY-MM-DD`, or null. */
function dateParam(url: URL, name: string): string | null {
  const values = url.searchParams.getAll(name);
  const value = values.length === 1 ? values[0] : undefined;
  return value !== undefined && isCalendarDate(value) ? value : null;
}

/**
 * `GET /api/reports/period?from=&to=` (SPEC-033 §Operational §4), the period report's download.
 * In order: the session cookie (`401` without one); the two dates, each given once and a
 * calendar date (`400` otherwise, without calling the api); then the api's `GET
 * /v1/reports/period` with the two dates alone, `Cookie: cgsess=<token>` and the request's
 * `X-Forwarded-For`, as the forensic downloads call it. Its `200` is streamed on as an
 * attachment under the report's file name; its `400`, `401` and `503` are answered with their
 * status and code, and its body is not read; any other answer, `502`; no answer, `503`. Every
 * answer is `no-store`.
 */
export async function handlePeriodReport(req: Request, api: DownloadApi): Promise<Response> {
  const { session } = browserCookies(req);
  if (!session) return respond(UNAUTHORIZED);
  const url = new URL(req.url);
  const from = dateParam(url, "from");
  const to = dateParam(url, "to");
  if (from === null || to === null) return respond(BAD_REQUEST);

  let res: Response;
  try {
    res = await api.get(`/v1/reports/period?from=${from}&to=${to}`, {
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
        "content-type": res.headers.get("content-type") ?? "application/pdf",
        "content-disposition": `attachment; filename="${periodReportFilename(from, to)}"`,
        "cache-control": "no-store",
      },
    });
  }
  await res.body?.cancel().catch(() => undefined);
  const code = REPORT_PASSED_THROUGH[res.status];
  return respond(code === undefined ? UPSTREAM : { status: res.status, body: { error: code } });
}
