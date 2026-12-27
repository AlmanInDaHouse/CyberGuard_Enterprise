import type { AuthApi, AuthApiResponse, AuthPath } from "./api";
import { API_SESSION_COOKIE } from "./cookies";
import {
  type Answer,
  CLEAR_BOTH,
  apiError,
  boundedText,
  browserCookies,
  forwardedFor,
  isSameOrigin,
  respond,
} from "./handlers";

// SPEC-026 §Operational §9: each mutation of the dashboard is a route handler on its origin
// that calls the api server-side, as the login and the logout are (SPEC-009's second
// Amendment 2026-10-15): the same-origin check, a 16 KiB body, the CSRF cookie sent as
// `x-csrf-token`, `X-Forwarded-For` passed through and `Cache-Control: no-store`. The
// invitation's two handlers send neither the session nor the CSRF token. Nothing here logs
// a body, a credential or a token.

/** A mutation's body is read up to this many bytes. */
export const MUTATION_BODY_LIMIT = 16 * 1024;

export interface MutationRoute {
  /** The api's path; `id` is the route's `[id]`, already checked as a UUID. */
  readonly path: (id: string) => AuthPath;
  /** Whether the dashboard's route has an `[id]`. */
  readonly hasId: boolean;
  /** The body's fields, each a string unless `integers` names it, and no other; none for `{}`. */
  readonly fields: readonly string[];
  /** The fields among them that may also be `null`. */
  readonly nullable?: readonly string[];
  /** The fields among them that are integers, sent on as JSON numbers. */
  readonly integers?: readonly string[];
  /** The fields among them that may be absent. */
  readonly optional?: readonly string[];
  /** The fields among them that are booleans (SPEC-031: a rule's `enabled`). */
  readonly booleans?: readonly string[];
  /** The fields among them that are objects, each with any of the keys named, every value a
   *  string (SPEC-031: a suppression's `conditions`). */
  readonly objects?: Readonly<Record<string, readonly string[]>>;
  /** The fields among them that are lists of ids, each with the most it may hold: at least one,
   *  every one a UUID (SPEC-037: an order's `agent_ids`). */
  readonly idLists?: Readonly<Record<string, number>>;
  /** What the route's `[id]` is, a UUID unless it names another form (SPEC-031: a rule's id). */
  readonly idPattern?: RegExp;
  /** Whether the call carries the session and its CSRF token. */
  readonly session: boolean;
  /** The api's `200` ended every session of the user: both cookies are cleared. */
  readonly clearsCookies?: boolean;
}

/** The dashboard's mutation routes (SPEC-026 §Data contracts §3), by the handler's path
 *  under `app/api/`. */
export const MUTATIONS = {
  accountPassword: {
    path: () => "/v1/auth/password",
    hasId: false,
    fields: ["currentPassword", "newPassword", "totp_code"],
    session: true,
    clearsCookies: true,
  },
  // SPEC-037 §Operational §2: the acts on users that let someone order carry the admin's code; a
  // status does when it enables, which the api checks.
  createUser: {
    path: () => "/v1/users",
    hasId: false,
    fields: ["email", "role", "totp_code"],
    session: true,
  },
  userRole: {
    path: (id) => `/v1/users/${id}/role`,
    hasId: true,
    fields: ["role", "totp_code"],
    session: true,
  },
  userStatus: {
    path: (id) => `/v1/users/${id}/status`,
    hasId: true,
    fields: ["status", "totp_code"],
    optional: ["totp_code"],
    session: true,
  },
  userInvitation: {
    path: (id) => `/v1/users/${id}/invitation`,
    hasId: true,
    fields: ["totp_code"],
    session: true,
  },
  userInvitationWithdraw: {
    path: (id) => `/v1/users/${id}/invitation/withdraw`,
    hasId: true,
    fields: [],
    session: true,
  },
  userReset: {
    path: (id) => `/v1/users/${id}/reset`,
    hasId: true,
    fields: ["totp_code"],
    session: true,
  },
  invitationTotp: {
    path: () => "/v1/invitations/totp",
    hasId: false,
    fields: ["token"],
    session: false,
  },
  invitationComplete: {
    path: () => "/v1/invitations/complete",
    hasId: false,
    fields: ["token", "password", "totp_code"],
    session: false,
  },
  incidentStatus: {
    path: (id) => `/v1/incidents/${id}/status`,
    hasId: true,
    fields: ["status", "revision"],
    session: true,
  },
  incidentAssignee: {
    path: (id) => `/v1/incidents/${id}/assignee`,
    hasId: true,
    fields: ["user_id", "revision"],
    nullable: ["user_id"],
    session: true,
  },
  alertStatus: {
    path: (id) => `/v1/alerts/${id}/status`,
    hasId: true,
    fields: ["status", "revision"],
    session: true,
  },
  agentRevoke: {
    path: (id) => `/v1/agents/${id}/revoke`,
    hasId: true,
    fields: ["reason"],
    session: true,
  },
  // SPEC-036 Amendment 2026-12-25 §5: an admin's mark, `null` where the computer's kind decides.
  agentAlwaysOn: {
    path: (id) => `/v1/agents/${id}/always-on`,
    hasId: true,
    fields: ["always_on"],
    booleans: ["always_on"],
    nullable: ["always_on"],
    session: true,
  },
  tokenIssue: {
    path: () => "/v1/enrollment-tokens",
    hasId: false,
    fields: ["uses", "hours"],
    integers: ["uses", "hours"],
    optional: ["hours"],
    session: true,
  },
  tokenWithdraw: {
    path: (id) => `/v1/enrollment-tokens/${id}/withdraw`,
    hasId: true,
    fields: [],
    session: true,
  },
  // SPEC-031 §Operational §7: the detection controls' four handlers.
  suppressionCreate: {
    path: () => "/v1/suppressions",
    hasId: false,
    fields: ["rule_id", "conditions", "days", "reason"],
    integers: ["days"],
    objects: {
      conditions: ["agent_id", "image", "parent_image", "src_ip", "dst_ip", "user_name"],
    },
    session: true,
  },
  suppressionExpiry: {
    path: (id) => `/v1/suppressions/${id}/expiry`,
    hasId: true,
    fields: ["days"],
    integers: ["days"],
    session: true,
  },
  suppressionRevoke: {
    path: (id) => `/v1/suppressions/${id}/revoke`,
    hasId: true,
    fields: [],
    session: true,
  },
  ruleState: {
    path: (id) => `/v1/rules/${id}/state`,
    hasId: true,
    idPattern: /^rule[.][a-z0-9_]+$/,
    fields: ["enabled", "reason"],
    booleans: ["enabled"],
    session: true,
  },
  // SPEC-037 §Operational §10: the three orders, each with the reason and the user's fresh code.
  // The end of a process names its event, never a pid or a path.
  responseIsolate: {
    path: () => "/v1/response/isolate",
    hasId: false,
    fields: ["agent_ids", "reason", "totp_code"],
    idLists: { agent_ids: 100 },
    session: true,
  },
  responseRelease: {
    path: () => "/v1/response/release",
    hasId: false,
    fields: ["agent_ids", "reason", "totp_code"],
    idLists: { agent_ids: 100 },
    session: true,
  },
  responseKill: {
    path: () => "/v1/response/kill",
    hasId: false,
    fields: ["event_id", "reason", "totp_code"],
    session: true,
  },
  // SPEC-039 §Operational §6, §7 and §10: the triage's switch, which goes off with `on` alone; its
  // price; and the request for a copy of what was sent.
  aiSwitch: {
    path: () => "/v1/ai/triage/switch",
    hasId: false,
    fields: ["on", "address", "model", "data_version", "form_version", "time_zone", "totp_code"],
    booleans: ["on"],
    integers: ["data_version", "form_version"],
    optional: ["address", "model", "data_version", "form_version", "time_zone", "totp_code"],
    session: true,
  },
  aiPrice: {
    path: () => "/v1/ai/triage/price",
    hasId: false,
    fields: ["input_per_million", "output_per_million", "currency", "notice_amount"],
    nullable: ["notice_amount"],
    session: true,
  },
  aiCopy: {
    path: () => "/v1/ai/copies",
    hasId: false,
    fields: ["agent_id", "event_id"],
    session: true,
  },
} as const satisfies Record<string, MutationRoute>;

/** An `[id]` as the api writes ids. Any other text, a `/` among them, reaches no api path. */
export const UUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

/** An object whose keys are among `keys`, every value a string, or null. */
function stringRecord(value: unknown, keys: readonly string[]): Record<string, string> | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  const out: Record<string, string> = {};
  for (const [key, v] of Object.entries(value)) {
    if (!keys.includes(key) || typeof v !== "string") return null;
    out[key] = v;
  }
  return out;
}

/** A list of 1 to `max` ids, each a UUID, or null. */
function idList(value: unknown, max: number): string[] | null {
  if (!Array.isArray(value) || value.length === 0 || value.length > max) return null;
  return value.every((v): v is string => typeof v === "string" && UUID.test(v)) ? value : null;
}

const FORBIDDEN: Answer = { status: 403, body: { error: "forbidden" } };
const UNAUTHORIZED: Answer = { status: 401, body: { error: "unauthorized" } };
const NOT_FOUND: Answer = { status: 404, body: { error: "not_found" } };
const BAD_REQUEST: Answer = { status: 400, body: { error: "bad_request" } };
const UNAVAILABLE: Answer = { status: 503, body: { error: "unavailable" } };
const UPSTREAM: Answer = { status: 502, body: { error: "upstream" } };

/** The api's refusals, passed on with its `error` code alone. */
const PASSED_THROUGH: Record<number, string> = {
  400: "bad_request",
  401: "unauthorized",
  403: "forbidden",
  404: "not_found",
  409: "conflict",
  429: "rate_limited",
  503: "unavailable",
};

/** `application/json` (any parameters), up to the limit, an object with exactly the route's
 *  fields, those it names optional aside, each a string, an integer where the route names one,
 *  or `null` where the route admits it. The body sent on holds those fields alone, in the
 *  route's order. */
async function readBody(req: Request, route: MutationRoute): Promise<string | null> {
  const {
    fields,
    nullable = [],
    integers = [],
    optional = [],
    booleans = [],
    objects = {},
    idLists = {},
  } = route;
  const mediaType = (req.headers.get("content-type") ?? "").split(";")[0]?.trim().toLowerCase();
  if (mediaType !== "application/json") return null;
  let text: string | null;
  try {
    text = await boundedText(req, MUTATION_BODY_LIMIT);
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
  const record = parsed as Record<string, unknown>;
  if (Object.keys(record).some((key) => !fields.includes(key))) return null;
  const out: Record<string, string | number | boolean | null | string[] | Record<string, string>> =
    {};
  for (const field of fields) {
    if (!Object.hasOwn(record, field)) {
      if (optional.includes(field)) continue;
      return null;
    }
    const value = record[field];
    const keys = Object.hasOwn(objects, field) ? objects[field] : undefined;
    if (keys !== undefined) {
      const object = stringRecord(value, keys);
      if (object === null) return null;
      out[field] = object;
      continue;
    }
    const most = Object.hasOwn(idLists, field) ? idLists[field] : undefined;
    if (most !== undefined) {
      const list = idList(value, most);
      if (list === null) return null;
      out[field] = list;
      continue;
    }
    const none = value === null && nullable.includes(field);
    if (integers.includes(field)) {
      if (typeof value !== "number" || !Number.isSafeInteger(value)) return null;
    } else if (booleans.includes(field)) {
      if (typeof value !== "boolean" && !none) return null;
    } else if (typeof value !== "string" && !none) {
      return null;
    }
    out[field] = value as string | number | boolean | null;
  }
  return JSON.stringify(out);
}

/**
 * A mutation's handler (SPEC-026 §Operational §9). In order: the same-origin check (`403`,
 * before the body or a cookie is read); for a route with a session, the session and CSRF
 * cookies (`401` without both); the `[id]` (`404` unless a UUID); the body (`400`). Then the
 * api's route, with `Cookie: cgsess=<token>` and `x-csrf-token` for a route with a session,
 * neither for the invitation's, and the request's `X-Forwarded-For`. Its `200`, `201` and `202`
 * are answered with its body, its `204` with none, its refusals with their status and `error`
 * code; any other answer, or one of the first three that is not JSON, `502`; no answer, `503`.
 */
export async function handleMutation(
  req: Request,
  api: AuthApi,
  route: MutationRoute,
  id?: string,
): Promise<Response> {
  if (!isSameOrigin(req)) return respond(FORBIDDEN);

  const headers: Record<string, string> = {
    "content-type": "application/json",
    ...forwardedFor(req),
  };
  if (route.session) {
    const { session, csrf } = browserCookies(req);
    if (!session || !csrf) return respond(UNAUTHORIZED);
    headers.cookie = `${API_SESSION_COOKIE}=${session}`;
    headers["x-csrf-token"] = csrf;
  }

  let path: AuthPath;
  if (route.hasId) {
    if (id === undefined || !(route.idPattern ?? UUID).test(id)) return respond(NOT_FOUND);
    path = route.path(id);
  } else {
    path = route.path("");
  }

  const body = await readBody(req, route);
  if (body === null) return respond(BAD_REQUEST);

  let res: AuthApiResponse;
  try {
    res = await api.post(path, headers, body);
  } catch {
    return respond(UNAVAILABLE);
  }

  if (res.status === 204) {
    return new Response(null, { status: 204, headers: { "cache-control": "no-store" } });
  }
  if (res.status === 200 || res.status === 201 || res.status === 202) {
    const answered = res.body;
    if (typeof answered !== "object" || answered === null || Array.isArray(answered)) {
      return respond(UPSTREAM);
    }
    const cookies = route.clearsCookies && res.status === 200 ? CLEAR_BOTH : [];
    return respond({ status: res.status, body: answered as Record<string, unknown>, cookies });
  }
  const fallback = PASSED_THROUGH[res.status];
  if (fallback !== undefined) {
    return respond({ status: res.status, body: { error: apiError(res, fallback) } });
  }
  return respond(UPSTREAM);
}
