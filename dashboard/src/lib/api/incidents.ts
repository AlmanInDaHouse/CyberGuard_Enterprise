import type { ApiClient } from "./client";
import type { ReadResult } from "./result";
import type { IncidentSilences } from "./silence";
import type {
  EventTimeline,
  IncidentDetail,
  IncidentListItem,
  Page,
  PlaybookExecutions,
} from "./types";

// SPEC-009 §Operational §3 — the dashboard's server-side data-access layer.
//
// Consumes the REAL read-API (services/api) — over HTTP in production (forwarding
// the server-side `cgsess` cookie), and in-process via app.inject under test
// (dash_ac_001). The auth→read mapping is pure code: a 200 carries the data; a 401
// (no/invalid/revoked session) becomes `unauthenticated` (the RSC redirects to
// /login); a 404 on a detail read becomes `not_found` (the RSC calls notFound()).
// No client-trusted role/org — the read-API derives both from the session
// (SPEC-009 §Operational §2); this layer only forwards the cookie.

/** A list's query: the parameters given, in their order, none when empty. */
export function listPath(base: string, query: Record<string, string | undefined>): string {
  const params = new URLSearchParams();
  for (const [name, value] of Object.entries(query)) {
    if (value !== undefined && value !== "") params.set(name, value);
  }
  const search = params.toString();
  return search === "" ? base : `${base}?${search}`;
}

/** `GET /v1/incidents`: a page of the org's incidents, of one status when `status` is given,
 *  after `cursor`, the api's opaque text (SPEC-026 §Operational §9, phase 2). A 400 is a
 *  cursor the api did not issue. */
export async function getIncidents(
  client: ApiClient,
  cookieHeader: string | undefined,
  query: { status?: string; cursor?: string } = {},
): Promise<ReadResult<Page<IncidentListItem>>> {
  const res = await client.get(
    listPath("/v1/incidents", { status: query.status, cursor: query.cursor }),
    cookieHeader,
  );
  if (res.status === 401) return { ok: false, reason: "unauthenticated" };
  if (res.status === 400) return { ok: false, reason: "bad_request" };
  if (res.status !== 200) throw new Error(`read-API GET /v1/incidents: ${res.status}`);
  return { ok: true, data: res.body as Page<IncidentListItem> };
}

export async function getIncidentDetail(
  client: ApiClient,
  cookieHeader: string | undefined,
  id: string,
): Promise<ReadResult<IncidentDetail>> {
  const res = await client.get(`/v1/incidents/${encodeURIComponent(id)}`, cookieHeader);
  if (res.status === 401) return { ok: false, reason: "unauthenticated" };
  if (res.status === 404) return { ok: false, reason: "not_found" };
  if (res.status !== 200) throw new Error(`read-API GET /v1/incidents/:id: ${res.status}`);
  return { ok: true, data: res.body as IncidentDetail };
}

/** A read of a part of the incident's page: a 401 and a 404 are the page's, any other answer
 *  is that part's `unavailable`. */
async function incidentPart<T>(
  client: ApiClient,
  cookieHeader: string | undefined,
  path: string,
): Promise<ReadResult<T>> {
  const res = await client.get(path, cookieHeader);
  if (res.status === 401) return { ok: false, reason: "unauthenticated" };
  if (res.status === 404) return { ok: false, reason: "not_found" };
  if (res.status !== 200) return { ok: false, reason: "unavailable" };
  return { ok: true, data: res.body as T };
}

/** `GET /v1/incidents/:id/events` (SPEC-010), answered whole. */
export function getIncidentEvents(
  client: ApiClient,
  cookieHeader: string | undefined,
  id: string,
): Promise<ReadResult<EventTimeline>> {
  return incidentPart(client, cookieHeader, `/v1/incidents/${encodeURIComponent(id)}/events`);
}

/** `GET /v1/incidents/:id/playbook-executions` (SPEC-022), answered whole. */
export function getIncidentPlaybookExecutions(
  client: ApiClient,
  cookieHeader: string | undefined,
  id: string,
): Promise<ReadResult<PlaybookExecutions>> {
  return incidentPart(
    client,
    cookieHeader,
    `/v1/incidents/${encodeURIComponent(id)}/playbook-executions`,
  );
}

/** `GET /v1/incidents/:id/silences` (SPEC-036 Amendment 2026-12-25 §5), an admin's and an
 *  analyst's: the agents of a silence's incident. */
export function getIncidentSilences(
  client: ApiClient,
  cookieHeader: string | undefined,
  id: string,
): Promise<ReadResult<IncidentSilences>> {
  return incidentPart(client, cookieHeader, `/v1/incidents/${encodeURIComponent(id)}/silences`);
}
