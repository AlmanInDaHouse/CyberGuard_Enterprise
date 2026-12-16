import type { ApiClient } from "./client";
import { listPath } from "./incidents";
import type { ReadResult } from "./result";
import type { AlertListItem, Page } from "./types";

/** The alerts list's filters (SPEC-009 §Operational §1), each as the api reads it. */
export interface AlertsQuery {
  status?: string;
  severity_id?: string;
  agent_id?: string;
  /** SPEC-031: `include` or `only`; absent, the api leaves the suppressed alerts out. */
  suppressed?: string;
  cursor?: string;
}

/** `GET /v1/alerts`: a page of the org's alerts by the filters given, after `cursor`, the api's
 *  opaque text (SPEC-026 §Operational §9, phase 2). A 400 is a filter or a cursor the api
 *  refused. */
export async function getAlerts(
  client: ApiClient,
  cookieHeader: string | undefined,
  query: AlertsQuery = {},
): Promise<ReadResult<Page<AlertListItem>>> {
  const res = await client.get(
    listPath("/v1/alerts", {
      status: query.status,
      severity_id: query.severity_id,
      agent_id: query.agent_id,
      suppressed: query.suppressed,
      cursor: query.cursor,
    }),
    cookieHeader,
  );
  if (res.status === 401) return { ok: false, reason: "unauthenticated" };
  if (res.status === 400) return { ok: false, reason: "bad_request" };
  if (res.status !== 200) throw new Error(`read-API GET /v1/alerts: ${res.status}`);
  return { ok: true, data: res.body as Page<AlertListItem> };
}
