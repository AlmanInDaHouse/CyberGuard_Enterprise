import { AppShell } from "@/components/app-nav";
import { IncidentDetailView } from "@/components/incident-detail";
import { type IncidentTab, IncidentTabs, IncidentTimeline } from "@/components/incident-timeline";
import { getAgentTimeline, incidentWindow } from "@/lib/api/events";
import {
  getIncidentDetail,
  getIncidentEvents,
  getIncidentPlaybookExecutions,
} from "@/lib/api/incidents";
import type { ReadResult } from "@/lib/api/result";
import type { IncidentDetail } from "@/lib/api/types";
import { getAssignableUsers } from "@/lib/api/users";
import { signedIn } from "@/lib/signed-in";
import { canTriage, searchParam } from "@/lib/triage";
import { ArrowLeft } from "lucide-react";
import { headers } from "next/headers";
import { notFound, redirect } from "next/navigation";

export const dynamic = "force-dynamic";

type Params = Record<string, string | string[] | undefined>;

/** A cursor as the api writes one, base64url; any other text is not sent. */
const CURSOR = /^[A-Za-z0-9_-]{1,1024}$/;

/** A part of the page: its data, or `null` when the api could not answer it. A 401 sends the
 *  page to the login and a 404, the incident gone between the reads, to the not-found page. */
function part<T>(result: ReadResult<T>): T | null {
  if (result.ok) return result.data;
  if (result.reason === "unauthenticated") redirect("/login");
  if (result.reason === "not_found") notFound();
  return null;
}

/** The page's request's `X-Forwarded-For`, passed on as received; none when it carries none. */
async function forwardedFor(): Promise<Record<string, string>> {
  const xff = (await headers()).get("x-forwarded-for");
  return xff === null ? {} : { "x-forwarded-for": xff };
}

/** Incident detail — the teachable view (SPEC-009 §Operational §3), with SPEC-026 §Operational
 *  §9's second phase: its assignee, its events and its playbook records for every role, and,
 *  for an admin or an analyst, the triage controls with the assignee's picker and the
 *  downloads. Server-side: the session's user first, for the navigation and the controls, then
 *  the incident, then its parts, each read with `cgsess` and no other cookie (SPEC-009's second
 *  Amendment 2026-10-15, item 6); an unauthenticated result redirects to login, a not-found
 *  (incident absent / outside the session's org) renders the 404. Two tabs (SPEC-032
 *  §Operational §6), by the address: *Overview*, the default, that view; *Timeline*, the
 *  incident's agent's events around its alerts, read only when the tab is open. */
export default async function IncidentDetailPage({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams?: Promise<Params>;
}) {
  const { id } = await params;
  const raw = searchParams === undefined ? {} : await searchParams;
  const tab: IncidentTab = searchParam(raw.tab) === "timeline" ? "timeline" : "overview";
  const { user, client, cookieHeader } = await signedIn();
  const result = await getIncidentDetail(client, cookieHeader, id);
  if (!result.ok) {
    if (result.reason === "unauthenticated") redirect("/login");
    notFound();
  }
  const incident = result.data;

  const back = (
    <a
      href="/incidents"
      className="cg-link inline-flex w-fit items-center gap-1.5 text-[12.5px] text-ink-muted"
    >
      <ArrowLeft aria-hidden="true" className="size-3.5" />
      Incidents
    </a>
  );

  if (tab === "timeline") {
    return (
      <AppShell user={user} section="/incidents">
        {back}
        <header className="flex flex-col gap-1">
          <span className="cg-eyebrow">Incident</span>
          <h1 className="text-[22px] font-bold leading-tight">{incident.title}</h1>
          <span translate="no" className="cg-data text-[12px] text-ink-faint">
            {incident.incident_id}
          </span>
        </header>
        <IncidentTabs incidentId={incident.incident_id} tab="timeline" />
        {await timelineTab(incident, client, cookieHeader, searchParam(raw.cursor))}
      </AppShell>
    );
  }

  const triager = canTriage(user.role);
  const [events, executions, assignable] = await Promise.all([
    getIncidentEvents(client, cookieHeader, id),
    getIncidentPlaybookExecutions(client, cookieHeader, id),
    triager ? getAssignableUsers(client, cookieHeader) : undefined,
  ]);

  return (
    <AppShell user={user} section="/incidents">
      {back}
      <IncidentTabs incidentId={incident.incident_id} tab="overview" />
      <IncidentDetailView
        incident={incident}
        canTriage={triager}
        events={part(events)}
        executions={part(executions)}
        assignable={assignable === undefined ? undefined : part(assignable)}
      />
    </AppShell>
  );
}

/** The Timeline tab's reads: the incident's events (SPEC-010), to mark them, and its agent's
 *  timeline over its alerts' window, with the session alone and the request's `X-Forwarded-For`
 *  (§Operational §6). A 401 from either sends the page to the login. */
async function timelineTab(
  incident: IncidentDetail,
  client: Awaited<ReturnType<typeof signedIn>>["client"],
  cookieHeader: string | undefined,
  cursor: string | undefined,
) {
  const window = incidentWindow(incident.alerts.map((a) => a.event_time));
  const forwarded = await forwardedFor();
  const [events, read] = await Promise.all([
    getIncidentEvents(client, cookieHeader, incident.incident_id),
    window === null
      ? null
      : getAgentTimeline(client, cookieHeader, forwarded, {
          agent_id: incident.agent_id,
          ...window,
          ...(cursor !== undefined && CURSOR.test(cursor) ? { cursor } : {}),
        }),
  ]);
  if (read !== null && !read.ok && read.status === 401) redirect("/login");
  const cited = part(events);
  return (
    <IncidentTimeline
      incidentId={incident.incident_id}
      agentId={incident.agent_id}
      window={window}
      read={read}
      evidence={new Set(cited?.events.map((e) => e.event_id) ?? [])}
    />
  );
}
