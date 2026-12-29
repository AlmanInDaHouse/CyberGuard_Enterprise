import { AppShell } from "@/components/app-nav";
import { IncidentDetailView, hostsOf, isSilenceIncident } from "@/components/incident-detail";
import { type IncidentTab, IncidentTabs, IncidentTimeline } from "@/components/incident-timeline";
import { IncidentHost } from "@/components/response-state";
import { canReadAgents, getAgent } from "@/lib/api/agents";
import { canReadAi } from "@/lib/api/ai";
import { canReadLines } from "@/lib/api/command-lines";
import { getAgentTimeline, incidentWindow } from "@/lib/api/events";
import {
  getIncidentDetail,
  getIncidentEvents,
  getIncidentPlaybookExecutions,
  getIncidentSilences,
} from "@/lib/api/incidents";
import { canOrder, knownHost } from "@/lib/api/response";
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

/** What the page shows of the incident's agents, `null` when the api could not answer it: the agents
 *  are another's part, so a refusal or an agent that is gone does not take the incident away. */
function agentsPart<T>(result: ReadResult<T>): T | null {
  if (!result.ok && result.reason === "unauthenticated") redirect("/login");
  return result.ok ? result.data : null;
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
 *  incident's agent's events around its alerts, read only when the tab is open. For an admin or an
 *  analyst both show the incident's host, its state and the link to its page (SPEC-037 §Operational
 *  §10), and the *Overview* tab of an incident that a silence raised its agents, one or a group
 *  (SPEC-036 Amendment 2026-12-25 §5); a viewer, who does not read the agents, makes no request for
 *  either. */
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

  const readsHost = canReadAgents(user.role);
  const readAt = new Date().toISOString();

  if (tab === "timeline") {
    const [host, timeline] = await Promise.all([
      readsHost ? getAgent(client, cookieHeader, incident.agent_id) : undefined,
      timelineTab(incident, client, cookieHeader, searchParam(raw.cursor)),
    ]);
    const agent = host === undefined ? undefined : agentsPart(host);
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
        {agent !== undefined && (
          <IncidentHost agentId={incident.agent_id} agent={agent} of={hostsOf(incident)} />
        )}
        <IncidentTimeline
          {...timeline}
          canOrder={canOrder(user.role)}
          canCopy={canReadAi(user.role)}
          canReadLines={canReadLines(user.role)}
          host={knownHost(agent, readAt)}
        />
      </AppShell>
    );
  }

  const triager = canTriage(user.role);
  const [events, executions, assignable, host, silences] = await Promise.all([
    getIncidentEvents(client, cookieHeader, id),
    getIncidentPlaybookExecutions(client, cookieHeader, id),
    triager ? getAssignableUsers(client, cookieHeader) : undefined,
    readsHost ? getAgent(client, cookieHeader, incident.agent_id) : undefined,
    readsHost && isSilenceIncident(incident)
      ? getIncidentSilences(client, cookieHeader, id)
      : undefined,
  ]);
  const agent = host === undefined ? undefined : agentsPart(host);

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
        canOrder={canOrder(user.role)}
        canCopy={canReadAi(user.role)}
        canReadLines={canReadLines(user.role)}
        host={agent}
        eventsHost={knownHost(agent, readAt)}
        silences={silences === undefined ? undefined : agentsPart(silences)}
      />
    </AppShell>
  );
}

/** The Timeline tab's reads: the incident's events (SPEC-010), to mark them, and its agent's
 *  timeline over its alerts' window, with the session alone and the request's `X-Forwarded-For`
 *  (§Operational §6); what the tab shows of them. A 401 from either sends the page to the login. */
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
  return {
    incidentId: incident.incident_id,
    agentId: incident.agent_id,
    window,
    read,
    evidence: new Set(cited?.events.map((e) => e.event_id) ?? []),
  };
}
