import { AppShell } from "@/components/app-nav";
import { IncidentDetailView } from "@/components/incident-detail";
import {
  getIncidentDetail,
  getIncidentEvents,
  getIncidentPlaybookExecutions,
} from "@/lib/api/incidents";
import type { ReadResult } from "@/lib/api/result";
import { getAssignableUsers } from "@/lib/api/users";
import { signedIn } from "@/lib/signed-in";
import { canTriage } from "@/lib/triage";
import { ArrowLeft } from "lucide-react";
import { notFound, redirect } from "next/navigation";

export const dynamic = "force-dynamic";

/** A part of the page: its data, or `null` when the api could not answer it. A 401 sends the
 *  page to the login and a 404, the incident gone between the reads, to the not-found page. */
function part<T>(result: ReadResult<T>): T | null {
  if (result.ok) return result.data;
  if (result.reason === "unauthenticated") redirect("/login");
  if (result.reason === "not_found") notFound();
  return null;
}

/** Incident detail — the teachable view (SPEC-009 §Operational §3), with SPEC-026 §Operational
 *  §9's second phase: its assignee, its events and its playbook records for every role, and,
 *  for an admin or an analyst, the triage controls with the assignee's picker and the
 *  downloads. Server-side: the session's user first, for the navigation and the controls, then
 *  the incident, then its parts, each read with `cgsess` and no other cookie (SPEC-009's second
 *  Amendment 2026-10-15, item 6); an unauthenticated result redirects to login, a not-found
 *  (incident absent / outside the session's org) renders the 404. */
export default async function IncidentDetailPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const { user, client, cookieHeader } = await signedIn();
  const result = await getIncidentDetail(client, cookieHeader, id);
  if (!result.ok) {
    if (result.reason === "unauthenticated") redirect("/login");
    notFound();
  }

  const triager = canTriage(user.role);
  const [events, executions, assignable] = await Promise.all([
    getIncidentEvents(client, cookieHeader, id),
    getIncidentPlaybookExecutions(client, cookieHeader, id),
    triager ? getAssignableUsers(client, cookieHeader) : undefined,
  ]);

  return (
    <AppShell user={user} section="/incidents">
      <a
        href="/incidents"
        className="cg-link inline-flex w-fit items-center gap-1.5 text-[12.5px] text-ink-muted"
      >
        <ArrowLeft aria-hidden="true" className="size-3.5" />
        Incidents
      </a>
      <IncidentDetailView
        incident={result.data}
        canTriage={triager}
        events={part(events)}
        executions={part(executions)}
        assignable={assignable === undefined ? undefined : part(assignable)}
      />
    </AppShell>
  );
}
