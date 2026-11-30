import { AppShell, PageHeader } from "@/components/app-nav";
import { AutoRefresh } from "@/components/auto-refresh";
import { IncidentsTable } from "@/components/incidents-table";
import { IncidentsFilter } from "@/components/list-filters";
import { Pager } from "@/components/pager";
import { LiveMark } from "@/components/ui/live-mark";
import { getIncidents, listPath } from "@/lib/api/incidents";
import { signedIn } from "@/lib/signed-in";
import { INCIDENT_STATUSES, searchParam } from "@/lib/triage";
import { redirect } from "next/navigation";

// Reading the session cookie + the read-API makes this request-time dynamic; never
// statically prerendered (so `next build` compiles without executing the read).
export const dynamic = "force-dynamic";

/** Incidents list (SPEC-009 §Operational §3; SPEC-026 §Operational §9, phase 2): its status
 *  filter, its pages by the api's cursor, and a refresh every 30 seconds while it is open.
 *  Server-side: the session's user first, for the navigation, then the list, each read with
 *  `cgsess` and no other cookie (SPEC-009's second Amendment 2026-10-15, item 6); an
 *  unauthenticated result redirects to login, and a cursor the api refuses to the filter's
 *  first page. A status the list does not know is not sent. */
export default async function IncidentsPage({
  searchParams,
}: {
  searchParams: Promise<{ status?: string | string[]; cursor?: string | string[] }>;
}) {
  const raw = await searchParams;
  const given = searchParam(raw.status);
  const status = (INCIDENT_STATUSES as readonly string[]).includes(given ?? "") ? given : undefined;
  const cursor = searchParam(raw.cursor);
  const { user, client, cookieHeader } = await signedIn();
  const result = await getIncidents(client, cookieHeader, { status, cursor });
  if (!result.ok) {
    if (result.reason === "bad_request") {
      // The unfiltered first page has nowhere further back to go: its refusal is an error.
      if (cursor === undefined && status === undefined) {
        throw new Error("read-API GET /v1/incidents: 400");
      }
      redirect(cursor === undefined ? "/incidents" : listPath("/incidents", { status }));
    }
    redirect("/login");
  }

  return (
    <AppShell user={user} section="/incidents">
      <PageHeader kicker="Triage" title="Incidents" actions={<LiveMark />}>
        The org's grouped alerts, the most recently updated first.
      </PageHeader>
      <IncidentsFilter status={status} />
      <IncidentsTable items={result.data.items} />
      <Pager
        base="/incidents"
        filters={{ status }}
        cursor={cursor}
        nextCursor={result.data.next_cursor}
      />
      <AutoRefresh />
    </AppShell>
  );
}
