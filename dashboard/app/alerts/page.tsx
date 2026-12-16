import { AlertsTable } from "@/components/alerts-table";
import { AppShell, PageHeader } from "@/components/app-nav";
import { AutoRefresh } from "@/components/auto-refresh";
import { AlertsFilter } from "@/components/list-filters";
import { Pager } from "@/components/pager";
import { LiveMark } from "@/components/ui/live-mark";
import { getAlerts } from "@/lib/api/alerts";
import { listPath } from "@/lib/api/incidents";
import { UUID } from "@/lib/auth/mutations";
import { signedIn } from "@/lib/signed-in";
import { ALERT_STATUSES, SEVERITIES, canTriage, searchParam } from "@/lib/triage";
import { redirect } from "next/navigation";

export const dynamic = "force-dynamic";

type Params = {
  status?: string | string[];
  severity_id?: string | string[];
  agent_id?: string | string[];
  suppressed?: string | string[];
  cursor?: string | string[];
};

/** `/alerts` (SPEC-026 §Operational §9, phase 2): the org's alerts, every role's, with their
 *  status, severity, agent and suppression (SPEC-031) filters, their pages by the api's cursor, a refresh every 30
 *  seconds while it is open, and, for an admin or an analyst, each alert's status control.
 *  A filter the list does not know is not sent; a refusal of the api returns to the filters'
 *  first page when the page read was not the first, else to the unfiltered list. */
export default async function AlertsPage({ searchParams }: { searchParams: Promise<Params> }) {
  const raw = await searchParams;
  const given = {
    status: searchParam(raw.status),
    severity: searchParam(raw.severity_id),
    agent: searchParam(raw.agent_id),
    suppressed: searchParam(raw.suppressed),
  };
  const filters = {
    status: (ALERT_STATUSES as readonly string[]).includes(given.status ?? "")
      ? given.status
      : undefined,
    severity_id: SEVERITIES.some((s) => s.id === given.severity) ? given.severity : undefined,
    agent_id: given.agent !== undefined && UUID.test(given.agent) ? given.agent : undefined,
    // SPEC-031 §Operational §7: the suppressed alerts hidden by default, included, or alone.
    suppressed:
      given.suppressed === "include" || given.suppressed === "only" ? given.suppressed : undefined,
  };
  const cursor = searchParam(raw.cursor);
  const { user, client, cookieHeader } = await signedIn();
  const result = await getAlerts(client, cookieHeader, { ...filters, cursor });
  if (!result.ok) {
    if (result.reason === "bad_request") {
      // The unfiltered first page has nowhere further back to go: its refusal is an error.
      if (cursor === undefined && Object.values(filters).every((v) => v === undefined)) {
        throw new Error("read-API GET /v1/alerts: 400");
      }
      redirect(cursor === undefined ? "/alerts" : listPath("/alerts", filters));
    }
    redirect("/login");
  }

  return (
    <AppShell user={user} section="/alerts">
      <PageHeader kicker="Triage" title="Alerts" actions={<LiveMark />}>
        The org's alerts, the latest event first.
      </PageHeader>
      <AlertsFilter
        status={filters.status}
        severityId={filters.severity_id}
        agentId={filters.agent_id}
        suppressed={filters.suppressed}
      />
      <AlertsTable items={result.data.items} canTriage={canTriage(user.role)} />
      <Pager
        base="/alerts"
        filters={filters}
        cursor={cursor}
        nextCursor={result.data.next_cursor}
      />
      <AutoRefresh />
    </AppShell>
  );
}
