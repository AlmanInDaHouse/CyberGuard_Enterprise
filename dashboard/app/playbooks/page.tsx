import { AppShell, PageHeader } from "@/components/app-nav";
import { Pager } from "@/components/pager";
import { ExecutionsFilter, ExecutionsList } from "@/components/playbook-executions";
import { listPath } from "@/lib/api/incidents";
import { executionsFilters, getPlaybookExecutions } from "@/lib/api/overview";
import { signedIn } from "@/lib/signed-in";
import { searchParam } from "@/lib/triage";
import { redirect } from "next/navigation";

export const dynamic = "force-dynamic";

type Params = {
  status?: string | string[];
  playbook_id?: string | string[];
  cursor?: string | string[];
};

/** `/playbooks` (SPEC-033 §Operational §4), every role's: the org's playbook executions, newest
 *  first, with their filters by status and playbook, their pages by the api's cursor, each one's
 *  steps and incident, and a stalled run marked in words. A filter the api would refuse is not
 *  sent; a refusal of the api returns to the filters' first page when the page read was not the
 *  first. */
export default async function PlaybooksPage({ searchParams }: { searchParams: Promise<Params> }) {
  const raw = await searchParams;
  const filters = executionsFilters({
    status: searchParam(raw.status),
    playbook_id: searchParam(raw.playbook_id),
  });
  const cursor = searchParam(raw.cursor);
  const { user, client, cookieHeader } = await signedIn();
  const result = await getPlaybookExecutions(client, cookieHeader, { ...filters, cursor });
  if (!result.ok) {
    if (result.reason === "bad_request" && cursor !== undefined) {
      redirect(listPath("/playbooks", { ...filters }));
    }
    if (result.reason === "unauthenticated") redirect("/login");
    throw new Error(`read-API GET /v1/playbook-executions: ${result.reason}`);
  }

  return (
    <AppShell user={user} section="/playbooks">
      <PageHeader kicker="SOAR" title="Playbooks">
        The org's playbook executions, the latest started first, each with its steps. A run still
        running 120 seconds after its start is marked stalled.
      </PageHeader>
      <ExecutionsFilter filters={filters} />
      <ExecutionsList items={result.data.items} />
      <Pager
        base="/playbooks"
        filters={{ ...filters }}
        cursor={cursor}
        nextCursor={result.data.next_cursor}
      />
    </AppShell>
  );
}
