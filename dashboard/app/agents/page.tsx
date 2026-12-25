import { AgentsTable } from "@/components/agents-table";
import { AppShell, PageHeader } from "@/components/app-nav";
import { AgentsFilter } from "@/components/list-filters";
import { Pager } from "@/components/pager";
import { AGENT_STATES, canReadAgents, canRevokeAgents, getAgents } from "@/lib/api/agents";
import { listPath } from "@/lib/api/incidents";
import { canOrder } from "@/lib/api/response";
import { UUID } from "@/lib/auth/mutations";
import { signedIn } from "@/lib/signed-in";
import { searchParam } from "@/lib/triage";
import { notFound, redirect } from "next/navigation";

export const dynamic = "force-dynamic";

type Params = {
  state?: string | string[];
  token_id?: string | string[];
  cursor?: string | string[];
};

/** `/agents` (SPEC-026 §Operational §9, phase 3), an admin's and an analyst's: the org's agents
 *  with their state and token filters and their pages by the api's cursor, the isolation and the
 *  release of those selected (SPEC-037 §Operational §10), and, for an admin, each active agent's
 *  revocation. A viewer's request is not found and reads no agent; the api's
 *  checks decide (its 403 is not found too). A filter the list does not know is not sent; a
 *  refusal of the api returns to the filters' first page when the page read was not the first,
 *  else to the unfiltered list. */
export default async function AgentsPage({ searchParams }: { searchParams: Promise<Params> }) {
  const raw = await searchParams;
  const given = { state: searchParam(raw.state), token: searchParam(raw.token_id) };
  const filters = {
    state: (AGENT_STATES as readonly string[]).includes(given.state ?? "")
      ? given.state
      : undefined,
    token_id: given.token !== undefined && UUID.test(given.token) ? given.token : undefined,
  };
  const cursor = searchParam(raw.cursor);
  const { user, client, cookieHeader } = await signedIn();
  if (!canReadAgents(user.role)) notFound();
  const readAt = new Date().toISOString();
  const result = await getAgents(client, cookieHeader, { ...filters, cursor });
  if (!result.ok) {
    if (result.reason === "unauthenticated") redirect("/login");
    if (result.reason === "bad_request") {
      // The unfiltered first page has nowhere further back to go: its refusal is an error.
      if (cursor === undefined && Object.values(filters).every((v) => v === undefined)) {
        throw new Error("read-API GET /v1/agents: 400");
      }
      redirect(cursor === undefined ? "/agents" : listPath("/agents", filters));
    }
    notFound();
  }

  return (
    <AppShell user={user} section="/agents">
      <PageHeader kicker="Fleet" title="Agents">
        The org's enrolled agents, the latest enrolled first.
      </PageHeader>
      <AgentsFilter state={filters.state} tokenId={filters.token_id} />
      <AgentsTable
        // Another page of the list starts with nothing selected.
        key={listPath("/agents", { ...filters, cursor })}
        items={result.data.items}
        readAt={readAt}
        canRevoke={canRevokeAgents(user.role)}
        canOrder={canOrder(user.role)}
      />
      <Pager
        base="/agents"
        filters={filters}
        cursor={cursor}
        nextCursor={result.data.next_cursor}
      />
    </AppShell>
  );
}
