import { AgentAiWarning } from "@/components/agent-ai";
import {
  HostFacts,
  HostPresence,
  HostResponse,
  HostSilences,
  Section,
} from "@/components/agent-detail";
import { AppShell, PageHeader } from "@/components/app-nav";
import { AutoRefresh } from "@/components/auto-refresh";
import { OrdersTable } from "@/components/orders-table";
import { Pager } from "@/components/pager";
import { LiveMark } from "@/components/ui/live-mark";
import { canMarkAgents, canReadAgents, getAgent } from "@/lib/api/agents";
import { getOrders } from "@/lib/api/response";
import { UUID } from "@/lib/auth/mutations";
import { signedIn } from "@/lib/signed-in";
import { searchParam } from "@/lib/triage";
import { ArrowLeft } from "lucide-react";
import { notFound, redirect } from "next/navigation";

export const dynamic = "force-dynamic";

/** `/agents/[id]` (SPEC-037 §Operational §10), an admin's and an analyst's: a host's facts, its
 *  isolation, its two orders and the orders it was given, a page at a time, read again every 30
 *  seconds while open, so that an order's outcome shows; whether its agent is there, its silences,
 *  and an admin's mark (SPEC-036 Amendment 2026-12-25 §5). A viewer's request is not found and reads
 *  neither; the api's checks decide (its 403 is not found too). Orders the api could not answer are
 *  a part of the page, which says so. The browser then asks for the AI's warning (SPEC-039 §Operational
 *  §11), for which the page does not wait. */
export default async function AgentPage({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<{ cursor?: string | string[] }>;
}) {
  const { id } = await params;
  if (!UUID.test(id)) notFound();
  const cursor = searchParam((await searchParams).cursor);
  const { user, client, cookieHeader } = await signedIn();
  if (!canReadAgents(user.role)) notFound();
  const readAt = new Date().toISOString();
  const [agent, orders] = await Promise.all([
    getAgent(client, cookieHeader, id),
    getOrders(client, cookieHeader, { agent_id: id, cursor }),
  ]);
  if (!agent.ok) {
    if (agent.reason === "unauthenticated") redirect("/login");
    if (agent.reason === "unavailable") throw new Error("read-API GET /v1/agents/:id: unavailable");
    notFound();
  }
  const base = `/agents/${id}`;
  if (!orders.ok) {
    if (orders.reason === "unauthenticated") redirect("/login");
    if (orders.reason === "bad_request" && cursor !== undefined) redirect(base);
  }

  return (
    <AppShell user={user} section="/agents">
      <a
        href="/agents"
        className="cg-link inline-flex w-fit items-center gap-1.5 text-[12.5px] text-ink-muted"
      >
        <ArrowLeft aria-hidden="true" className="size-3.5" />
        Agents
      </a>
      <PageHeader
        kicker="Fleet"
        title={
          <span translate="no" className="normal-case">
            {agent.data.hostname ?? agent.data.agent_id}
          </span>
        }
        actions={<LiveMark />}
      />
      <AgentAiWarning agentId={agent.data.agent_id} />
      <HostPresence agent={agent.data} canMark={canMarkAgents(user.role)} />
      <HostResponse agent={agent.data} readAt={readAt} />
      <HostFacts agent={agent.data} />
      <HostSilences agent={agent.data} />
      <Section title="Orders">
        {orders.ok ? (
          <>
            <OrdersTable items={orders.data.items} withHost={false} />
            <Pager base={base} filters={{}} cursor={cursor} nextCursor={orders.data.next_cursor} />
          </>
        ) : (
          <p className="cg-quiet">The host's orders could not be read.</p>
        )}
      </Section>
      <AutoRefresh />
    </AppShell>
  );
}
