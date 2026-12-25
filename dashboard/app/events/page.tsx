import { AppShell, PageHeader } from "@/components/app-nav";
import { type AgentOption, EventExplorer } from "@/components/event-explorer";
import { canReadAgents, getAgents } from "@/lib/api/agents";
import { explorerAddress } from "@/lib/api/events";
import { signedIn } from "@/lib/signed-in";
import { redirect } from "next/navigation";

export const dynamic = "force-dynamic";

type Params = Record<string, string | string[] | undefined>;

/**
 * `/events` (SPEC-032 §Operational §6), every role's: the event explorer, in its two modes, the
 * search and one host's timeline. The page's server reads the session's user and, for an admin or
 * an analyst, the agents' list for the picker (the inventory is theirs, SPEC-026 §Operational §1);
 * the searches are the browser's, through the dashboard's handlers. The address may carry the mode,
 * the agent, the classes, the range and a process's uid, and no other filter (§5): a pivot's,
 * whose search runs when the page opens.
 */
export default async function EventsPage({ searchParams }: { searchParams: Promise<Params> }) {
  const address = explorerAddress(await searchParams);
  const { user, client, cookieHeader } = await signedIn();
  let agents: AgentOption[] | null = null;
  if (canReadAgents(user.role)) {
    const readAt = new Date().toISOString();
    const result = await getAgents(client, cookieHeader).catch(() => null);
    if (result !== null && !result.ok && result.reason === "unauthenticated") redirect("/login");
    agents =
      result?.ok === true
        ? result.data.items.map(({ agent_id, hostname, last_seen }) => ({
            agent_id,
            hostname,
            last_seen,
            readAt,
          }))
        : null;
  }
  return (
    <AppShell user={user} section="/events">
      <PageHeader kicker="Investigation" title="Events">
        The org's process, network and logon events: search them, or read one host's timeline. A
        search covers at most 7 days; each one is recorded in the audit log.
      </PageHeader>
      <EventExplorer
        key={JSON.stringify(address)}
        userRole={user.role}
        agents={agents}
        initial={address}
      />
    </AppShell>
  );
}
