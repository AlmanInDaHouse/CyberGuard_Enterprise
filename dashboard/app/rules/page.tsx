import { AppShell, PageHeader } from "@/components/app-nav";
import { Pager } from "@/components/pager";
import { RulesTable } from "@/components/rules-table";
import { canManageControls, getRules } from "@/lib/api/detection";
import { signedIn } from "@/lib/signed-in";
import { searchParam } from "@/lib/triage";
import { redirect } from "next/navigation";

export const dynamic = "force-dynamic";

type Params = { cursor?: string | string[] };

/** `/rules` (SPEC-031 §Operational §7), every role's: one row per loaded rule with its state in
 *  the org and its counts, its pages by the api's cursor, and, for an admin, each rule's state
 *  control. A cursor the api refuses returns to the first page. */
export default async function RulesPage({ searchParams }: { searchParams: Promise<Params> }) {
  const raw = await searchParams;
  const cursor = searchParam(raw.cursor);
  const { user, client, cookieHeader } = await signedIn();
  const result = await getRules(client, cookieHeader, cursor);
  if (!result.ok) {
    if (result.reason === "bad_request" && cursor !== undefined) redirect("/rules");
    if (result.reason === "unauthenticated") redirect("/login");
    throw new Error(`read-API GET /v1/rules: ${result.reason}`);
  }

  return (
    <AppShell user={user} section="/rules">
      <PageHeader kicker="Detection" title="Rules">
        The rules ingest loaded, their state in the org, and their alerts of the last 30 days,
        without and with a suppression.
      </PageHeader>
      <RulesTable items={result.data.items} canManage={canManageControls(user.role)} />
      <Pager base="/rules" filters={{}} cursor={cursor} nextCursor={result.data.next_cursor} />
    </AppShell>
  );
}
