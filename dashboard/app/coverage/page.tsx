import { AppShell, PageHeader } from "@/components/app-nav";
import { CoverageView } from "@/components/coverage-views";
import { getCoverage } from "@/lib/api/overview";
import { signedIn } from "@/lib/signed-in";
import { redirect } from "next/navigation";

export const dynamic = "force-dynamic";

/** `/coverage` (SPEC-033 §Operational §4), every role's: the ATT&CK coverage of the rules ingest
 *  loaded, by tactic and by technique, each rule's state in the org and its alerts of the last 30
 *  days, the alerts of rules not loaded, and the note on what a technique listed means. */
export default async function CoveragePage() {
  const { user, client, cookieHeader } = await signedIn();
  const result = await getCoverage(client, cookieHeader);
  if (!result.ok) {
    if (result.reason === "unauthenticated") redirect("/login");
    throw new Error(`read-API GET /v1/overview/coverage: ${result.reason}`);
  }

  return (
    <AppShell user={user} section="/coverage">
      <PageHeader kicker="Detection" title="ATT&CK coverage">
        The ATT&amp;CK tactics and techniques the loaded rules name, the rules' state in the org,
        and their alerts of the last {result.data.window_days} days.
      </PageHeader>
      <CoverageView coverage={result.data} />
    </AppShell>
  );
}
