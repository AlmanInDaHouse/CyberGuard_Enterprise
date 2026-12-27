import { AiView } from "@/components/ai-page";
import { AppShell, PageHeader } from "@/components/app-nav";
import { canReadAi, getAi } from "@/lib/api/ai";
import { signedIn } from "@/lib/signed-in";
import { notFound, redirect } from "next/navigation";

export const dynamic = "force-dynamic";

/** `/ai` (SPEC-039 §Operational §11), an analyst's and an admin's: the triage's state, what it did
 *  not rate and its evaluation; for an admin, the switch, the spending and the price. A viewer's
 *  request is not found and reads nothing of it; the api's checks decide (its 403 is not found too).
 *  An api that cannot read the AI's schema is said on the page. It is not read again on a timer: an
 *  admin reads a form here. */
export default async function AiPage() {
  const { user, client, cookieHeader } = await signedIn();
  if (!canReadAi(user.role)) notFound();
  const result = await getAi(client, cookieHeader);
  if (!result.ok && result.reason === "unauthenticated") redirect("/login");
  if (!result.ok && result.reason === "forbidden") notFound();

  return (
    <AppShell user={user} section="/ai">
      <PageHeader kicker="Triage" title="AI">
        A model of another company marks each new act low, medium or high. It is off until an admin
        turns it on.
      </PageHeader>
      {result.ok ? (
        <AiView ai={result.data} />
      ) : (
        <p className="cg-notice">
          The state of the AI could not be read. Nothing else of CyberGuard depends on it: the
          rules, the alerts and the response go on.
        </p>
      )}
    </AppShell>
  );
}
