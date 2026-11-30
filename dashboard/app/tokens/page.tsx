import { AppShell, PageHeader } from "@/components/app-nav";
import { TokensAdmin } from "@/components/tokens-admin";
import { canManageTokens, getTokens } from "@/lib/api/tokens";
import { signedIn } from "@/lib/signed-in";
import { searchParam } from "@/lib/triage";
import { notFound, redirect } from "next/navigation";

export const dynamic = "force-dynamic";

/** `/tokens` (SPEC-026 §Operational §9, phase 3), for admins: the org's enrollment tokens, a page
 *  at a time by the api's cursor, a new token shown once, each one's withdrawal and the agents
 *  it enrolled. Another role's request is not found and reads no token; the api's checks decide
 *  (its 403 is not found too). */
export default async function TokensPage({
  searchParams,
}: {
  searchParams: Promise<{ cursor?: string | string[] }>;
}) {
  const { cursor: raw } = await searchParams;
  const cursor = searchParam(raw);
  const { user, client, cookieHeader } = await signedIn();
  if (!canManageTokens(user.role)) notFound();
  const result = await getTokens(client, cookieHeader, cursor);
  if (!result.ok) {
    if (result.reason === "unauthenticated") redirect("/login");
    if (result.reason === "bad_request") redirect("/tokens");
    notFound();
  }

  return (
    <AppShell user={user} section="/tokens">
      <PageHeader kicker="Fleet" title="Enrollment tokens">
        The tokens that enroll the org's agents, the latest issued first.
      </PageHeader>
      <TokensAdmin page={result.data} cursor={cursor} />
    </AppShell>
  );
}
