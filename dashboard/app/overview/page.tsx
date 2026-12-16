import { AppShell, PageHeader } from "@/components/app-nav";
import { OverviewControls, OverviewView } from "@/components/overview-views";
import { Timestamp } from "@/components/ui/badges";
import { getOverview, overviewQuery } from "@/lib/api/overview";
import { signedIn } from "@/lib/signed-in";
import { searchParam } from "@/lib/triage";
import { redirect } from "next/navigation";

export const dynamic = "force-dynamic";

type Params = {
  from?: string | string[];
  to?: string | string[];
  stale_minutes?: string | string[];
};

/** `/overview` (SPEC-033 §Operational §4), every role's: the KPIs of a period chosen as the last
 *  7, 30 or 90 days or two dates, with a silence threshold of 15 minutes, an hour or a day; the
 *  alerts per day and the incidents by severity as charts with their tables; and the period
 *  report's download for the period shown. Without dates, the api's default period, the 30 days
 *  that end today (UTC). A period or threshold the api refuses returns to the default. */
export default async function OverviewPage({ searchParams }: { searchParams: Promise<Params> }) {
  const raw = await searchParams;
  const query = overviewQuery({
    from: searchParam(raw.from),
    to: searchParam(raw.to),
    stale_minutes: searchParam(raw.stale_minutes),
  });
  const { user, client, cookieHeader } = await signedIn();
  const result = await getOverview(client, cookieHeader, query);
  if (!result.ok) {
    const given = Object.values(query).some((v) => v !== undefined);
    if (result.reason === "bad_request" && given) redirect("/overview");
    if (result.reason === "unauthenticated") redirect("/login");
    throw new Error(`read-API GET /v1/overview: ${result.reason}`);
  }
  const overview = result.data;

  return (
    <AppShell user={user} section="/overview">
      <PageHeader kicker="SOC" title="Overview">
        <p data-testid="overview-period">
          <span translate="no">{overview.period.from}</span> to{" "}
          <span translate="no">{overview.period.to}</span>, {overview.period.days} days (UTC), read
          at <Timestamp value={overview.generated_at} />. Suppressed alerts are counted apart.
        </p>
      </PageHeader>
      <OverviewControls overview={overview} now={new Date()} />
      <OverviewView overview={overview} />
    </AppShell>
  );
}
