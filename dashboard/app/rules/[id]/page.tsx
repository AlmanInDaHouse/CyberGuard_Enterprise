import { AppShell, PageHeader } from "@/components/app-nav";
import { SuppressionForm } from "@/components/detection-controls";
import { Tags } from "@/components/incidents-table";
import { Pager } from "@/components/pager";
import { RuleStateBadge } from "@/components/rules-table";
import { SuppressionsFilter, SuppressionsTable } from "@/components/suppressions-table";
import { Timestamp } from "@/components/ui/badges";
import {
  RULE_ID,
  SUPPRESSION_STATES,
  canManageControls,
  getRule,
  getSuppressions,
} from "@/lib/api/detection";
import { signedIn } from "@/lib/signed-in";
import { searchParam, statusLabel } from "@/lib/triage";
import { ArrowLeft } from "lucide-react";
import { notFound, redirect } from "next/navigation";

export const dynamic = "force-dynamic";

type Params = { state?: string | string[]; cursor?: string | string[] };

/** `/rules/[id]` (SPEC-031 §Operational §7), every role's: the rule's fields and state, then its
 *  suppressions, filtered by state, with their pages. For an admin, each active suppression's
 *  expiry and revocation controls and, for a loaded rule, a *New suppression* form that offers
 *  the conditions of the rule's class alone. A rule the catalog does not hold is not found. */
export default async function RulePage({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<Params>;
}) {
  const { id } = await params;
  const raw = await searchParams;
  if (!RULE_ID.test(id)) notFound();
  const given = searchParam(raw.state);
  const state = (SUPPRESSION_STATES as readonly string[]).includes(given ?? "") ? given : undefined;
  const cursor = searchParam(raw.cursor);
  const { user, client, cookieHeader } = await signedIn();
  const rule = await getRule(client, cookieHeader, id);
  if (!rule.ok) {
    if (rule.reason === "unauthenticated") redirect("/login");
    notFound();
  }
  const suppressions = await getSuppressions(client, cookieHeader, { rule_id: id, state, cursor });
  if (!suppressions.ok) {
    if (suppressions.reason === "unauthenticated") redirect("/login");
    if (suppressions.reason === "bad_request" && cursor !== undefined) {
      redirect(`/rules/${id}`);
    }
    throw new Error(`read-API GET /v1/suppressions: ${suppressions.reason}`);
  }
  const r = rule.data;
  const manage = canManageControls(user.role);

  return (
    <AppShell user={user} section="/rules">
      <a
        href="/rules"
        className="cg-link inline-flex w-fit items-center gap-1.5 text-[12.5px] text-ink-muted"
      >
        <ArrowLeft aria-hidden="true" className="size-3.5" />
        Rules
      </a>
      <PageHeader kicker="Rule" title={r.title}>
        <span translate="no" className="cg-data">
          {r.rule_id}
        </span>
      </PageHeader>
      <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-1.5 text-[12.5px]">
        <dt className="text-ink-muted">Level</dt>
        <dd className="m-0">{statusLabel(r.level)}</dd>
        <dt className="text-ink-muted">Category</dt>
        <dd translate="no" className="cg-data m-0">
          {r.category}
        </dd>
        <dt className="text-ink-muted">Tactics</dt>
        <dd className="m-0">
          <Tags items={r.cg_mitre.tactics} />
        </dd>
        <dt className="text-ink-muted">Techniques</dt>
        <dd className="m-0">
          <Tags items={r.cg_mitre.techniques} />
        </dd>
        <dt className="text-ink-muted">Loaded</dt>
        <dd className="m-0">{r.loaded ? "Yes" : "No: the last start did not load it"}</dd>
        <dt className="text-ink-muted">State</dt>
        <dd className="m-0">
          <RuleStateBadge rule={r} />
          {r.state !== null && (
            <span className="text-[12px] text-ink-muted">
              {"Changed by "}
              <span translate="no">{r.state.changed_by_email ?? "—"}</span>{" "}
              <Timestamp value={r.state.changed_at} />
            </span>
          )}
        </dd>
        <dt className="text-ink-muted">Alerts, 30 days</dt>
        <dd className="cg-data m-0">{r.alerts_30d}</dd>
        <dt className="text-ink-muted">Suppressed, 30 days</dt>
        <dd className="cg-data m-0">{r.suppressed_30d}</dd>
      </dl>

      <h2 className="cg-display text-[17px]">Suppressions</h2>
      <SuppressionsFilter ruleId={r.rule_id} state={state} />
      <SuppressionsTable items={suppressions.data.items} canManage={manage} />
      <Pager
        base={`/rules/${r.rule_id}`}
        filters={{ state }}
        cursor={cursor}
        nextCursor={suppressions.data.next_cursor}
      />
      {manage && r.loaded && (
        <SuppressionForm
          name="New suppression"
          ruleId={r.rule_id}
          classUid={r.class_uid}
          note="The suppression applies from the next detection cycle; no alert already written changes."
        />
      )}
    </AppShell>
  );
}
