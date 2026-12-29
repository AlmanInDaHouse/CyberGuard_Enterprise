import { AlertDetailView } from "@/components/alert-detail";
import { AppShell } from "@/components/app-nav";
import { canReadAgents, getAgent } from "@/lib/api/agents";
import { canReadAi } from "@/lib/api/ai";
import { canReadLines } from "@/lib/api/command-lines";
import { canManageControls, getAlertDetail, getRule } from "@/lib/api/detection";
import { agentsAtOnce, isBuiltInRule } from "@/lib/api/silence";
import { UUID } from "@/lib/auth/mutations";
import { signedIn } from "@/lib/signed-in";
import { canTriage } from "@/lib/triage";
import { ArrowLeft } from "lucide-react";
import { notFound, redirect } from "next/navigation";

export const dynamic = "force-dynamic";

/** `/alerts/[id]` (SPEC-031 §Operational §7), every role's: the alert's fields, its matched
 *  attributes and its suppression, its status control for an admin or an analyst, and an
 *  admin's *Suppress similar alerts* form. The alert first, then its rule, whose class names the
 *  form's conditions; an alert outside the session's org is not found. The alert of a group of silent
 *  agents (SPEC-036 Amendment 2026-12-25 §2) leads to its incident, which an alert's answer does not
 *  name and the silences of the agent it names do. */
export default async function AlertPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!UUID.test(id)) notFound();
  const { user, client, cookieHeader } = await signedIn();
  const alert = await getAlertDetail(client, cookieHeader, id);
  if (!alert.ok) {
    if (alert.reason === "unauthenticated") redirect("/login");
    if (alert.reason === "not_found") notFound();
    throw new Error(`read-API GET /v1/alerts/:id: ${alert.reason}`);
  }
  const ruleId = alert.data.rule_id;
  // The catalog holds no built-in rule (SPEC-036 §Operational §6).
  const rule =
    ruleId === null || isBuiltInRule(ruleId) ? null : await getRule(client, cookieHeader, ruleId);
  if (rule !== null && !rule.ok && rule.reason === "unauthenticated") redirect("/login");
  // A rule the catalog does not hold is no failure: the alert has no form. Any other failure is
  // a part of the page the api could not answer, which the page says, the alert shown.
  const ruleUnavailable = rule !== null && !rule.ok && rule.reason !== "not_found";
  const readsAgents = canReadAgents(user.role);
  const ofGroup = isBuiltInRule(ruleId) && agentsAtOnce(alert.data.title) > 1;
  const agent =
    ofGroup && readsAgents ? await getAgent(client, cookieHeader, alert.data.agent_id) : null;
  if (agent !== null && !agent.ok && agent.reason === "unauthenticated") redirect("/login");
  const silence = agent?.ok
    ? agent.data.silences.find((s) => s.alert_id === alert.data.alert_id)
    : undefined;

  return (
    <AppShell user={user} section="/alerts">
      <a
        href="/alerts"
        className="cg-link inline-flex w-fit items-center gap-1.5 text-[12.5px] text-ink-muted"
      >
        <ArrowLeft aria-hidden="true" className="size-3.5" />
        Alerts
      </a>
      <AlertDetailView
        alert={alert.data}
        rule={rule?.ok ? rule.data : null}
        ruleUnavailable={ruleUnavailable}
        canTriage={canTriage(user.role)}
        canManage={canManageControls(user.role)}
        readsAgents={readsAgents}
        canCopy={canReadAi(user.role)}
        canReadLines={canReadLines(user.role)}
        silenceIncidentId={silence?.incident_id}
      />
    </AppShell>
  );
}
