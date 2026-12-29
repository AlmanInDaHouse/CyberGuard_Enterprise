import { AiMarks, AlertAiMark, EventAiMark } from "@/components/ai-marks";
import { CommandLineOf, CommandLines } from "@/components/command-lines";
import { SuppressionForm, SuppressionRevoke } from "@/components/detection-controls";
import { Tags } from "@/components/incidents-table";
import { Conditions } from "@/components/suppressions-table";
import { AlertStatusControl } from "@/components/triage-controls";
import {
  ScoreMeter,
  SeverityBadge,
  StatusBadge,
  Timestamp,
  railStyle,
} from "@/components/ui/badges";
import { mayHaveLines } from "@/lib/api/command-lines";
import {
  type AlertDetail,
  CONDITION_KEYS,
  type ConditionKey,
  type RuleObject,
} from "@/lib/api/detection";
import { agentsAtOnce, isBuiltInRule, noEventReason } from "@/lib/api/silence";
import { statusLabel } from "@/lib/triage";
import Link from "next/link";
import type { ReactNode } from "react";

// SPEC-031 §Operational §7: an alert's page — its fields, its status control for an admin or an
// analyst, its matched attributes, and its suppression with a link to its rule's page and, for
// an admin, its revocation. For an admin, on an alert without a suppression whose rule is loaded,
// the *Suppress similar alerts* form, its conditions the matched attributes and the agent,
// prefilled and checked. A viewer reads a logon's SID and never its user name (Manuel's a1).
// Machine data is not translated (dashboard/README.md, *Visual design*). An alert of a built-in rule
// (SPEC-036 Amendment 2026-12-25 §5) names its rule without a link, and says why it cites no event;
// one that stands for a group says so, and leads to the incident that lists its agents. The AI's mark
// of the alert is in its head, and, of several source events, each one's beside its id (SPEC-039 §Operational §11).
// With `canReadLines`, one button asks for the command lines of the source events, but for an alert whose
// rule is of another class than a process's or built in (SPEC-041 §Operational §6).

/** Each matched attribute's label. */
const ATTRIBUTE_LABELS: Readonly<Record<string, string>> = {
  image: "Image",
  parent_image: "Parent image",
  src_ip: "Source address",
  dst_ip: "Destination address",
  user_uid: "User SID",
};

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="flex flex-col gap-3">
      <h2 className="cg-eyebrow">{title}</h2>
      {children}
    </section>
  );
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="contents">
      <dt className="text-ink-muted">{label}</dt>
      <dd className="m-0">{children}</dd>
    </div>
  );
}

const data = (value: string) => (
  <span translate="no" className="cg-data break-all">
    {value}
  </span>
);

/** The conditions the form offers prefilled: the agent, the matched attributes that are
 *  conditions, and a logon's user name when the answer carries it. */
function prefillOf(alert: AlertDetail): Partial<Record<ConditionKey, string>> {
  const prefill: Partial<Record<ConditionKey, string>> = { agent_id: alert.agent_id };
  for (const key of CONDITION_KEYS) {
    const value = alert.match_fields?.[key];
    if (value !== undefined && value !== "") prefill[key] = value;
  }
  if (alert.user_name !== null && alert.user_name !== "") prefill.user_name = alert.user_name;
  return prefill;
}

/** Whether the alert is a logon's: its rule's class, or, without the rule, what only a logon's
 *  answer carries (a user name withheld or read, its SID among the matched attributes). */
function isLogon(alert: AlertDetail, rule: RuleObject | null): boolean {
  return (
    rule?.class_uid === 3002 ||
    alert.withheld.includes("user_name") ||
    alert.user_name !== null ||
    alert.match_fields?.user_uid !== undefined
  );
}

/** What a group's alert stands for: `agents` computers, which its incident lists for those who read
 *  the agents. `incidentId` is null when the page could not find it. */
function StandsFor({
  agents,
  incidentId,
  readsAgents,
}: { agents: number; incidentId: string | null; readsAgents: boolean }) {
  return (
    <span data-testid="stands-for">
      <strong>{agents} computers, not one.</strong>{" "}
      {!readsAgents ? (
        "An admin or an analyst reads which in its incident."
      ) : (
        <>
          {incidentId !== null ? (
            <Link href={`/incidents/${incidentId}`} className="cg-link">
              Its incident
            </Link>
          ) : (
            <>
              {"Its incident, of the same title among "}
              <Link href="/incidents" className="cg-link">
                the incidents
              </Link>
              ,
            </>
          )}
          {" lists them, each with how its silence ended."}
        </>
      )}
    </span>
  );
}

export function AlertDetailView({
  alert,
  rule,
  ruleUnavailable = false,
  canTriage,
  canManage,
  readsAgents = false,
  canCopy = false,
  canReadLines = false,
  silenceIncidentId = null,
}: {
  alert: AlertDetail;
  rule: RuleObject | null;
  /** The rule's read failed: the page says so, and offers no form. */
  ruleUnavailable?: boolean;
  canTriage: boolean;
  canManage: boolean;
  /** Whether the reader reaches the agents' pages. */
  readsAgents?: boolean;
  /** Whether the reader may see what was sent to the AI. */
  canCopy?: boolean;
  /** Whether the reader may ask for the command lines. */
  canReadLines?: boolean;
  /** The incident of a group's alert, when the page found it. */
  silenceIncidentId?: string | null;
}) {
  const builtIn = isBuiltInRule(alert.rule_id);
  const agents = builtIn ? agentsAtOnce(alert.title) : 1;
  const logon = isLogon(alert, rule);
  const attributes = Object.entries(alert.match_fields ?? {});
  const suppression = alert.suppression;
  const events = builtIn
    ? []
    : alert.source_events.map((event_id) => ({ agent_id: alert.agent_id, event_id }));
  return (
    <AiMarks events={events}>
      <article className="flex flex-col gap-8">
        <header
          className="cg-panel cg-rail flex flex-wrap items-start justify-between gap-4 py-4 pl-5 pr-4"
          style={railStyle(alert.severity_id)}
        >
          <div className="flex min-w-0 flex-col gap-2">
            <span className="cg-eyebrow">Alert</span>
            <h1 className="cg-display break-words text-[24px]">{alert.title}</h1>
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[12.5px]">
              <SeverityBadge severityId={alert.severity_id} />
              <StatusBadge status={alert.status} />
              {alert.suppression_id !== null && alert.suppression_id !== undefined && (
                <span data-testid="suppressed-badge" className="font-semibold">
                  Suppressed
                </span>
              )}
              <ScoreMeter score={alert.final_score} />
              <Timestamp value={alert.event_time} />
            </div>
            {alert.cg_mitre !== null && <Tags items={alert.cg_mitre.tactics} />}
            <AlertAiMark events={events} open />
          </div>
          {canTriage && (
            <AlertStatusControl
              alertId={alert.alert_id}
              status={alert.status}
              revision={alert.revision}
            />
          )}
        </header>

        <Section title="Detection">
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-[12.5px]">
            <Row label="Rule">
              {alert.rule_id === null ? (
                "—"
              ) : builtIn ? (
                <span className="flex flex-col gap-0.5">
                  {data(alert.rule_id)}
                  <span data-testid="built-in-rule" className="text-ink-muted">
                    Built into the server: it is in no rule file, and can be neither turned off nor
                    suppressed.
                  </span>
                </span>
              ) : (
                <Link translate="no" href={`/rules/${alert.rule_id}`} className="cg-link cg-data">
                  {alert.rule_id}
                </Link>
              )}
            </Row>
            {agents > 1 && (
              <Row label="Stands for">
                <StandsFor
                  agents={agents}
                  incidentId={silenceIncidentId}
                  readsAgents={readsAgents}
                />
              </Row>
            )}
            <Row label="Alert id">{data(alert.alert_id)}</Row>
            <Row label="Source events">
              {builtIn ? (
                <span data-testid="no-source-event">
                  {`None: ${noEventReason(agents)}`}
                  {readsAgents && agents === 1 && (
                    <>
                      {
                        " The agent's last silences, each with how it ended and its incident, are on "
                      }
                      <Link href={`/agents/${alert.agent_id}`} className="cg-link">
                        the agent's page
                      </Link>
                      .
                    </>
                  )}
                </span>
              ) : (
                <div className="flex flex-col gap-1.5">
                  <CommandLines
                    path={`/api/alerts/${alert.alert_id}/command-lines`}
                    offered={canReadLines && mayHaveLines(rule)}
                    events={events}
                  >
                    {events.map((e) => (
                      <div key={e.event_id}>
                        {data(e.event_id)}
                        <EventAiMark event={e} canCopy={canCopy} withMark={events.length > 1} />
                        <CommandLineOf event={e} />
                      </div>
                    ))}
                  </CommandLines>
                </div>
              )}
            </Row>
          </dl>
          {ruleUnavailable && (
            <p data-testid="rule-unavailable" className="cg-quiet">
              The alert's rule could not be read.
            </p>
          )}
        </Section>

        <Section title="Matched attributes">
          <dl
            data-testid="matched-attributes"
            className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-[12.5px]"
          >
            <Row label="Agent">
              {data(alert.agent_id)}
              {agents > 1 && (
                <span className="text-ink-muted">
                  {` One of the ${agents}, the one the alert is kept under.`}
                </span>
              )}
            </Row>
            {attributes.map(([key, value]) => (
              <Row key={key} label={ATTRIBUTE_LABELS[key] ?? key}>
                {data(value)}
              </Row>
            ))}
            {logon && (
              <Row label="User name">
                {alert.withheld.includes("user_name") ? (
                  <span className="text-ink-faint">withheld</span>
                ) : alert.user_name === null ? (
                  <span className="text-ink-faint">no longer kept</span>
                ) : (
                  data(alert.user_name)
                )}
              </Row>
            )}
          </dl>
          {alert.match_fields === null && (
            <p className="cg-quiet">
              This alert was written before its matched attributes were kept.
            </p>
          )}
        </Section>

        {suppression !== null && (
          <Section title="Suppression">
            <div data-testid="alert-suppression" className="cg-panel flex flex-col gap-3 p-4">
              <p className="text-[12.5px]">
                {"Suppressed by a suppression of "}
                <Link href={`/rules/${suppression.rule_id}`} className="cg-link font-semibold">
                  {suppression.rule_title}
                </Link>
                {`, ${statusLabel(suppression.state).toLowerCase()}.`}
              </p>
              <Conditions suppression={suppression} />
              <p className="text-[12.5px]">{suppression.reason}</p>
              <p className="text-[12px] text-ink-muted">
                {"Created by "}
                <span translate="no">{suppression.created_by_email ?? "—"}</span>
                {"; expires "}
                <Timestamp value={suppression.expires_at} />
              </p>
              {canManage && suppression.state === "active" && (
                <SuppressionRevoke suppressionId={suppression.suppression_id} />
              )}
            </div>
          </Section>
        )}

        {canManage && suppression === null && rule !== null && rule.loaded && (
          <SuppressionForm
            name="Suppress similar alerts"
            ruleId={rule.rule_id}
            classUid={rule.class_uid}
            prefill={prefillOf(alert)}
            note="The alert shown is unchanged; the suppression applies from the next detection cycle."
          />
        )}
      </article>
    </AiMarks>
  );
}
