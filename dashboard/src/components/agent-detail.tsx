import { AgentState, CopyFlag } from "@/components/agents-table";
import { AlwaysOnForm } from "@/components/always-on-form";
import { HostOrders, LocalRelease } from "@/components/host-orders";
import { IsolationMark, OrdersMark } from "@/components/response-state";
import { PresenceMark, PresenceSince, SilencesTable } from "@/components/silences";
import { Timestamp } from "@/components/ui/badges";
import { type AgentDetail, type AgentItem, enrolledAs } from "@/lib/api/agents";
import { isolationWords, whyNoOrders } from "@/lib/api/response";
import { alwaysOnWords, kindLabel, presenceWords } from "@/lib/api/silence";
import Link from "next/link";
import type { ReactNode } from "react";

// SPEC-037 §Operational §10: a host's page, its facts and its response; and, since SPEC-036's
// Amendment 2026-12-25 §5, whether its agent is there and its silences. What the endpoint sends, its
// host name, platform, version, kind and goodbyes, is the endpoint's own choice; the platform it
// enrolled as was its choice then, and nothing changes it later (SPEC-042 §Data contracts §1). What is
// shown of its isolation is what its agent last said of it through the server (the threat model's R20).

/** A titled part of the page. */
export function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section aria-label={title} className="flex flex-col gap-3">
      <h2 className="cg-section-title">{title}</h2>
      {children}
    </section>
  );
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-1">
      <dt className="cg-eyebrow text-[10px]">{label}</dt>
      <dd className="m-0 break-words">{children}</dd>
    </div>
  );
}

const data = (value: string | null) => (
  <span translate="no" className="cg-data break-all">
    {value ?? "—"}
  </span>
);

/** The host's facts, those the agents' list shows. */
export function HostFacts({ agent }: { agent: AgentItem }) {
  return (
    <Section title="Host">
      <dl className="cg-panel grid grid-cols-[repeat(auto-fill,minmax(15.5rem,1fr))] gap-x-6 gap-y-4 p-4 text-[13px]">
        <Fact label="Agent id">{data(agent.agent_id)}</Fact>
        <Fact label="Platform">
          {data(agent.platform)}
          {enrolledAs(agent) !== null && (
            <span className="block text-[12px] text-ink-muted">{enrolledAs(agent)}</span>
          )}
        </Fact>
        <Fact label="Version">{data(agent.agent_version)}</Fact>
        <Fact label="Computer">{kindLabel(agent.host_kind)}</Fact>
        <Fact label="Last heartbeat">
          {agent.last_seen === null ? "No heartbeat" : <Timestamp value={agent.last_seen} />}
        </Fact>
        <Fact label="Certificate's end">
          <Timestamp value={agent.expires_at} />
        </Fact>
        <Fact label="Enrolled">
          <Timestamp value={agent.enrolled_at} />
        </Fact>
        <Fact label="Enrolling token">
          {agent.enrolled_by_token_id === null ? (
            "—"
          ) : (
            <Link
              translate="no"
              href={`/agents?token_id=${agent.enrolled_by_token_id}`}
              className="cg-link cg-data break-all"
            >
              {agent.enrolled_by_token_id}
            </Link>
          )}
        </Fact>
        <Fact label="State">
          <AgentState agent={agent} />
        </Fact>
        <Fact label="Copy flag">
          <CopyFlag agent={agent} />
        </Fact>
      </dl>
    </Section>
  );
}

/** Whether the agent is there and since when, and whether its computer counts as always on, which an
 *  admin changes here (`canMark`). Nothing is judged of a revoked agent's silence. */
export function HostPresence({ agent, canMark }: { agent: AgentItem; canMark: boolean }) {
  const { note } = presenceWords(agent.presence);
  const counts = alwaysOnWords(agent);
  return (
    <Section title="Presence">
      <div className="cg-panel flex flex-col gap-4 p-4 text-[13px]">
        {agent.revoked_at !== null ? (
          <p>
            The agent is revoked: the server takes nothing it sends, and its silence raises no
            alert.
          </p>
        ) : (
          <>
            <div className="flex max-w-[44rem] flex-col gap-1">
              <p className="flex flex-wrap items-center gap-x-2">
                <PresenceMark agent={agent} />
                <PresenceSince agent={agent} />
              </p>
              {note !== null && (
                <p data-testid="presence-note" className="text-ink-muted">
                  {note}
                </p>
              )}
            </div>
            <div className="flex flex-col gap-3 border-t border-line pt-4">
              <p data-testid="always-on" className="max-w-[44rem]">
                <span className="font-medium">{counts.counts}</span>{" "}
                <span className="text-ink-muted">{counts.note}</span>
              </p>
              {canMark && <AlwaysOnForm agent={agent} />}
            </div>
          </>
        )}
      </div>
    </Section>
  );
}

/** The agent's last silences, and which are kept: a computer's shutdowns and sleeps say when its
 *  user works, so the server keeps none but those that ended with the agent started again. */
export function HostSilences({ agent }: { agent: AgentDetail }) {
  return (
    <Section title="Silences">
      <SilencesTable items={agent.silences} lastSeen={agent.last_seen} />
      <p data-testid="silences-kept" className="cg-quiet max-w-[60rem] text-[12px]">
        Kept here: a silence of 15 minutes or more that the agent gave no reason for, one of 5 or
        more after its service stopped, and any of 5 or more that ended with the agent started again
        while the computer had not, announced or not. No other shutdown or sleep that the agent
        announced is kept here. The last 20 are listed. One that raised no alert is deleted 30 days
        after it ended or the agent was revoked, whichever came first.
      </p>
    </Section>
  );
}

/** The host's isolation and since when, whether it takes orders, the warning of a forged one, and
 *  its two orders, in whose place a host that takes none says why. `readAt` is when the page read
 *  the agent. */
export function HostResponse({ agent, readAt }: { agent: AgentItem; readAt: string }) {
  const { isolation, isolation_since, state_changed_at, signature_refused_at } = agent.response;
  const note = isolation === null ? null : isolationWords(isolation).note;
  const takesOrders = whyNoOrders(agent) === null;
  const isolated = isolation === "isolated" || isolation === "partial";
  return (
    <Section title="Response">
      {signature_refused_at !== null && (
        <div data-testid="signature-refused" className="cg-refusal">
          <p>
            <strong>An order with a false signature reached this host.</strong> Its agent refused it
            and did nothing; the server recorded it at <Timestamp value={signature_refused_at} />.
            Someone may be trying to give orders as this server. Read the agent's log on the host,
            which keeps every one, and tell whoever runs the server.
          </p>
        </div>
      )}
      <div className="cg-panel flex flex-col gap-4 p-4 text-[13px]">
        <div className="flex flex-wrap items-start gap-x-10 gap-y-3">
          {isolation !== null && (
            <div className="flex max-w-[34rem] flex-col gap-1">
              <p className="flex flex-wrap items-center gap-x-2">
                <IsolationMark agent={agent} />
                {isolation_since !== null && (
                  <span className="text-ink-muted">
                    since <Timestamp value={isolation_since} />, by the host's clock
                  </span>
                )}
              </p>
              {note !== null && (
                <p data-testid="isolation-note" className="text-ink-muted">
                  {note}
                </p>
              )}
              {isolated && !takesOrders && (
                <p>
                  It can only be released on the host: <LocalRelease />
                </p>
              )}
            </div>
          )}
          <div className="flex max-w-[26rem] flex-col gap-1">
            <OrdersMark agent={agent} />
            {state_changed_at !== null && (
              <p className="text-[12px] text-ink-muted">
                The agent's last change of state came at <Timestamp value={state_changed_at} />
              </p>
            )}
          </div>
        </div>
        {takesOrders && <HostOrders hosts={[agent]} readAt={readAt} />}
      </div>
    </Section>
  );
}
