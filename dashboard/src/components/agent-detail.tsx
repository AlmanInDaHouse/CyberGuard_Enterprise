import { AgentState, CopyFlag } from "@/components/agents-table";
import { HostOrders, LocalRelease } from "@/components/host-orders";
import { IsolationMark, OrdersMark } from "@/components/response-state";
import { Timestamp } from "@/components/ui/badges";
import type { AgentItem } from "@/lib/api/agents";
import { isolationWords, whyNoOrders } from "@/lib/api/response";
import Link from "next/link";
import type { ReactNode } from "react";

// SPEC-037 §Operational §10: a host's page, its facts and its response. What the endpoint sends,
// its host name, platform and version, is the endpoint's own choice, and what is shown of its
// isolation is what its agent last said of it through the server (the threat model's R20).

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
        <Fact label="Platform">{data(agent.platform)}</Fact>
        <Fact label="Version">{data(agent.agent_version)}</Fact>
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
