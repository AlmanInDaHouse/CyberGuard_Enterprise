"use client";

import { AgentRevoke } from "@/components/agent-revoke";
import { HostOrders } from "@/components/host-orders";
import { EmptyState } from "@/components/incidents-table";
import { IsolationMark, OrdersMark } from "@/components/response-state";
import { PresenceMark, PresenceSince } from "@/components/silences";
import { Timestamp } from "@/components/ui/badges";
import { type AgentItem, enrolledAs } from "@/lib/api/agents";
import { kindLabel } from "@/lib/api/silence";
import { CircleCheck, CircleSlash, Copy } from "lucide-react";
import Link from "next/link";
import { useState } from "react";

/** An agent's state: revoked, with the time and the reason, or active; a glyph each, so that it
 *  does not rest on colour (dashboard/README.md, *Visual design*). */
export function AgentState({ agent }: { agent: AgentItem }) {
  if (agent.revoked_at === null) {
    return (
      <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-[12.5px] font-medium">
        <CircleCheck aria-hidden="true" className="size-3.5 text-ink-muted" strokeWidth={2.25} />
        Active
      </span>
    );
  }
  return (
    <div className="flex flex-col gap-1">
      <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-[12.5px] font-semibold text-danger">
        <CircleSlash aria-hidden="true" className="size-3.5" strokeWidth={2.25} />
        Revoked
      </span>
      <Timestamp value={agent.revoked_at} stacked />
      {agent.revocation_reason !== null && (
        <span translate="no" className="max-w-[18rem] break-words text-[12px] text-ink-muted">
          {agent.revocation_reason}
        </span>
      )}
    </div>
  );
}

/** SPEC-025's copy flag: its first signal and its time. A sign, not proof
 *  (`docs/operations/agent-identity.md`, *A copied identity*). */
export function CopyFlag({ agent }: { agent: AgentItem }) {
  if (agent.duplicate_signal === null) return <span className="text-ink-faint">—</span>;
  return (
    <div
      data-testid="copy-flag"
      className="flex flex-col gap-1 border-l-[3px] border-l-notice pl-2 text-[12px]"
    >
      <span className="inline-flex items-center gap-1.5 font-semibold text-notice">
        <Copy aria-hidden="true" className="size-3.5" strokeWidth={2.25} />
        Copy suspected
      </span>
      <span translate="no" className="cg-data text-ink-muted">
        {agent.duplicate_signal}
      </span>
      {agent.duplicate_signal_at !== null && (
        <Timestamp value={agent.duplicate_signal_at} stacked />
      )}
    </div>
  );
}

/** Whether the agent is there and since when (SPEC-036 Amendment 2026-12-25 §5). The server refuses
 *  what a revoked one sends, so its silence says nothing: its last heartbeat alone. */
function PresenceCell({ agent }: { agent: AgentItem }) {
  if (agent.revoked_at !== null) {
    return agent.last_seen === null ? (
      <span className="text-ink-faint">No heartbeat</span>
    ) : (
      <Timestamp value={agent.last_seen} stacked />
    );
  }
  return (
    <div className="flex flex-col gap-0.5">
      <PresenceMark agent={agent} />
      <PresenceSince agent={agent} stacked />
    </div>
  );
}

/**
 * The agents list (SPEC-026 §Operational §9, phase 3): one row per agent with its host name,
 * presence with its last heartbeat, platform (and the one it enrolled as, when it is another:
 * SPEC-042 §Operational §4), version, kind of computer (SPEC-036 Amendment
 * 2026-12-25 §5), certificate's end, enrollment and token, state with its
 * revocation, and the copy flag of SPEC-025; with `canRevoke`, an admin's page (§Operational §1),
 * each active agent's revocation. What the endpoint sends, its host name, platform and version,
 * is the endpoint's own choice (`docs/operations/agent-identity.md`).
 *
 * Each host's isolation and whether it takes orders, and a link to its page (SPEC-037 §Operational
 * §10); with `canOrder`, the rows can be selected, and an isolation or a release acts on the
 * selection. A host that takes no order can be selected too: the form and the answer then name it,
 * so that no one takes it for isolated. `readAt` is when the page read the agents, which the forms
 * measure a host's silence to.
 */
export function AgentsTable({
  items,
  readAt,
  canRevoke,
  canOrder,
}: {
  items: AgentItem[];
  readAt: string;
  canRevoke: boolean;
  canOrder: boolean;
}) {
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set());
  if (items.length === 0) {
    return <EmptyState testId="agents-empty">No agents.</EmptyState>;
  }
  // A host that a reload no longer lists is not ordered.
  const chosen = items.filter((a) => selected.has(a.agent_id));
  const all = chosen.length === items.length;

  function select(ids: string[], on: boolean) {
    const next = new Set(chosen.map((a) => a.agent_id));
    for (const id of ids) {
      if (on) next.add(id);
      else next.delete(id);
    }
    setSelected(next);
  }

  const table = (
    <div className="cg-panel overflow-x-auto">
      <table data-testid="agents-table" className="cg-table">
        <thead>
          <tr>
            {canOrder && (
              <th className="w-[1%]">
                <input
                  type="checkbox"
                  aria-label="Select every host of this page"
                  checked={all}
                  onChange={(e) =>
                    select(
                      items.map((a) => a.agent_id),
                      e.target.checked,
                    )
                  }
                  className="cg-check"
                />
              </th>
            )}
            <th>Agent</th>
            <th>Presence</th>
            <th>Response</th>
            <th>Platform</th>
            <th>Certificate's end</th>
            <th>Enrolled</th>
            <th>State</th>
            {canRevoke && <th>Revocation</th>}
          </tr>
        </thead>
        <tbody>
          {items.map((a) => (
            <tr key={a.agent_id} data-testid="agent-row">
              {canOrder && (
                <td className="w-[1%]">
                  <input
                    type="checkbox"
                    aria-label={`Select ${a.hostname ?? a.agent_id}`}
                    checked={selected.has(a.agent_id)}
                    onChange={(e) => select([a.agent_id], e.target.checked)}
                    className="cg-check"
                  />
                </td>
              )}
              <td className="min-w-[14rem]">
                <div className="flex flex-col gap-0.5">
                  <Link
                    translate="no"
                    href={`/agents/${a.agent_id}`}
                    className={
                      a.hostname === null
                        ? "cg-link cg-data w-fit text-[11px]"
                        : "cg-link w-fit font-semibold"
                    }
                  >
                    {a.hostname ?? a.agent_id}
                  </Link>
                  {a.hostname !== null && (
                    <span translate="no" className="cg-data text-[11px] text-ink-faint">
                      {a.agent_id}
                    </span>
                  )}
                </div>
              </td>
              <td className="min-w-[9.5rem] max-w-[12rem]">
                <PresenceCell agent={a} />
              </td>
              <td className="min-w-[11rem] max-w-[16rem]">
                <div className="flex flex-col gap-1">
                  <IsolationMark agent={a} />
                  <OrdersMark agent={a} />
                </div>
              </td>
              <td>
                <span translate="no" className="cg-data block">
                  {a.platform ?? "—"}
                </span>
                {enrolledAs(a) !== null && (
                  <span className="block whitespace-nowrap text-[12px] text-ink-muted">
                    {enrolledAs(a)}
                  </span>
                )}
                <span translate="no" className="cg-data block text-ink-muted">
                  {a.agent_version ?? "—"}
                </span>
                <span className="block whitespace-nowrap text-[12px] text-ink-muted">
                  {kindLabel(a.host_kind)}
                </span>
              </td>
              <td className="w-[1%]">
                <Timestamp value={a.expires_at} stacked />
              </td>
              <td className="w-[1%]">
                <div className="flex flex-col gap-1">
                  <Timestamp value={a.enrolled_at} stacked />
                  {a.enrolled_by_token_id !== null && (
                    <Link
                      translate="no"
                      href={`/agents?token_id=${a.enrolled_by_token_id}`}
                      className="cg-link cg-data text-[11px]"
                    >
                      {a.enrolled_by_token_id}
                    </Link>
                  )}
                </div>
              </td>
              <td>
                <div className="flex flex-col gap-2">
                  <AgentState agent={a} />
                  {a.duplicate_signal !== null && <CopyFlag agent={a} />}
                </div>
              </td>
              {canRevoke && (
                <td className="w-[1%]">
                  {a.revoked_at === null && (
                    <AgentRevoke agentId={a.agent_id} label={a.hostname ?? a.agent_id} />
                  )}
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
  if (!canOrder) return table;

  return (
    <div className="flex flex-col gap-3">
      <div className="cg-panel p-3">
        <HostOrders
          hosts={chosen}
          readAt={readAt}
          onOrdered={() => setSelected(new Set())}
          selected={
            <output className="min-w-[8.5rem] text-[13px] font-semibold">
              {chosen.length === 0
                ? "No host selected"
                : `${chosen.length} ${chosen.length === 1 ? "host" : "hosts"} selected`}
            </output>
          }
        />
      </div>
      {table}
    </div>
  );
}
