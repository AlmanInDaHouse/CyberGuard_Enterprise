import { AgentRevoke } from "@/components/agent-revoke";
import { EmptyState } from "@/components/incidents-table";
import { Timestamp } from "@/components/ui/badges";
import type { AgentItem } from "@/lib/api/agents";
import { CircleCheck, CircleSlash, Copy } from "lucide-react";
import Link from "next/link";

/** An agent's state: revoked, with the time and the reason, or active; a glyph each, so that it
 *  does not rest on colour (dashboard/README.md, *Visual design*). */
function AgentState({ agent }: { agent: AgentItem }) {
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
      <Timestamp value={agent.revoked_at} />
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
function CopyFlag({ agent }: { agent: AgentItem }) {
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
      {agent.duplicate_signal_at !== null && <Timestamp value={agent.duplicate_signal_at} />}
    </div>
  );
}

/**
 * The agents list (SPEC-026 §Operational §9, phase 3): one row per agent with its host name,
 * platform, version, last heartbeat, certificate's end, enrollment and token, state with its
 * revocation, and the copy flag of SPEC-025; with `canRevoke`, an admin's page (§Operational §1),
 * each active agent's revocation. What the endpoint sends, its host name, platform and version,
 * is the endpoint's own choice (`docs/operations/agent-identity.md`).
 */
export function AgentsTable({ items, canRevoke }: { items: AgentItem[]; canRevoke: boolean }) {
  if (items.length === 0) {
    return <EmptyState testId="agents-empty">No agents.</EmptyState>;
  }

  return (
    <div className="cg-panel overflow-x-auto">
      <table data-testid="agents-table" className="cg-table">
        <thead>
          <tr>
            <th>Agent</th>
            <th>Platform</th>
            <th>Version</th>
            <th>Last heartbeat</th>
            <th>Certificate's end</th>
            <th>Enrolled</th>
            <th>State</th>
            <th>Copy flag</th>
            {canRevoke && <th>Revocation</th>}
          </tr>
        </thead>
        <tbody>
          {items.map((a) => (
            <tr key={a.agent_id} data-testid="agent-row">
              <td className="min-w-[14rem]">
                <div className="flex flex-col gap-0.5">
                  <span translate="no" className="font-semibold">
                    {a.hostname ?? "—"}
                  </span>
                  <span translate="no" className="cg-data text-[11px] text-ink-faint">
                    {a.agent_id}
                  </span>
                </div>
              </td>
              <td translate="no" className="cg-data">
                {a.platform ?? "—"}
              </td>
              <td translate="no" className="cg-data">
                {a.agent_version ?? "—"}
              </td>
              <td className="w-[1%]">
                {a.last_seen === null ? (
                  <span className="text-ink-faint">No heartbeat</span>
                ) : (
                  <Timestamp value={a.last_seen} stacked />
                )}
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
                <AgentState agent={a} />
              </td>
              <td>
                <CopyFlag agent={a} />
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
}
