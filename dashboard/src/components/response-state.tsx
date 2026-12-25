import type { AgentItem } from "@/lib/api/agents";
import { isolationBroken, isolationWords, whyNoOrders } from "@/lib/api/response";
import { cn } from "@/lib/utils";
import {
  CircleHelp,
  CircleSlash,
  type LucideIcon,
  Network,
  Send,
  ShieldAlert,
  Undo2,
  Unplug,
} from "lucide-react";
import Link from "next/link";

// SPEC-037 §Operational §10: a host's isolation and whether it takes orders, in words, each with a
// glyph of its own so that neither rests on colour. Shown in the agents' list, on a host's page and
// on an incident's.

const GLYPHS: Record<string, LucideIcon> = {
  none: Network,
  isolated: Unplug,
  partial: ShieldAlert,
  released_locally: Undo2,
  undone: Undo2,
  unknown: CircleHelp,
};

/** A host's isolation as its agent last said it; nothing for an agent that never did. */
export function IsolationMark({ agent }: { agent: AgentItem }) {
  const isolation = agent.response.isolation;
  if (isolation === null) return null;
  const Glyph = GLYPHS[isolation] ?? CircleHelp;
  const broken = isolationBroken(isolation);
  return (
    <span
      data-testid="isolation"
      className={cn(
        "inline-flex items-center gap-1.5 whitespace-nowrap text-[12.5px]",
        isolation === "isolated" || broken ? "font-semibold" : "text-ink-muted",
        broken && "text-notice",
      )}
    >
      <Glyph aria-hidden="true" className="size-3.5" strokeWidth={2.25} />
      {isolationWords(isolation).label}
    </span>
  );
}

/** Whether the host takes orders and, when it does not, why. */
export function OrdersMark({ agent }: { agent: AgentItem }) {
  const why = whyNoOrders(agent);
  const Glyph = why === null ? Send : CircleSlash;
  return (
    <span data-testid="takes-orders" className="flex flex-col gap-0.5 text-[12.5px]">
      <span
        className={cn(
          "inline-flex items-center gap-1.5 whitespace-nowrap",
          why === null ? "text-ink-muted" : "font-medium",
        )}
      >
        <Glyph aria-hidden="true" className="size-3.5" strokeWidth={2.25} />
        {why === null ? "Takes orders" : "Takes no orders"}
      </span>
      {why !== null && <span className="text-[12px] text-ink-muted"> {why}</span>}
    </span>
  );
}

/**
 * An incident's host, an admin's and an analyst's (§Operational §10): its name, linked to its page,
 * and its state; `agent` is null when the api could not answer it. `of` is how many hosts the
 * incident stands for, more than one when their agents went silent together (SPEC-036).
 */
export function IncidentHost({
  agentId,
  agent,
  of = 1,
}: { agentId: string; agent: AgentItem | null; of?: number }) {
  return (
    <section aria-label="Host" className="cg-panel flex flex-col gap-3 p-4">
      <h2 className="cg-section-title">{of > 1 ? `One of ${of} hosts` : "Host"}</h2>
      {of > 1 && (
        <p data-testid="host-of-group" className="text-[12.5px] text-ink-muted">
          The one the alert is kept under. The Overview tab lists them under Agents.
        </p>
      )}
      <div className="flex flex-wrap items-start gap-x-8 gap-y-2.5">
        <div className="flex min-w-0 flex-col gap-0.5">
          <Link
            translate="no"
            href={`/agents/${agentId}`}
            className="cg-link w-fit break-all font-semibold"
          >
            {agent?.hostname ?? agentId}
          </Link>
          {agent?.hostname != null && (
            <span translate="no" className="cg-data break-all text-[11px] text-ink-faint">
              {agentId}
            </span>
          )}
        </div>
        {agent === null ? (
          <p className="cg-quiet">The host's state could not be read.</p>
        ) : (
          <>
            <IsolationMark agent={agent} />
            <OrdersMark agent={agent} />
          </>
        )}
      </div>
    </section>
  );
}
