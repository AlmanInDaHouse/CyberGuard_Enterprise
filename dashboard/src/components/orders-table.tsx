import { EmptyState } from "@/components/incidents-table";
import { Timestamp } from "@/components/ui/badges";
import { type OrderObject, actionLabel, stateLabel, stateNote } from "@/lib/api/response";
import { cn } from "@/lib/utils";
import {
  CircleAlert,
  CircleCheck,
  CircleDashed,
  CircleSlash,
  Clock,
  type LucideIcon,
  Send,
} from "lucide-react";
import Link from "next/link";

// SPEC-037 §Operational §10: the orders, the newest first, on `/response` and on a host's page. An
// order's row is the record of what was ordered, who ordered it and why (§Data contracts §4).

const GLYPHS: Record<string, LucideIcon> = {
  pending: Clock,
  sent: Send,
  expired: CircleDashed,
  done: CircleCheck,
  already: CircleCheck,
  not_found: CircleSlash,
  protected: CircleSlash,
  denied: CircleSlash,
  failed: CircleAlert,
  interrupted: CircleAlert,
  refused: CircleSlash,
};

/** The states of an order that was carried out, or still may be: any other asks for a look. */
const QUIET = ["pending", "sent", "done", "already"];

/** An order's state, in words with a glyph of its own, what it means, and when it was reported. */
function OrderState({ order }: { order: OrderObject }) {
  const Glyph = GLYPHS[order.state] ?? CircleAlert;
  const note = stateNote(order);
  return (
    <div data-testid="order-state" className="flex flex-col gap-0.5">
      <span
        className={cn(
          "inline-flex items-center gap-1.5 whitespace-nowrap text-[12.5px]",
          QUIET.includes(order.state) ? "font-medium" : "font-semibold",
        )}
      >
        <Glyph aria-hidden="true" className="size-3.5" strokeWidth={2.25} />
        {stateLabel(order.state)}
      </span>
      {(order.state === "pending" || order.state === "sent") && (
        <span className="text-[12px] text-ink-muted">
          {" Until "}
          <Timestamp value={order.expires_at} />
        </span>
      )}
      {note !== null && <span className="text-[12px] text-ink-muted"> {note}</span>}
      {order.recorded_at !== null && (
        <span className="text-[12px] text-ink-muted">
          {" Reported "}
          <Timestamp value={order.recorded_at} />
        </span>
      )}
    </div>
  );
}

/** The orders' rows; `withHost` names each one's host, which a host's own page leaves out. */
export function OrdersTable({ items, withHost }: { items: OrderObject[]; withHost: boolean }) {
  if (items.length === 0) return <EmptyState testId="orders-empty">No orders.</EmptyState>;
  return (
    <div className="cg-panel overflow-x-auto">
      <table data-testid="orders-table" className="cg-table">
        <thead>
          <tr>
            <th>Ordered</th>
            {withHost && <th>Host</th>}
            <th>Order</th>
            <th>State</th>
            <th>Reason</th>
          </tr>
        </thead>
        <tbody>
          {items.map((o) => (
            <tr key={o.command_id} data-testid="order-row">
              <td className="w-[1%]">
                <div className="flex flex-col gap-0.5">
                  <Timestamp value={o.issued_at} stacked />
                  <span translate="no" className="text-[12px] text-ink-muted">
                    {o.ordered_by_email ?? "—"}
                  </span>
                </div>
              </td>
              {withHost && (
                <td>
                  <Link
                    translate="no"
                    href={`/agents/${o.agent_id}`}
                    className={
                      o.hostname === null ? "cg-link cg-data text-[11px]" : "cg-link font-semibold"
                    }
                  >
                    {o.hostname ?? o.agent_id}
                  </Link>
                </td>
              )}
              <td>
                <div className="flex flex-col gap-0.5">
                  <span className="whitespace-nowrap font-semibold">{actionLabel(o.action)}</span>
                  {o.target !== null && (
                    <>
                      <span
                        translate="no"
                        className="cg-data min-w-[14rem] break-all text-ink-muted"
                      >
                        {o.target.image_path}
                      </span>
                      <span className="text-[12px] text-ink-faint">
                        {"PID "}
                        <span translate="no" className="cg-data">
                          {o.target.pid}
                        </span>
                      </span>
                    </>
                  )}
                </div>
              </td>
              <td className="min-w-[15rem] max-w-[22rem]">
                <OrderState order={o} />
              </td>
              <td translate="no" className="min-w-[12rem] max-w-[24rem] break-words">
                {o.reason}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
