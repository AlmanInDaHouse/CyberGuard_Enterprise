"use client";

import { FocusedTitle, OrderForm } from "@/components/order-form";
import { Timestamp } from "@/components/ui/badges";
import { Button } from "@/components/ui/button";
import {
  type KnownHost,
  type OrderObject,
  type StartEvent,
  isAway,
  processRefusal,
} from "@/lib/api/response";
import Link from "next/link";
import { useState } from "react";

// SPEC-037 §Operational §10: the end of a process, on the row of its start alone, in an incident's
// events and timeline and in the explorer. It sends the event's id: the api reads the process from
// the event it stored (§Operational §2), and the form shows the same row.

export function EndProcess({
  event,
  host,
  clock = Date.now,
}: {
  event: StartEvent;
  host?: KnownHost;
  clock?: () => number;
}) {
  const [open, setOpen] = useState(false);
  const [order, setOrder] = useState<OrderObject | null>(null);
  const pid = event.process_pid ?? "—";
  const name = `End process ${event.process_name || "without a name"}, PID ${pid}`;
  const hostname = host?.hostname ?? null;

  if (order !== null) {
    return (
      <div data-testid="process-ordered" translate="yes" className="text-[13px]">
        <FocusedTitle>Ordered</FocusedTitle>
        <p>
          The order waits for the host until <Timestamp value={order.expires_at} />.{" "}
          <Link href={`/agents/${event.agent_id}`} className="cg-link">
            Follow it on the host's page
          </Link>
          .
        </p>
      </div>
    );
  }
  if (!open) {
    return (
      <Button
        variant="secondary"
        size="sm"
        translate="yes"
        aria-label={name}
        className="mt-0.5 w-fit"
        onClick={() => setOpen(true)}
      >
        End process
      </Button>
    );
  }

  const lastSeen = host?.last_seen;
  return (
    <div className="mt-1 w-[min(36rem,calc(100vw-5rem))] rounded border border-line-strong bg-raised p-4">
      <OrderForm
        name={name}
        path="/api/response/kill"
        body={{ event_id: event.event_id }}
        confirm="Confirm end of process"
        danger
        named={(status, code) =>
          status === 404 || status === 409 ? processRefusal(code) : undefined
        }
        onOrdered={(answer) => {
          if (typeof (answer as Partial<OrderObject> | undefined)?.expires_at !== "string") {
            return false;
          }
          setOrder(answer as OrderObject);
          return true;
        }}
        onCancel={() => setOpen(false)}
      >
        <dl
          data-testid="process-target"
          className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1"
        >
          <dt className="text-ink-muted">Image</dt>
          <dd translate="no" className="cg-data m-0 break-all">
            {event.image_file_name || "—"}
          </dd>
          <dt className="text-ink-muted">PID</dt>
          <dd translate="no" className="cg-data m-0">
            {pid}
          </dd>
          <dt className="text-ink-muted">Host</dt>
          <dd translate="no" className="m-0 break-all">
            {hostname !== null && <span className="mr-2 font-semibold">{hostname}</span>}
            <span className="cg-data text-ink-muted">{event.agent_id}</span>
          </dd>
        </dl>
        <ul className="flex list-disc flex-col gap-1.5 pl-5">
          <li>The agent ends this process alone, at once. What it had not saved is lost.</li>
          <li>Its children go on: end each one from its own start.</li>
          <li>If it runs a service of Windows, Windows may start it again.</li>
        </ul>
        {lastSeen !== undefined && isAway(lastSeen, clock()) && (
          <p data-testid="hosts-away" className="cg-notice">
            The host has not been seen in the last 2 minutes. The order expires in 15 minutes: if
            the host does not connect before then, it does not get it.
          </p>
        )}
      </OrderForm>
    </div>
  );
}
