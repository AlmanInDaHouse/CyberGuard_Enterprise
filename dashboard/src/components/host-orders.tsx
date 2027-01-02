"use client";

import { FocusedTitle, OrderForm } from "@/components/order-form";
import { Timestamp } from "@/components/ui/badges";
import { Button } from "@/components/ui/button";
import type { AgentItem } from "@/lib/api/agents";
import { type HostItem, isAway, refusalText, whyNoOrders } from "@/lib/api/response";
import { CircleCheck, CircleSlash } from "lucide-react";
import Link from "next/link";
import { type ReactNode, useState } from "react";

// SPEC-037 §Operational §10: the isolation and the release of one host, on its page, or of those
// selected in the agents' list, by one submission with one reason and one code. The answer is shown
// host by host, since a host that takes no order does not stop the others.

type Act = "isolate" | "release";
const ACTS: Record<Act, { label: string; confirm: string }> = {
  isolate: { label: "Isolate", confirm: "Confirm isolation" },
  release: { label: "Release", confirm: "Confirm release" },
};

const nameOf = (host: AgentItem) => host.hostname ?? host.agent_id;

function HostName({ children }: { children: string }) {
  return (
    <span translate="no" className="break-all font-semibold">
      {children}
    </span>
  );
}

/** How an isolation is lifted on the host, with no server (§Operational §9). */
export function LocalRelease() {
  return (
    <>
      an administrator opens a console as administrator in{" "}
      <span translate="no" className="cg-data break-words">
        {"C:\\Program Files\\CyberGuard\\Agent"}
      </span>{" "}
      and runs{" "}
      <span translate="no" className="cg-data break-words">
        {".\\cg-agent.exe --release-isolation"}
      </span>
      .
    </>
  );
}

/** What an isolation does and costs, before anyone confirms it. */
function IsolationNotes({ several }: { several: boolean }) {
  const host = several ? "Each host" : "The host";
  return (
    <ul className="flex list-disc flex-col gap-1.5 pl-5">
      <li>
        {host} keeps only its connection to CyberGuard. All its other traffic stops, in and out,
        until it is released here.
      </li>
      <li>
        Work open over the network is lost: remote sessions, files on shares, downloads, calls.
      </li>
      <li>
        {several ? "Their" : "Its"} Hyper-V virtual machines lose the network too. Turn off by hand
        what may keep it: a machine bridged to the network and the machines of other products.
      </li>
      <li>
        WSL, the Linux that runs inside Windows, is turned off for every user of{" "}
        {several ? "each host" : "the host"} until it is released. What is not saved there is lost;
        the files stay. Docker Desktop stops when it runs on WSL. After the release, each user
        starts their Linux again by hand.
      </li>
      <li>
        What an attacker had in WSL's memory is lost too; its disk stays. If the investigation needs
        that memory, take it before you confirm.
      </li>
      <li>
        If other computers depend on {several ? "one of them" : "it"}, a file server for example, it
        stops serving them. CyberGuard does not know what{" "}
        {several ? "the hosts are" : "the host is"} for: make sure before you confirm.
      </li>
      <li>
        If the isolation cuts {several ? "a host" : "the host"} from CyberGuard too, as with a
        laptop behind a VPN, the agent lifts it after 5 minutes.
      </li>
      <li>
        On the host itself, without the server, <LocalRelease />
      </li>
    </ul>
  );
}

function ReleaseNotes({ several }: { several: boolean }) {
  return (
    <ul className="flex list-disc flex-col gap-1.5 pl-5">
      <li>
        {several ? "Each host" : "The host"} gets its network back, as it was before the isolation.
        Programs may have to connect again.
      </li>
      <li>A host that is not isolated is left as it is.</li>
    </ul>
  );
}

/** Hosts by their names, each with what is particular to it. */
function Named({ hosts, say }: { hosts: AgentItem[]; say: (host: AgentItem) => ReactNode }) {
  return (
    <ul className="flex flex-col gap-0.5">
      {hosts.map((h) => (
        <li key={h.agent_id}>
          <HostName>{nameOf(h)}</HostName>
          {": "}
          {say(h)}
        </li>
      ))}
    </ul>
  );
}

/** The answer of a submission, the hosts that were not ordered first: they are what is left to do. */
function Answer({
  act,
  hosts,
  items,
  onClose,
}: {
  act: Act;
  hosts: AgentItem[];
  items: HostItem[];
  onClose: () => void;
}) {
  const known = new Map(hosts.map((h) => [h.agent_id, h]));
  const ordered = items.filter((i) => i.refused === null);
  const sorted = [...items.filter((i) => i.refused !== null), ...ordered];
  return (
    <section aria-label="Answer" className="flex max-w-[44rem] flex-col gap-3 text-[13px]">
      <FocusedTitle>
        {ACTS[act].label}: {ordered.length} of {items.length}{" "}
        {items.length === 1 ? "host" : "hosts"} ordered
      </FocusedTitle>
      <ul className="flex flex-col gap-1.5">
        {sorted.map((item) => {
          const refused = item.refused;
          const host = known.get(item.agent_id);
          const Glyph = refused === null ? CircleCheck : CircleSlash;
          return (
            <li
              key={item.agent_id}
              data-testid="order-answer"
              className={
                refused === null
                  ? "flex gap-2 border-l-[3px] border-transparent px-[0.7rem]"
                  : "cg-refusal"
              }
            >
              <Glyph aria-hidden="true" className="mt-0.5 size-3.5 shrink-0" strokeWidth={2.25} />
              <span>
                <HostName>{host ? nameOf(host) : item.agent_id}</HostName>
                {refused === null ? (
                  <>
                    {": Ordered. It waits for the host until "}
                    <Timestamp value={item.order?.expires_at ?? "—"} />.
                  </>
                ) : (
                  `: ${refused === "unavailable" ? "" : "Not ordered. "}${refusalText(refused, host)}`
                )}
              </span>
            </li>
          );
        })}
      </ul>
      <div className="flex flex-wrap items-center gap-3">
        <Button variant="secondary" size="sm" onClick={onClose}>
          Done
        </Button>
        {(ordered.length > 0 || items.some((i) => i.refused === "unavailable")) && (
          <Link href="/response" className="cg-link">
            Follow the orders
          </Link>
        )}
      </div>
    </section>
  );
}

/** The items of an answer, or null when it is not one. */
function itemsOf(answer: unknown): HostItem[] | null {
  const items = (answer as { items?: unknown } | undefined)?.items;
  return Array.isArray(items) ? (items as HostItem[]) : null;
}

/**
 * The two orders on `hosts`, the hosts of the page or of the selection, which the page read at
 * `readAt`. `selected` names what is selected, beside the buttons; `onOrdered` is told once the
 * hosts were ordered.
 */
export function HostOrders({
  hosts,
  readAt,
  selected,
  onOrdered,
}: {
  hosts: AgentItem[];
  readAt: string;
  selected?: ReactNode;
  onOrdered?: () => void;
}) {
  const [asking, setAsking] = useState<Act | null>(null);
  const [answer, setAnswer] = useState<{ act: Act; hosts: AgentItem[]; items: HostItem[] } | null>(
    null,
  );

  function ordered(act: Act, body: unknown): boolean {
    const items = itemsOf(body);
    if (items === null) return false;
    setAnswer({ act, hosts, items });
    setAsking(null);
    onOrdered?.();
    return true;
  }

  if (asking !== null && hosts.length > 0) {
    const several = hosts.length > 1;
    const { label, confirm } = ACTS[asking];
    const away = hosts.filter((h) => isAway(h.last_seen, readAt));
    const notReady = hosts.filter((h) => whyNoOrders(h) !== null);
    return (
      <OrderForm
        key={asking}
        name={`${label} ${several ? `${hosts.length} hosts` : nameOf(hosts[0] as AgentItem)}`}
        path={`/api/response/${asking}`}
        body={{ agent_ids: hosts.map((h) => h.agent_id) }}
        confirm={confirm}
        danger={asking === "isolate"}
        onOrdered={(body) => ordered(asking, body)}
        onCancel={() => setAsking(null)}
      >
        {several && (
          <p translate="no" className="break-words font-semibold">
            {hosts.map(nameOf).join(", ")}
          </p>
        )}
        {asking === "isolate" ? (
          <IsolationNotes several={several} />
        ) : (
          <ReleaseNotes several={several} />
        )}
        {notReady.length > 0 && (
          <div data-testid="hosts-not-ready" className="cg-notice">
            <p className="font-semibold">
              {notReady.length === 1 ? "This host takes" : "These hosts take"} no orders, and will
              not be ordered:
            </p>
            <Named hosts={notReady} say={whyNoOrders} />
          </div>
        )}
        {away.length > 0 && (
          <div data-testid="hosts-away" className="cg-notice">
            <p className="font-semibold">
              When this page was read, {away.length === 1 ? "this host" : "these hosts"} had not
              been seen in the last 2 minutes:
            </p>
            <Named
              hosts={away}
              say={(h) =>
                h.last_seen === null ? (
                  "never seen"
                ) : (
                  <>
                    last seen <Timestamp value={h.last_seen} />
                  </>
                )
              }
            />
            <p className="font-semibold">
              The order expires in 15 minutes: a host that does not connect before then does not get
              it.
            </p>
          </div>
        )}
      </OrderForm>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-3">
        {selected}
        {(["isolate", "release"] as const).map((act) => (
          <Button
            key={act}
            variant="secondary"
            size="sm"
            disabled={hosts.length === 0}
            onClick={() => {
              setAnswer(null);
              setAsking(act);
            }}
          >
            {ACTS[act].label}
          </Button>
        ))}
      </div>
      {answer !== null && <Answer {...answer} onClose={() => setAnswer(null)} />}
    </div>
  );
}
