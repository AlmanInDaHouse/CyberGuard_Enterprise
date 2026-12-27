"use client";

import { FocusedTitle } from "@/components/order-form";
import { Timestamp } from "@/components/ui/badges";
import { Button } from "@/components/ui/button";
import type { AiCopy, EventRef } from "@/lib/api/ai";
import { getJson, postJson } from "@/lib/client-post";
import { useRouter } from "next/navigation";
import { useEffect, useId, useRef, useState } from "react";

// SPEC-039 §Operational §10 and §11: the copy of what was sent for an event. An analyst or an admin
// asks for it; the AI's reader, which alone has the names, makes it within some seconds; the page
// shows it as text. A copy is read once: each read is a row of the audit log. It is held here alone,
// and leaves the page when it is closed or its hour ends.

type Ready = Extract<AiCopy, { state: "ready" }>;

type Shown =
  | { kind: "closed" }
  | { kind: "waiting" }
  | { kind: "late"; request: string }
  | { kind: "refused"; text: string }
  /** `until`: the copy's end by the browser's clock, which can be another than the server's. */
  | { kind: "ready"; copy: Ready; until: number };

/** How often the page looks whether the copy is there, and for how long before it says so. */
const LOOK_MS = 1_000;
const LOOKS = 60;

const REFUSED: Readonly<Record<string, string>> = {
  no_text: "There is no text to show: none was sent for this event, or it is no longer kept.",
  too_many: "The org has asked for 30 copies in the last hour, the most it may. Ask again later.",
};

const GONE = "This copy is gone: a copy is kept for an hour. Ask for it again.";

/** What the page says for an answer that is no copy. */
function refusal(status: number): string {
  if (status === 404) return GONE;
  if (status === 400 || status === 403) return "The request was refused.";
  return "The server's part of the AI does not answer. Nothing else depends on it.";
}

/** One of the two texts, as text: what it holds is never read as markup or as a link. */
function PlainText({ title, text }: { title: string; text: string }) {
  const id = useId();
  return (
    <div className="flex flex-col gap-1">
      <h4 id={id} className="cg-eyebrow text-[10px]">
        {title}
      </h4>
      <figure aria-labelledby={id} className="m-0">
        <pre
          translate="no"
          className="cg-data whitespace-pre-wrap break-all rounded border border-line bg-sunken p-2 text-[12px]"
        >
          {text}
        </pre>
      </figure>
    </div>
  );
}

function CopyView({ copy }: { copy: Ready }) {
  const { event } = copy;
  return (
    <div data-testid="ai-copy" className="flex flex-col gap-3">
      {!copy.same_event && (
        <p className="cg-notice">
          <span>
            The text was made from another event, the first of the same act, and the names are that
            event's: of the computer{" "}
            <span translate="no" className="cg-data break-words">
              {event.computer ?? event.agent_id}
            </span>
            , at <Timestamp value={event.time} />.
          </span>
        </p>
      )}
      <PlainText title="The text that was sent" text={copy.text} />
      <PlainText title="The same text with the names back" text={copy.named_text} />
      <p className="text-ink-muted">
        The names never left this server. The first text went to{" "}
        <span translate="no" className="cg-data break-words">
          {copy.address}
        </span>
        , model{" "}
        <span translate="no" className="cg-data break-words">
          {copy.model}
        </span>
        , at <Timestamp value={copy.sent_at} />.
      </p>
      <p className="text-ink-muted">
        This copy goes away within the hour, at <Timestamp value={copy.kept_until} />. The audit log
        says who asked for it and who read it.
      </p>
    </div>
  );
}

export function AiCopyOf({ event }: { event: EventRef }) {
  const router = useRouter();
  const [shown, setShown] = useState<Shown>({ kind: "closed" });
  /** The request the page waits for: an answer to one before it, or to a closed one, is dropped. */
  const current = useRef(0);
  useEffect(
    () => () => {
      current.current += 1;
    },
    [],
  );

  // At its end the copy leaves the page, names and all. The clock is read each second, and no timer is
  // set for the hour: a computer that slept past the end wakes with the copy still on its screen.
  useEffect(() => {
    if (shown.kind !== "ready") return;
    const { until } = shown;
    const timer = setInterval(() => {
      if (Date.now() >= until) setShown({ kind: "refused", text: GONE });
    }, 1_000);
    return () => clearInterval(timer);
  }, [shown]);

  function refused(status: number) {
    if (status === 401) router.push("/login");
    setShown({ kind: "refused", text: refusal(status) });
  }

  /** Look for the copy until it is there, it is refused, or a minute has passed. */
  async function look(request: string, mine: number) {
    setShown({ kind: "waiting" });
    for (let i = 0; i < LOOKS; i++) {
      const res = await getJson(`/api/ai/copies/${request}`);
      if (current.current !== mine) return;
      if (res.status !== 200) return refused(res.status);
      const copy = res.body as AiCopy;
      if (copy.state === "ready") {
        const left = Date.parse(copy.kept_until) - res.now;
        return setShown({ kind: "ready", copy, until: Date.now() + left });
      }
      if (copy.state === "refused") {
        return setShown({ kind: "refused", text: REFUSED[copy.reason] ?? refusal(400) });
      }
      await new Promise((r) => setTimeout(r, LOOK_MS));
      if (current.current !== mine) return;
    }
    setShown({ kind: "late", request });
  }

  async function ask() {
    current.current += 1;
    const mine = current.current;
    setShown({ kind: "waiting" });
    const res = await postJson("/api/ai/copies", {
      agent_id: event.agent_id,
      event_id: event.event_id,
    });
    if (current.current !== mine) return;
    const request = (res.body as { request_id?: unknown } | undefined)?.request_id;
    if (res.status !== 202 || typeof request !== "string") return refused(res.status);
    await look(request, mine);
  }

  function close() {
    current.current += 1;
    setShown({ kind: "closed" });
  }

  if (shown.kind === "closed") {
    return (
      <Button
        variant="secondary"
        size="sm"
        translate="yes"
        className="w-fit"
        onClick={() => void ask()}
      >
        See what was sent to the AI
      </Button>
    );
  }
  return (
    <section
      aria-label="What was sent to the AI"
      translate="yes"
      className="mt-1 flex w-[min(44rem,calc(100vw-5rem))] flex-col gap-3 whitespace-normal rounded border border-line-strong bg-raised p-4 text-[13px]"
    >
      <FocusedTitle>What was sent to the AI</FocusedTitle>
      {shown.kind === "waiting" && (
        <output className="block">
          Wait: the AI's reader puts the names back, which takes some seconds.
        </output>
      )}
      {shown.kind === "late" && (
        <output className="block">
          The AI's reader has not answered in a minute. It may be stopped: the AI's page says so.
        </output>
      )}
      {shown.kind === "refused" && (
        <p role="alert" className="cg-refusal">
          {shown.text}
        </p>
      )}
      {shown.kind === "ready" && <CopyView copy={shown.copy} />}
      <div className="flex flex-wrap gap-2">
        {shown.kind === "late" && (
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              current.current += 1;
              void look(shown.request, current.current);
            }}
          >
            Look again
          </Button>
        )}
        <Button variant="ghost" size="sm" onClick={close}>
          Close
        </Button>
      </div>
    </section>
  );
}
