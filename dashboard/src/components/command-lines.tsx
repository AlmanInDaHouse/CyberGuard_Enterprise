"use client";

import { LineText } from "@/components/line-text";
import { Button } from "@/components/ui/button";
import { type EventRef, markKey } from "@/lib/api/ai";
import {
  type CommandLine,
  NO_LINE,
  NO_TEXT,
  asLine,
  asLines,
  eventLinePath,
  linesRefusal,
} from "@/lib/api/command-lines";
import { getJson } from "@/lib/client-post";
import { useRouter } from "next/navigation";
import { type ReactNode, createContext, useContext, useState } from "react";

// SPEC-041 §Operational §6: the command line, shown to an analyst or an admin who asks for it. No page
// asks when it opens, nor when it is read again: each answer is a row of the audit log, which says that
// somebody chose to look. The text is held here alone, and *Hide* or leaving the page drops it.

type Shown<T> =
  | { kind: "closed" }
  | { kind: "waiting" }
  | { kind: "refused"; text: string }
  | { kind: "ready"; data: T };

/** One button's reading of `path`: a press asks, and the next one hides what came. `read` gives what
 *  an answer holds, or null when it is a refusal. */
function useReading<T>(
  path: string,
  read: (status: number, body: unknown) => T | null,
  offered = true,
) {
  const router = useRouter();
  const [shown, setShown] = useState<Shown<T>>({ kind: "closed" });
  // A page read again for a role that may not look drops what it held, and does not only cover it: the
  // role given back would show it with no request, and so with no row of the audit log.
  if (!offered && shown.kind !== "closed") setShown({ kind: "closed" });

  async function press() {
    if (shown.kind === "ready") {
      setShown({ kind: "closed" });
      return;
    }
    setShown({ kind: "waiting" });
    const res = await getJson(path);
    if (res.status === 401) router.push("/login");
    const data = read(res.status, res.body);
    setShown(
      data === null ? { kind: "refused", text: linesRefusal(res.status) } : { kind: "ready", data },
    );
  }
  return { shown, press };
}

/** The button, and what the page says while the answer has not come or when it is a refusal. `of`
 *  tells one row's button from another's. */
function Ask({
  shown,
  what,
  of = "",
  onPress,
}: {
  shown: Shown<unknown>;
  what: "command line" | "command lines";
  of?: string;
  onPress: () => Promise<void>;
}) {
  const label = `${shown.kind === "ready" ? "Hide" : "Show"} ${what}`;
  return (
    <>
      <Button
        variant="secondary"
        size="sm"
        translate="yes"
        aria-label={`${label}${of}`}
        className="w-fit"
        disabled={shown.kind === "waiting"}
        onClick={() => void onPress()}
      >
        {label}
      </Button>
      {shown.kind === "waiting" && (
        <output translate="yes" className="cg-quiet block text-[12px]">
          Reading…
        </output>
      )}
      {shown.kind === "refused" && (
        <p role="alert" translate="yes" className="cg-refusal">
          {shown.text}
        </p>
      )}
    </>
  );
}

function Quiet({ children }: { children: ReactNode }) {
  return (
    <p translate="yes" className="cg-quiet text-[12px]">
      {children}
    </p>
  );
}

/** Lines are no part of what is sealed (§Scope), which an incident's page says beside them. */
const NOT_EVIDENCE = "Command lines are in neither the forensic export nor the report.";

/** The clipboard gets the text as the api gave it: a page that changed it would not say what ran. */
function CopyLine({ line }: { line: string }) {
  const [said, setSaid] = useState("");
  async function copy() {
    try {
      await navigator.clipboard.writeText(line);
      setSaid("Copied.");
    } catch {
      setSaid("The browser did not let the page copy it.");
    }
  }
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px] text-ink-muted">
      <Button variant="secondary" size="sm" onClick={() => void copy()}>
        Copy
      </Button>
      <span>Whoever started the program wrote this text: do not paste it in a console.</span>
      <output className="font-semibold text-ink">{said}</output>
    </div>
  );
}

/** An event's line with its markers, or why it has no text. */
function LineView({ line }: { line: CommandLine }) {
  if (line.state !== "line") return <Quiet>{NO_TEXT[line.state]}</Quiet>;
  return (
    <div
      data-testid="command-line"
      translate="yes"
      className="flex w-full max-w-[52rem] flex-col gap-1.5 whitespace-normal"
    >
      {line.redacted && (
        <p className="text-[12px] font-semibold">
          Something in this line was hidden: it looked like a password or a key.
        </p>
      )}
      {line.possibly_truncated && (
        <p className="text-[12px] font-semibold">This line may be cut: its end may be missing.</p>
      )}
      <LineText line={line.command_line ?? ""} />
      <CopyLine line={line.command_line ?? ""} />
    </div>
  );
}

/** The lines that a page's one button has read. */
interface Read {
  lines: ReadonlyMap<string, CommandLine>;
  more: boolean;
  /** The events the page had then: a page read again can have others. */
  asked: ReadonlySet<string>;
}

const LinesContext = createContext<Read | null>(null);

/** The part of a page whose events' lines one button asks for, all at once: `events`, and what shows
 *  them. `path` is the handler's; without `offered` there is no button, and nothing is asked. */
export function CommandLines({
  path,
  offered,
  events,
  ofIncident = false,
  children,
}: {
  path: string;
  offered: boolean;
  events: readonly EventRef[];
  ofIncident?: boolean;
  children: ReactNode;
}) {
  const { shown, press } = useReading<Read>(
    path,
    (status, body) => {
      const answer = status === 200 ? asLines(body) : null;
      if (answer === null) return null;
      return {
        lines: new Map(answer.items.map((l) => [markKey(l), l])),
        more: answer.more,
        asked: new Set(events.map(markKey)),
      };
    },
    offered,
  );
  const read = shown.kind === "ready" ? shown.data : null;
  return (
    <LinesContext.Provider value={read}>
      {offered && (
        <div className="flex flex-col items-start gap-1.5">
          <Ask shown={shown} what="command lines" onPress={press} />
          {read?.lines.size === 0 && <Quiet>{NO_LINE}</Quiet>}
          {read?.more && (
            <Quiet>
              The first {read.lines.size} are shown, and there are more: read the others one by one
              in {ofIncident ? "the Timeline tab" : "the explorer, the page Events"}.
            </Quiet>
          )}
          {read !== null && read.lines.size > 0 && ofIncident && <Quiet>{NOT_EVIDENCE}</Quiet>}
        </div>
      )}
      {children}
    </LinesContext.Provider>
  );
}

/** The place of one event's line in that part. When no event has one, the part says it once. */
export function CommandLineOf({ event }: { event: EventRef }) {
  const read = useContext(LinesContext);
  if (read === null || read.lines.size === 0) return null;
  const key = markKey(event);
  const line = read.lines.get(key);
  if (line !== undefined) return <LineView line={line} />;
  if (!read.asked.has(key)) return <Quiet>It came after the command lines were read.</Quiet>;
  return <Quiet>{read.more ? "Not among the first that are shown." : NO_LINE}</Quiet>;
}

/** What names a process's start, as a row of events has it. */
interface StartRow extends EventRef {
  event_time: string;
  process_name: string | null;
  process_pid: number | null;
}

/** The button of one process's start, in the explorer and in an incident's *Timeline* tab, and its
 *  line. */
export function EventCommandLine({
  event,
  ofIncident = false,
}: { event: StartRow; ofIncident?: boolean }) {
  const { shown, press } = useReading<{ line: CommandLine | null }>(
    eventLinePath(event),
    (status, body) => {
      if (status === 404) return { line: null };
      const line = status === 200 ? asLine(body) : null;
      return line === null ? null : { line };
    },
  );
  const of = ` of ${event.process_name || "a program without a name"}, PID ${event.process_pid ?? "—"}`;
  return (
    <div className="flex flex-col items-start gap-1.5">
      <Ask shown={shown} what="command line" of={of} onPress={press} />
      {shown.kind === "ready" &&
        (shown.data.line === null ? <Quiet>{NO_LINE}</Quiet> : <LineView line={shown.data.line} />)}
      {shown.kind === "ready" && shown.data.line?.state === "line" && ofIncident && (
        <Quiet>{NOT_EVIDENCE}</Quiet>
      )}
    </div>
  );
}
