import { EmptyState } from "@/components/incidents-table";
import { Timestamp } from "@/components/ui/badges";
import type { AgentItem } from "@/lib/api/agents";
import { duration } from "@/lib/api/overview";
import {
  type IncidentSilences,
  type SilenceItem,
  endingWords,
  goodbyeText,
  presenceAsksForLook,
  presenceWords,
} from "@/lib/api/silence";
import { cn } from "@/lib/utils";
import {
  CircleDashed,
  CircleHelp,
  CircleStop,
  HeartOff,
  HeartPulse,
  type LucideIcon,
  Moon,
  PowerOff,
} from "lucide-react";
import Link from "next/link";

// SPEC-036 Amendment 2026-12-25 §5: whether an agent is there, in words with a glyph of its own, so
// that neither rests on colour, and the silences, of an agent on its page and of an incident's
// agents on the incident's, each with how it ended.

const GLYPHS: Record<string, LucideIcon> = {
  reporting: HeartPulse,
  asleep: Moon,
  shut_down: PowerOff,
  stopped: CircleStop,
  silent: HeartOff,
  never: CircleDashed,
};

/** An agent's presence as the api read it. */
export function PresenceMark({ agent }: { agent: AgentItem }) {
  const Glyph = GLYPHS[agent.presence] ?? CircleHelp;
  const look = presenceAsksForLook(agent);
  return (
    <span
      data-testid="presence"
      className={cn(
        "inline-flex items-center gap-1.5 text-[12.5px]",
        look ? "font-semibold text-notice" : "font-medium",
      )}
    >
      <Glyph
        aria-hidden="true"
        className={cn("size-3.5 shrink-0", !look && "text-ink-muted")}
        strokeWidth={2.25}
      />
      {presenceWords(agent.presence).label}
    </span>
  );
}

/** Since when an agent that is away is away, or when one that is there was last heard: both are its
 *  last heartbeat. Nothing for one never heard. */
export function PresenceSince({
  agent,
  stacked = false,
}: {
  agent: AgentItem;
  stacked?: boolean;
}) {
  if (agent.last_seen === null) return null;
  return (
    <span className="text-[12px] text-ink-muted">
      {agent.presence === "reporting" ? "last heard" : "since"}{" "}
      <Timestamp value={agent.last_seen} stacked={stacked} />
    </span>
  );
}

/** How long a silence was, in seconds; `null` for one that lasts. */
function lengthOf(silence: SilenceItem): number | null {
  if (silence.resumed_at === null) return null;
  return (Date.parse(silence.resumed_at) - Date.parse(silence.silent_since)) / 1000;
}

/** The two ends of a silence, how it ended, and what came before it. */
function SilenceCells({ silence, lastSeen }: { silence: SilenceItem; lastSeen?: string | null }) {
  const { label, note } = endingWords(silence, lastSeen);
  return (
    <>
      <td className="w-[1%]">
        <Timestamp value={silence.silent_since} stacked />
      </td>
      <td className="w-[1%] whitespace-nowrap">
        {silence.resumed_at === null ? (
          <span className="text-ink-faint">—</span>
        ) : (
          <>
            <Timestamp value={silence.resumed_at} stacked />
            <span className="block text-[12px] text-ink-muted">
              {" after "}
              {duration(lengthOf(silence))}
            </span>
          </>
        )}
      </td>
      <td className="min-w-[15rem] max-w-[24rem]">
        <span className={silence.ended === "reached_again" ? "font-medium" : "font-semibold"}>
          {label}
        </span>
        {note !== null && <span className="block text-[12px] text-ink-muted"> {note}</span>}
      </td>
      <td className="min-w-[11rem] max-w-[16rem]">
        {goodbyeText(silence.leaving)}
        {silence.after_alert && (
          <span className="block text-[12px] text-ink-muted">
            {" "}
            An alert of a detection rule, Medium or higher, came in the hour before.
          </span>
        )}
      </td>
    </>
  );
}

/** An agent's last silences, the latest first, each with what it raised; `lastSeen` is when the
 *  agent was last heard. */
export function SilencesTable({
  items,
  lastSeen,
}: {
  items: SilenceItem[];
  lastSeen: string | null;
}) {
  if (items.length === 0) return <EmptyState testId="silences-empty">No silences.</EmptyState>;
  return (
    <div className="cg-panel overflow-x-auto">
      <table className="cg-table">
        <thead>
          <tr>
            <th>Silent from</th>
            <th>Back</th>
            <th>How it ended</th>
            <th>Before it</th>
            <th>Raised</th>
          </tr>
        </thead>
        <tbody>
          {items.map((s) => (
            <tr key={s.silent_since} data-testid="silence-row">
              <SilenceCells silence={s} lastSeen={lastSeen} />
              <td className="w-[1%] whitespace-nowrap">
                {s.alert_id === null ? (
                  <span className="text-ink-muted">No alert</span>
                ) : (
                  <span className="flex flex-col gap-0.5">
                    <Link href={`/alerts/${s.alert_id}`} className="cg-link w-fit">
                      Alert
                    </Link>
                    <Link href={`/incidents/${s.incident_id}`} className="cg-link w-fit">
                      Incident
                    </Link>
                  </span>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** How many of an incident's agents are back. */
function summaryOf({ total, away }: IncidentSilences): string {
  if (total === 1) return away === 1 ? "The agent is still away." : "The agent is back.";
  if (away === 0) return `All ${total} agents are back.`;
  if (away === total) return `None of the ${total} agents is back.`;
  return `${away} of ${total} agents ${away === 1 ? "is" : "are"} still away.`;
}

/** The agents a silence's incident stands for, one or a group, those still away first, each a link
 *  to its page. */
export function IncidentAgents({ silences }: { silences: IncidentSilences }) {
  const { total, silences: listed } = silences;
  return (
    <>
      <p data-testid="silences-summary" className="text-[13px]">
        {summaryOf(silences)}
        {total > listed.length && ` The first ${listed.length} are listed.`}
      </p>
      <div className="cg-panel overflow-x-auto">
        <table className="cg-table">
          <thead>
            <tr>
              <th>Agent</th>
              <th>Silent from</th>
              <th>Back</th>
              <th>How it ended</th>
              <th>Before it</th>
            </tr>
          </thead>
          <tbody>
            {listed.map((s) => (
              <tr key={s.agent_id} data-testid="silence-row">
                <td className="min-w-[10rem]">
                  <Link
                    translate="no"
                    href={`/agents/${s.agent_id}`}
                    className={
                      s.hostname === null ? "cg-link cg-data text-[11px]" : "cg-link font-semibold"
                    }
                  >
                    {s.hostname ?? s.agent_id}
                  </Link>
                </td>
                <SilenceCells silence={s} />
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}
