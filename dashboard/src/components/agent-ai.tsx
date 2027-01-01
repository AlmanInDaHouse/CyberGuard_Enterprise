"use client";

import { CountsByReason } from "@/components/ai-facts";
import { type AgentNotRated, OTHER_PLATFORM, reasonText } from "@/lib/api/ai";
import { getJson } from "@/lib/client-post";
import { useEffect, useState } from "react";

/** Whether the events with no command line are so many that the agent is an old one: at least 10,
 *  and half of those that the page warns of (SPEC-039 §Operational §11). */
function oldAgent(unavailable: number, total: number): boolean {
  return unavailable >= 10 && unavailable * 2 >= total;
}

function isAnswer(body: unknown): body is AgentNotRated {
  const b = body as Partial<AgentNotRated> | null | undefined;
  return (
    typeof b?.total === "number" &&
    typeof b.days === "number" &&
    typeof b.not_rated === "object" &&
    b.not_rated !== null
  );
}

/** SPEC-039 §Operational §11: the warning that events of this computer were not rated by the AI in
 *  the last 7 days, with why. It is asked for once the page is shown; until it comes, and when it
 *  does not, there is none. The events of another platform than Windows say nothing against the
 *  computer: they are out of the warning, and the page says so in a sentence of its own (SPEC-042
 *  §Data contracts §6). */
export function AgentAiWarning({ agentId }: { agentId: string }) {
  const [counts, setCounts] = useState<AgentNotRated | null>(null);
  useEffect(() => {
    let left = false;
    const timer = setTimeout(async () => {
      const res = await getJson(`/api/ai/agents/${agentId}`);
      if (!left && res.status === 200 && isAnswer(res.body)) setCounts(res.body);
    }, 0);
    return () => {
      left = true;
      clearTimeout(timer);
    };
  }, [agentId]);
  if (counts === null) return null;
  const { [OTHER_PLATFORM]: ofAnother = 0, ...warned } = counts.not_rated;
  const total = counts.total - ofAnother;
  return (
    <>
      {ofAnother > 0 && <p className="text-ink-muted">{reasonText(OTHER_PLATFORM)}</p>}
      {total > 0 && (
        <div data-testid="agent-not-rated" className="cg-notice">
          <p>
            <strong>
              The AI did not rate {total.toLocaleString("en-US")} event{total === 1 ? "" : "s"} of
              this computer in the last {counts.days} days.
            </strong>{" "}
            The rules read them all the same.
          </p>
          <CountsByReason counts={warned} />
          {oldAgent(warned.unavailable ?? 0, total) && (
            <p>
              So many with no command line say that this computer's agent is an old one: update it,
              and the AI can rate what its programs do.
            </p>
          )}
        </div>
      )}
    </>
  );
}
