"use client";

import { CountsByReason } from "@/components/ai-facts";
import type { AgentNotRated } from "@/lib/api/ai";
import { getJson } from "@/lib/client-post";
import { useEffect, useState } from "react";

/** Whether the events with no command line are so many that the agent is an old one: at least 10,
 *  and half of those not rated (SPEC-039 §Operational §11). */
function oldAgent({ total, not_rated }: AgentNotRated): boolean {
  const unavailable = not_rated.unavailable ?? 0;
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
 *  does not, there is none. */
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
  if (counts === null || counts.total === 0) return null;
  const { total, days } = counts;
  return (
    <div data-testid="agent-not-rated" className="cg-notice">
      <p>
        <strong>
          The AI did not rate {total.toLocaleString("en-US")} event{total === 1 ? "" : "s"} of this
          computer in the last {days} days.
        </strong>{" "}
        The rules read them all the same.
      </p>
      <CountsByReason counts={counts.not_rated} />
      {oldAgent(counts) && (
        <p>
          So many with no command line say that this computer's agent is an old one: update it, and
          the AI can rate what its programs do.
        </p>
      )}
    </div>
  );
}
