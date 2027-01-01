import type { AgentItem } from "./agents";

// SPEC-036 Amendment 2026-12-25 §5 — the silent agents as the dashboard words them: whether an agent
// is there, how a silence ended, whether a computer counts as always on, and the two rules that no
// rule file holds. The api answers codes; the words are here, for the pages and the forms alike.

/** A silence of an agent, as the api answers it: its two ends, how it ended (`null` while it lasts),
 *  what the agent had said, whether an alert of a rule file came before it, and what it raised. */
export interface SilenceItem {
  silent_since: string;
  resumed_at: string | null;
  ended: string | null;
  leaving: string | null;
  after_alert: boolean;
  alert_id: string | null;
  incident_id: string | null;
}

/** An answer of `GET /v1/incidents/:id/silences`: the agents of a silence's incident, those still
 *  away first, at most 200 of the `total`. */
export interface IncidentSilences {
  incident_id: string;
  total: number;
  away: number;
  silences: (SilenceItem & { agent_id: string; hostname: string | null })[];
}

/** A name, and what it means when the name does not say it whole. */
interface Words {
  label: string;
  note: string | null;
}

const PRESENCES: Readonly<Record<string, Words>> = {
  reporting: { label: "Reporting", note: null },
  asleep: {
    label: "Asleep",
    note: "The agent said the computer was going to sleep. Some laptops say so as soon as their screen turns off, and may go on reporting.",
  },
  shut_down: {
    label: "Shut down",
    note: "The agent said the computer was shutting down or restarting.",
  },
  stopped: {
    label: "Agent stopped",
    note: "The agent's service was told to stop, or ended itself. A High alert is raised for one that is not back in 5 minutes.",
  },
  silent: {
    label: "Silent without a goodbye",
    note: "The agent stopped reporting and gave no reason: the computer may have lost its power or its network, or someone may have ended the agent.",
  },
  never: {
    label: "Never reported",
    note: "The agent enrolled, and no heartbeat of it has arrived.",
  },
};

/** An agent's presence, by the api's code. */
export function presenceWords(presence: string): Words {
  return PRESENCES[presence] ?? { label: presence, note: null };
}

/** The server reads an end from two counts the agent sends (§3), so the words say what they show and
 *  no more: a process that was suspended, or one ended and back within a minute, counts as one that
 *  never stopped. */
const ENDINGS: Readonly<Record<string, Words>> = {
  reached_again: {
    label: "Back, with no restart seen",
    note: "By the agent's own count, neither it nor the computer had started again. The computer may have been asleep or without a network; an agent that was paused, or ended and started again within a minute of its last heartbeat, reads the same.",
  },
  windows_started: {
    label: "Back after the computer started",
    note: "The computer had been off, or was restarted.",
  },
  agent_started: {
    label: "Back after the agent started again",
    note: "The computer had not stopped, but the agent had: someone stopped it or ended it, it crashed, or it was updated.",
  },
  unknown: {
    label: "Back, not known how",
    note: "The agent did not say, or the server missed its return.",
  },
};

/** How a silence ended, by the api's code. One without an end lasts, unless its agent was heard
 *  after it began (`lastSeen`, where the page knows it): the server records the end at its next
 *  scan. */
export function endingWords(
  silence: Pick<SilenceItem, "ended" | "silent_since">,
  lastSeen: string | null = null,
): Words {
  const { ended, silent_since } = silence;
  if (ended !== null) return ENDINGS[ended] ?? { label: ended, note: null };
  if (lastSeen !== null && Date.parse(lastSeen) > Date.parse(silent_since)) {
    return { label: "Back", note: "The server records how it ended within a minute or so." };
  }
  return { label: "Still silent", note: null };
}

const GOODBYES: Readonly<Record<string, string>> = {
  stop: "Said its service was stopping",
  shutdown: "Said the computer was shutting down",
  suspend: "Said the computer was going to sleep",
};

/** What the agent had said in its last request before a silence. */
export function goodbyeText(leaving: string | null): string {
  return leaving === null ? "Said nothing" : (GOODBYES[leaving] ?? leaving);
}

const KINDS: Readonly<Record<string, string>> = { server: "Server", workstation: "Workstation" };

/** What kind of computer an agent said it runs on. */
export function kindLabel(kind: string | null): string {
  return kind === null ? "Kind not said" : (KINDS[kind] ?? kind);
}

type Marked = Pick<AgentItem, "always_on" | "host_kind">;

/** Whether the computer counts as always on: an admin's word for it, or else a server (§2). */
export function alwaysOn(agent: Marked): boolean {
  return agent.always_on ?? agent.host_kind === "server";
}

/** Who is told of a silence that raises no alert (§4): nobody, where no email is configured. */
export const SUMMARY_NOTE =
  "The daily summary email, sent only when the server has email set up, lists it if it is still going on then, an hour or more after it began.";

/** The same in words, with why, and what its silence then does. */
export function alwaysOnWords(agent: Marked): { counts: string; note: string } {
  const on = alwaysOn(agent);
  const why =
    agent.always_on !== null
      ? "an admin marked it so"
      : agent.host_kind === null
        ? "its agent has not said what kind of computer it is"
        : `it is a ${agent.host_kind}`;
  return {
    counts: `${on ? "Counts" : "Does not count"} as always on: ${why}.`,
    note: on
      ? "If it goes silent for 15 minutes without giving a reason, an alert is raised."
      : `If it goes silent without giving a reason, that alone raises no alert. ${SUMMARY_NOTE}`,
  };
}

/** A presence that asks for a look: an agent stopped, or a computer that should never be off and
 *  said nothing. */
export function presenceAsksForLook(agent: Marked & Pick<AgentItem, "presence">): boolean {
  return agent.presence === "stopped" || (agent.presence === "silent" && alwaysOn(agent));
}

/** A built-in rule's id (ADR-0012 Amendment 2026-12-18): the server raises its alerts itself, from
 *  an agent's silence, so they have no source event and no page of a rule holds it. */
const BUILT_IN = /^cg[.][a-z0-9_]+$/;

export function isBuiltInRule(ruleId: string | null): ruleId is string {
  return ruleId !== null && BUILT_IN.test(ruleId);
}

const BUILT_IN_TITLES: Readonly<Record<string, string>> = {
  "cg.agent_silent": "Agent stopped reporting",
  "cg.agent_stopped": "Agent stopped while the computer was on",
};

/** A built-in rule's title, which the api's catalog does not hold. */
export function builtInTitle(ruleId: string): string {
  return BUILT_IN_TITLES[ruleId] ?? ruleId;
}

/** How many agents an alert or an incident of a built-in rule stands for: the number that ingest
 *  writes first in the title of a group's (`services/ingest/src/silence/rules.ts`), or one. */
export function agentsAtOnce(title: string): number {
  const n = /^([0-9]+) agents /.exec(title)?.[1];
  return n === undefined ? 1 : Number(n);
}

/** Why an alert of a built-in rule, for `agents` of them, has no source event. */
export function noEventReason(agents: number): string {
  const [agent, computer] = agents === 1 ? ["agent's", "computer's"] : ["agents'", "computers'"];
  return `the server raised this alert itself, from the ${agent} silence, so there is no event of the ${computer} to show.`;
}
