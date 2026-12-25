import { scoreAlert } from "../detect/scorer.js";

/**
 * SPEC-036 §Data contracts §1 and its Amendment 2026-12-25 §2 — the two built-in rules (ADR-0012
 * Amendment 2026-12-18), which ingest raises from the state it holds. Neither is in the rule catalog,
 * so no suppression names one and no rule state turns one off (§Operational §6).
 */
export interface BuiltInRule {
  id: "cg.agent_silent" | "cg.agent_stopped";
  /** The alert's title and its incident's, for one agent and for `n` at once. */
  title: string;
  titleOf: (n: number) => string;
  severityId: number;
  heuristicScore: number;
  finalScore: number;
}

/** Impair Defenses: Disable or Modify Tools. */
export const BUILT_IN_MITRE = { tactics: ["defense-evasion"], techniques: ["T1562.001"] };

export const AGENT_SILENT: BuiltInRule = {
  id: "cg.agent_silent",
  title: "Agent stopped reporting",
  titleOf: (n) => `${n} agents stopped reporting at once`,
  severityId: 3,
  heuristicScore: 0.6,
  finalScore: scoreAlert({ heuristicScore: 0.6 }),
};

export const AGENT_STOPPED: BuiltInRule = {
  id: "cg.agent_stopped",
  title: "Agent stopped while the computer was on",
  titleOf: (n) => `${n} agents were stopped at once`,
  severityId: 4,
  heuristicScore: 0.8,
  finalScore: scoreAlert({ heuristicScore: 0.8 }),
};

/** How long an agent that said nothing is silent before it is raised (Open question 1: a constant). */
export const SILENCE_THRESHOLD_MINUTES = 15;
/** The same for one that said `stop`: an upgrade stops the service for less. */
export const STOP_THRESHOLD_MINUTES = 5;
