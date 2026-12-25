import type { AgentDetail } from "../../src/lib/api/agents";
import type { IncidentSilences, SilenceItem } from "../../src/lib/api/silence";
import { agentOf } from "./response";

// SPEC-036 Amendment 2026-12-25 §5 — an agent's silences and an incident's, as the api answers them.

/** A silence that lasts, with no goodbye before it and no alert. */
export function silenceOf(over: Partial<SilenceItem> = {}): SilenceItem {
  return {
    silent_since: "2026-12-24T08:00:00.000Z",
    resumed_at: null,
    ended: null,
    leaving: null,
    after_alert: false,
    alert_id: null,
    incident_id: null,
    ...over,
  };
}

/** A workstation, silent since 08:00 with no goodbye. */
export function silentAgent(over: Partial<AgentDetail> = {}): AgentDetail {
  return {
    ...agentOf(),
    last_seen: "2026-12-25T08:00:00.000Z",
    presence: "silent",
    host_kind: "workstation",
    ...over,
  };
}

/** The answer of an incident's silences, one agent for each of `silences`. */
export function incidentSilences(
  incidentId: string,
  silences: IncidentSilences["silences"],
  over: Partial<IncidentSilences> = {},
): IncidentSilences {
  return {
    incident_id: incidentId,
    total: silences.length,
    away: silences.filter((s) => s.resumed_at === null).length,
    silences,
    ...over,
  };
}
