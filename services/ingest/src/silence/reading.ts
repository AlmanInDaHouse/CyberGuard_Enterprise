import type { HostState } from "../schemas.js";

/**
 * SPEC-036 Amendment 2026-12-25 §3 — what an accepted request writes of the agent's silences, in
 * the statement that writes `last_seen`: the computer's kind, kept when the request does not say
 * it; the goodbye, which is the last request's alone; and, when the request comes 5 minutes or more
 * after the previous one, how that silence ended, with its two ends and the goodbye before it, for
 * the scan to take.
 *
 * The silence is measured by the database's clock and compared there with the two counts of the
 * request, so that no clock of the endpoint is trusted and no `last_seen` passes through a `Date`.
 * The columns are read from the row the update changes, not from a subquery of `agents`: an update
 * that waited for the row's lock reads them as they are then.
 */

/** The silence so far: from the previous request to this one, in seconds. */
const LENGTH = "extract(epoch FROM now() - last_seen)";

/** The parameters `silenceColumns` refers to, in its order. */
export function silenceValues(state: HostState | null): unknown[] {
  return [
    state?.kind ?? null,
    state?.leaving ?? null,
    state?.windows_seconds ?? null,
    state?.agent_seconds ?? null,
  ];
}

/** The assignments, for an `UPDATE agents` whose parameters from `$first` on are `silenceValues`. */
export function silenceColumns(first: number): string {
  const [kind, leaving, windows, agent] = [
    `$${first}::text`,
    `$${first + 1}::text`,
    `$${first + 2}::bigint`,
    `$${first + 3}::bigint`,
  ];
  // The minute covers a request slow on its way.
  const reading = `CASE WHEN ${windows} IS NULL THEN 'unknown'
                        WHEN ${windows} < ${LENGTH} THEN 'windows_started'
                        WHEN ${LENGTH} - ${agent} > 60 THEN 'agent_started'
                        ELSE 'reached_again' END`;
  // A reading the scan has not taken gives way to the next, unless it is an `agent_started`, which
  // raises an alert: that one gives way to another `agent_started` alone.
  const ended = `now() - last_seen >= interval '5 minutes'
                 AND (last_silence_taken IS NOT FALSE OR last_silence_ended <> 'agent_started'
                      OR ${reading} = 'agent_started')`;
  const set = (column: string, value: string) =>
    `${column} = CASE WHEN ${ended} THEN ${value} ELSE ${column} END`;
  return [
    `host_kind = COALESCE(${kind}, host_kind)`,
    `leaving = ${leaving}`,
    set("last_silence_since", "last_seen"),
    set("last_silence_until", "now()"),
    set("last_silence_leaving", "leaving"),
    set("last_silence_ended", reading),
    set("last_silence_taken", "false"),
  ].join(", ");
}
