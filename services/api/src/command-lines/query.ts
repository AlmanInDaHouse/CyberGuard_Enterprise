import type { ClickHouseClient } from "@clickhouse/client";
import { FINAL_EXCEPTION_AS_ROW, clickHouseRows } from "../clickhouse-rows.js";
import { limitSettings } from "../explore/query.js";
import { EXPLORE_LIMITS } from "../explore/routes.js";
import { fromStore } from "../stores.js";

/**
 * SPEC-041 §Operational §4 — the one read of the command lines: a fixed statement on the view
 * `process_command_lines`, whose rows are the starts of processes, each value a typed parameter. No
 * search reaches it, and no parameter of a request is a text to look for in a line (ADR-0015
 * Amendment 2026-12-29).
 */

/** §Data contracts §2: what a route answers of an event. */
export interface CommandLine {
  agent_id: string;
  event_id: string;
  event_time: string;
  state: "line" | "unknown" | "empty";
  command_line: string | null;
  redacted: boolean;
  possibly_truncated: boolean;
}

/** §Data contracts §2: the most items of an answer. */
export const MAX_LINES = 500;

/** The events to read: one agent's, by their ids, within a span of time, both ends in it, each
 *  written as ClickHouse's literal. The span is what keeps the read to a part of the table, which is
 *  ordered by time. */
export interface CitedEvents {
  agentId: string;
  eventIds: string[];
  from: string;
  to: string;
}

/** The drill's order (SPEC-010 §Operational §2), which compares an event's id as text. An alias named
 *  like a column would stand for it in the filter. */
const STATEMENT = `
  SELECT toString(agent_id) AS l_agent, toString(event_id) AS l_event, toString(time) AS l_time,
         process_command_line AS l_text, process_cmd_line_redacted AS l_redacted,
         process_cmd_line_possibly_truncated AS l_truncated,
         process_kernel_record_unavailable AS l_unknown
  FROM process_command_lines
  WHERE org_id = {org:String}
    AND agent_id = {agent:UUID}
    AND time >= {from:DateTime64(9, 'UTC')} AND time <= {to:DateTime64(9, 'UTC')}
    AND event_id IN ({ids:Array(UUID)})
  ORDER BY time ASC, l_event ASC
  LIMIT {rows:UInt32}
`;

interface Row {
  l_agent: string;
  l_event: string;
  l_time: string;
  l_text: string;
  l_redacted: boolean;
  l_truncated: boolean;
  l_unknown: boolean;
}

/** A stored text is shown whatever the marker beside it says, so that an agent cannot hide a line it
 *  sent behind "not known". */
function commandLineOf(r: Row): CommandLine {
  const state = r.l_text !== "" ? "line" : r.l_unknown ? "unknown" : "empty";
  return {
    agent_id: r.l_agent,
    event_id: r.l_event,
    event_time: r.l_time,
    state,
    command_line: state === "line" ? r.l_text : null,
    redacted: r.l_redacted,
    possibly_truncated: r.l_truncated,
  };
}

/**
 * The lines of `events`, the first `MAX_LINES` in the drill's order, and whether there were others.
 * An event delivered twice comes once by the setting `final`: ClickHouse ignores the keyword on a
 * view. The query's id is the request's. Any failure is the store's, one of the explorer's limits
 * and an answer that cannot be read among them.
 */
export async function readCommandLines(
  ch: ClickHouseClient,
  orgId: string,
  events: CitedEvents,
  queryId: string,
): Promise<{ items: CommandLine[]; more: boolean }> {
  if (events.eventIds.length === 0) return { items: [], more: false };
  const rows = await fromStore(async () =>
    clickHouseRows<Row>(
      await ch.query({
        query: STATEMENT,
        query_params: {
          org: orgId,
          agent: events.agentId,
          from: events.from,
          to: events.to,
          ids: events.eventIds,
          rows: MAX_LINES + 1,
        },
        query_id: queryId,
        format: "JSONEachRow",
        clickhouse_settings: { ...FINAL_EXCEPTION_AS_ROW, ...limitSettings(EXPLORE_LIMITS) },
      }),
    ),
  );
  return { items: rows.slice(0, MAX_LINES).map(commandLineOf), more: rows.length > MAX_LINES };
}
