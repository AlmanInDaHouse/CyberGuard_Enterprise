import type { FastifyInstance } from "fastify";
import pg from "pg";
import type { Config } from "../../src/config.js";
import { type AuditRow, auditRowsOf, chClient, queryString } from "./explorer.js";
import { ensureAgent, insertAlertRow, insertIncidentRow } from "./read-schema.js";

/**
 * SPEC-041 — the command lines' harness: process starts with a line and its markers in
 * `cges_events`, alerts and incidents that cite them at the events' own time, and the three routes.
 * A line here is harmless text with a marked word.
 */

/** §Data contracts §2: what the routes answer of an event. */
export interface CommandLine {
  agent_id: string;
  event_id: string;
  event_time: string;
  state: "line" | "unknown" | "empty";
  command_line: string | null;
  redacted: boolean;
  possibly_truncated: boolean;
}

/** One `cges_events` row: a process's start whose line the agent knew, unless it says otherwise. */
export interface LineRow {
  eventId: string;
  agentId: string;
  orgId: string;
  /** ClickHouse's literal, `YYYY-MM-DD HH:MM:SS.nnnnnnnnn`. */
  time: string;
  line?: string;
  redacted?: boolean;
  truncated?: boolean;
  /** The agent had no record of the line. */
  unknown?: boolean;
  classUid?: number;
  activityId?: number;
  /** Further columns, set over the others. */
  columns?: Record<string, unknown>;
}

/** Insert `rows` in one insert. */
export async function insertLines(config: Config, rows: LineRow[]): Promise<void> {
  const ch = chClient(config);
  try {
    await ch.insert({
      table: "cges_events",
      values: rows.map((r) => ({
        agent_id: r.agentId,
        org_id: r.orgId,
        event_id: r.eventId,
        class_uid: r.classUid ?? 1007,
        activity_id: r.activityId ?? 1,
        process_pid: 4321,
        process_uid: "uid-line",
        process_name: "probe.exe",
        image_file_name: "C:\\Probe\\probe.exe",
        time: r.time,
        process_command_line: r.line ?? "",
        process_cmd_line_redacted: r.redacted ?? false,
        process_cmd_line_possibly_truncated: r.truncated ?? false,
        process_kernel_record_unavailable: r.unknown ?? false,
        ...r.columns,
      })),
      format: "JSONEachRow",
    });
  } finally {
    await ch.close();
  }
}

/** An alert of `agentId` that cites `sourceEvents`, its `event_time` as detection writes it: the
 *  second of the event that raised it. */
export async function alertCiting(
  config: Config,
  a: { orgId: string; agentId: string; sourceEvents: string[]; time: string; ruleId?: string },
): Promise<string> {
  const alertId = globalThis.crypto.randomUUID();
  await ensureAgent(config, a.agentId, a.orgId);
  await insertAlertRow(config, {
    alertId,
    agentId: a.agentId,
    orgId: a.orgId,
    ruleId: a.ruleId,
    sourceEvents: a.sourceEvents,
  });
  await inPostgres(config, "UPDATE ingest.alerts SET event_time = $2 WHERE alert_id = $1", [
    alertId,
    `${a.time.slice(0, 19)}Z`,
  ]);
  return alertId;
}

/** An alert that cites no event, as ingest raises one for an agent gone silent (SPEC-036). */
export const uncitingAlert = (
  config: Config,
  a: { orgId: string; agentId: string; time: string },
) => alertCiting(config, { ...a, sourceEvents: [], ruleId: "cg.agent_silent" });

export async function incidentOf(
  config: Config,
  i: { orgId: string; agentId: string; alertIds: string[] },
): Promise<string> {
  const incidentId = globalThis.crypto.randomUUID();
  await insertIncidentRow(config, { incidentId, ...i });
  return incidentId;
}

/** One statement in the suite's Postgres, as its administrator: its rows. */
export async function inPostgres(
  config: Config,
  text: string,
  values: unknown[] = [],
): Promise<Record<string, unknown>[]> {
  const client = new pg.Client({ connectionString: config.API_PG_URL });
  await client.connect();
  try {
    return (await client.query(text, values)).rows;
  } finally {
    await client.end();
  }
}

/** One of the three routes' paths, with its query string. */
export const alertLines = (id: string) => `/v1/alerts/${id}/command-lines`;
export const incidentLines = (id: string) => `/v1/incidents/${id}/command-lines`;
export const eventLine = (id: string, params: Record<string, string | string[]>) =>
  `/v1/events/${id}/command-line?${queryString(params)}`;

/** A GET of `url` as `token`'s session, or with none. */
export function read(app: FastifyInstance, token: string | null, url: string) {
  return app.inject({
    method: "GET",
    url,
    ...(token === null ? {} : { cookies: { cgsess: token } }),
    remoteAddress: "198.51.100.41",
  });
}

/** The `command_line.read` rows of `userId`, in their order. */
export async function readingsOf(config: Config, userId: string): Promise<AuditRow[]> {
  return (await auditRowsOf(config, userId)).filter((r) => r.action === "command_line.read");
}
