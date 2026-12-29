// What measure-alerts.test.ts tells of an agent's stored events (SPEC-040 §Operational §4): the
// production cycle over them, and counts. Every value it hands to `out` is a number, a boolean or
// a rule's id: no line, path, name or time of an event.
import { createClient } from "@clickhouse/client";
import pg from "pg";
import type { Config } from "../../src/config.js";
import { loadRules } from "../../src/detect/engine.js";
import { runDetectionCycle } from "../../src/detect/index.js";
import { RULES_WINDOWS_DIR, detectConfig, readsLine } from "../../test/helpers/detect.js";

export type Out = (event: string, fields: Record<string, number | boolean | string>) => void;

const EVENTS = `
  SELECT count() AS events, countIf(class_uid = 1007 AND activity_id = 1) AS starts,
         countIf(class_uid = 4001) AS connections, countIf(class_uid = 3002) AS logons
  FROM cges_events FINAL WHERE agent_id = {agent_id:UUID}`;

const LINES = `
  SELECT uniqExactIf(process_command_line, process_command_line != '') AS different_lines,
         countIf(process_kernel_record_unavailable) AS not_known,
         countIf(process_command_line = '' AND NOT process_kernel_record_unavailable) AS empty,
         countIf(process_cmd_line_redacted) AS hidden_in_part,
         countIf(process_cmd_line_possibly_truncated) AS cut
  FROM cges_events FINAL
  WHERE agent_id = {agent_id:UUID} AND class_uid = 1007 AND activity_id = 1`;

/** The one row of a query of counts over the agent's events. */
async function counts(
  config: Config,
  query: string,
  agentId: string,
): Promise<Record<string, number>> {
  const ch = createClient({
    url: config.INGEST_CH_URL,
    username: config.INGEST_CH_USER,
    password: config.INGEST_CH_PASSWORD,
    database: config.INGEST_CH_DB,
  });
  try {
    const rs = await ch.query({
      query,
      query_params: { agent_id: agentId },
      format: "JSONEachRow",
    });
    const [row] = await rs.json<Record<string, string | number>>();
    return Object.fromEntries(Object.entries(row ?? {}).map(([k, v]) => [k, Number(v)]));
  } finally {
    await ch.close();
  }
}

/**
 * Run the production cycle over `orgId`'s events until none is left, with the repository's rules,
 * and tell the counts of `agentId`'s events, lines and alerts. `minutes` is how long they took to
 * come. Returns how many events the agent stored and how many the cycles read.
 */
export async function reportAlerts(
  config: Config,
  orgId: string,
  agentId: string,
  minutes: number,
  out: Out,
): Promise<{ stored: number; evaluated: number }> {
  const events = await counts(config, EVENTS, agentId);
  out("measure_alerts_events", { minutes: Math.round(minutes * 10) / 10, ...events });
  out("measure_alerts_lines", await counts(config, LINES, agentId));

  // Every insert has returned, so no margin is needed (SPEC-018 §Operational §2).
  const rules = loadRules(RULES_WINDOWS_DIR);
  const cycle = { ...detectConfig(config, orgId), rules };
  let evaluated = 0;
  for (;;) {
    const pass = await runDetectionCycle(cycle);
    evaluated += pass.eventsEvaluated;
    if (pass.processedThrough === null) break;
  }

  const pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
  try {
    const { rows } = await pool.query<{ rule_id: string; alerts: string }>(
      `SELECT rule_id, count(*) AS alerts FROM alerts
        WHERE agent_id = $1 AND rule_id IS NOT NULL GROUP BY rule_id ORDER BY 2 DESC, 1`,
      [agentId],
    );
    const incidents = await pool.query<{ incidents: string }>(
      "SELECT count(*) AS incidents FROM incidents WHERE agent_id = $1",
      [agentId],
    );
    const overLine = new Set(rules.filter(readsLine).map((r) => r.id));
    for (const row of rows) {
      out("measure_alerts_rule", {
        rule: row.rule_id,
        reads_the_line: overLine.has(row.rule_id),
        alerts: Number(row.alerts),
        alerts_a_day: Math.round((Number(row.alerts) * 1440) / minutes),
      });
    }
    out("measure_alerts_done", {
      events_evaluated: evaluated,
      rules: rules.length,
      rules_over_the_line: overLine.size,
      rules_that_fired: rows.length,
      alerts: rows.reduce((n, r) => n + Number(r.alerts), 0),
      incidents: Number(incidents.rows[0]?.incidents ?? 0),
    });
  } finally {
    await pool.end();
  }
  return { stored: events.events ?? 0, evaluated };
}
