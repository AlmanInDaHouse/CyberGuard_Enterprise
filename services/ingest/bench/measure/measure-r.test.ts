// Session 111's measurement of r (docs/product/sizing-note.md, *The load*): the per-endpoint
// event rate the real agent captures on the development host, by class, its mean and its
// highest 1-second rate. Not a test of the suite: run it alone, elevated, with
// bench/vitest.measure.config.ts (bench/README.md); Session 111's gate 1 ran it copied into
// test/. It asserts only that the agent ran the whole window; it prints what it measured as JSON
// lines whose `event` starts with `measure_r`.
//
// The real cg-agent at the production heartbeat defaults runs against the in-process ingest on
// this host for WINDOW_MS. Each stored event is read back with its capture time (`time`, the
// event's own clock). A 4001 event that touches a port of the harness (the listeners, the
// backends' published ports, the containers' ports) is the harness's, not the host's, and is
// counted apart. The rates are analysis.ts's, which the lab's instrument computes too
// (lab-analyze.ts).
import { readFileSync, writeFileSync } from "node:fs";
import { cpus, totalmem } from "node:os";
import { join } from "node:path";
import { createClient } from "@clickhouse/client";
import { expect, inject, test } from "vitest";
import type { Config } from "../../src/config.js";
import { startIngest } from "../../src/server.js";
import { issueToken } from "../../test/helpers/db.js";
import { isElevatedWindows, prepareAgent } from "../../test/helpers/marquee-agent.js";
import { type EventRow, classRates, summarizeAgentLog } from "./analysis.js";

const WINDOW_MS = Number(process.env.CG_MEASURE_R_WINDOW_MS ?? "1800000");
const INTERVAL_S = 30;

const config: Config = inject("ingestConfig");

function out(event: string, fields: Record<string, unknown>): void {
  console.info(JSON.stringify({ event, ...fields }));
}

async function chRows<T>(query: string, params: Record<string, unknown>): Promise<T[]> {
  const ch = createClient({
    url: config.INGEST_CH_URL,
    username: config.INGEST_CH_USER,
    password: config.INGEST_CH_PASSWORD,
    database: config.INGEST_CH_DB,
  });
  try {
    const rs = await ch.query({ query, query_params: params, format: "JSONEachRow" });
    return (await rs.json()) as T[];
  } finally {
    await ch.close();
  }
}

test.skipIf(process.platform !== "win32" || !isElevatedWindows())(
  "measure_r: the real agent's capture on this host, by class",
  async () => {
    const server = await startIngest({ ...config, INGEST_ENROLL_TLS: true });
    try {
      const token = await issueToken(config);
      const agent = prepareAgent({
        enrollUrl: server.enrollUrl,
        heartbeatUrl: server.heartbeatUrl,
        caCertPem: server.caCertPem,
        token,
      });
      // The production defaults (agent/cg-agent/src/config.rs) in place of the marquees' 1 s.
      const toml = readFileSync(agent.agentTomlPath, "utf8");
      const at = toml.indexOf("[enrollment]");
      const head = toml
        .slice(0, at)
        .replace("interval_seconds = 1\n", `interval_seconds = ${INTERVAL_S}\n`)
        .replace("request_timeout_seconds = 5\n", "request_timeout_seconds = 10\n")
        .replace("backoff_initial_ms = 100\n", "backoff_initial_ms = 1000\n")
        .replace("backoff_max_ms = 1000\n", "backoff_max_ms = 60000\n");
      expect(head).toContain(`interval_seconds = ${INTERVAL_S}\n`);
      expect(head).toContain("backoff_max_ms = 60000\n");
      writeFileSync(agent.agentTomlPath, head + toml.slice(at));

      const startedMs = Date.now();
      const result = await agent.run(WINDOW_MS);
      const endedMs = Date.now();
      const identity = JSON.parse(
        readFileSync(join(agent.identityDir, "identity.json"), "utf-8"),
      ) as { agent_id: string };
      const agentId = identity.agent_id;

      const ports = new Set<number>([
        Number(new URL(server.heartbeatUrl).port),
        Number(new URL(server.enrollUrl).port),
        Number(new URL(config.INGEST_CH_URL).port),
        Number(new URL(config.INGEST_PG_URL).port),
        Number(new URL(config.INGEST_REDIS_URL).port),
        8123,
        9000,
        5432,
        6379,
      ]);

      const events = await chRows<EventRow>(
        `SELECT class_uid, activity_id, process_pid, process_uid, process_parent_pid,
                image_file_name, src_port, dst_port, net_direction, toString(time) AS time
         FROM cges_events FINAL WHERE agent_id = {id:String} ORDER BY time`,
        { id: agentId },
      );

      // The agent's lines: each POST it sent, and every warn or error.
      const log = summarizeAgentLog(result.stdout);

      // The window on the events' clock: from the first event to the agent's stop. The first
      // event is at most a few seconds after the session opened.
      const t1 = endedMs;
      const r = classRates(events, startedMs, t1, ports);

      out("measure_r_summary", {
        window_ms: WINDOW_MS,
        started_at: new Date(startedMs).toISOString(),
        ended_at: new Date(endedMs).toISOString(),
        host_cpus: cpus().length,
        host_memory_gb: totalmem() / 2 ** 30,
        agent_exit_code: result.exitCode,
        ended_by_harness: result.endedByHarness,
        posts_logged_by_agent: log.posts,
        events_logged_by_agent: log.postedEvents,
        events_stored: events.length,
        harness_connection_events: r.excluded,
        window_on_event_clock_s: (t1 - r.t0) / 1000,
        all_classes: r.all_classes,
        class_1007: r.class_1007,
        by_class: r.by_class,
        agent_log_levels: log.levels,
        agent_warn_error_messages: log.warnErrorMessages,
      });
      out("measure_r_top_launches", { top: r.top_launches });
      expect(result.endedByHarness, "the agent must run the whole window").toBe(true);
    } finally {
      await server.close();
    }
  },
  WINDOW_MS + 300_000,
);
