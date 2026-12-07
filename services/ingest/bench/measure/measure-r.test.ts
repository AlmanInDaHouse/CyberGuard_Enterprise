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
// counted apart.
import { readFileSync, writeFileSync } from "node:fs";
import { cpus, totalmem } from "node:os";
import { join } from "node:path";
import { createClient } from "@clickhouse/client";
import { expect, inject, test } from "vitest";
import type { Config } from "../../src/config.js";
import { startIngest } from "../../src/server.js";
import { issueToken } from "../../test/helpers/db.js";
import { isElevatedWindows, prepareAgent } from "../../test/helpers/marquee-agent.js";

const WINDOW_MS = Number(process.env.CG_MEASURE_R_WINDOW_MS ?? "1800000");
const INTERVAL_S = 30;

const config: Config = inject("ingestConfig");

function out(event: string, fields: Record<string, unknown>): void {
  console.info(JSON.stringify({ event, ...fields }));
}

/** A ClickHouse DateTime64 as text (`YYYY-MM-DD hh:mm:ss.fffffffff`, UTC) in ms. */
function chMs(text: string): number {
  return Date.parse(`${text.slice(0, 10)}T${text.slice(11, 23)}Z`);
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

interface EventRow {
  class_uid: number;
  activity_id: number;
  process_pid: number;
  image_file_name: string;
  src_port: number | null;
  dst_port: number | null;
  net_direction: string | null;
  time: string;
}

function quantile(sorted: number[], q: number): number | null {
  if (sorted.length === 0) return null;
  return sorted[Math.min(sorted.length - 1, Math.floor(q * sorted.length))] ?? null;
}

/**
 * The rate of `times` (ms) over [t0, t1): the mean per second; the highest count in an aligned
 * second and in any sliding 1 s and 10 s window; and the quantiles of the per-second counts.
 */
function rate(times: number[], t0: number, t1: number) {
  const ts = times.filter((t) => t >= t0 && t < t1).sort((a, b) => a - b);
  const seconds = Math.max(1, Math.floor((t1 - t0) / 1000));
  const perSecond = new Array<number>(seconds).fill(0);
  for (const t of ts) {
    const i = Math.floor((t - t0) / 1000);
    if (i >= 0 && i < seconds) perSecond[i] = (perSecond[i] ?? 0) + 1;
  }
  const sliding = (width: number): number => {
    let best = 0;
    let j = 0;
    for (let i = 0; i < ts.length; i++) {
      while ((ts[i] ?? 0) - (ts[j] ?? 0) >= width) j++;
      best = Math.max(best, i - j + 1);
    }
    return best;
  };
  const sortedCounts = [...perSecond].sort((a, b) => a - b);
  return {
    events: ts.length,
    mean_per_s: ts.length / seconds,
    max_aligned_1s: sortedCounts[sortedCounts.length - 1] ?? 0,
    max_sliding_1s: sliding(1000),
    max_sliding_10s_per_s: sliding(10_000) / 10,
    p50_1s: quantile(sortedCounts, 0.5),
    p99_1s: quantile(sortedCounts, 0.99),
    p999_1s: quantile(sortedCounts, 0.999),
    seconds_with_events: perSecond.filter((n) => n > 0).length,
    seconds: seconds,
  };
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
      const harness = (r: EventRow): boolean =>
        r.class_uid === 4001 &&
        ((r.src_port !== null && ports.has(r.src_port)) ||
          (r.dst_port !== null && ports.has(r.dst_port)));

      const events = await chRows<EventRow>(
        `SELECT class_uid, activity_id, process_pid, image_file_name, src_port, dst_port,
                net_direction, toString(time) AS time
         FROM cges_events FINAL WHERE agent_id = {id:String} ORDER BY time`,
        { id: agentId },
      );

      // The agent's lines: each POST it sent, and every warn or error.
      const levels: Record<string, number> = {};
      const messages: Record<string, number> = {};
      let posts = 0;
      let postedEvents = 0;
      for (const line of result.stdout.split(/\r?\n/)) {
        let j: { level?: string; fields?: Record<string, unknown> };
        try {
          j = JSON.parse(line);
        } catch {
          continue;
        }
        const level = j.level ?? "?";
        levels[level] = (levels[level] ?? 0) + 1;
        const message = String(j.fields?.message ?? "");
        if (level === "WARN" || level === "ERROR") {
          messages[message] = (messages[message] ?? 0) + 1;
        }
        if (message === "signed heartbeat sent") {
          posts += 1;
          postedEvents += Number(j.fields?.events_count ?? 0);
        }
      }

      const host = events.filter((r) => !harness(r));
      const times = host.map((r) => chMs(r.time));
      // The window on the events' clock: from the first event to the agent's stop. The first
      // event is at most a few seconds after the session opened.
      const t0 = times.length > 0 ? Math.min(...times) : startedMs;
      const t1 = endedMs;
      const classOf = (r: EventRow): string =>
        r.class_uid === 1007 ? `1007_activity_${r.activity_id}` : String(r.class_uid);
      const byClass: Record<string, ReturnType<typeof rate>> = {};
      for (const k of [...new Set(host.map(classOf))].sort()) {
        byClass[k] = rate(
          host.filter((r) => classOf(r) === k).map((r) => chMs(r.time)),
          t0,
          t1,
        );
      }
      const launches: Record<string, number> = {};
      for (const r of host) {
        if (r.class_uid !== 1007 || r.activity_id !== 1) continue;
        const name = r.image_file_name.split("\\").pop() ?? r.image_file_name;
        launches[name] = (launches[name] ?? 0) + 1;
      }
      const topLaunches = Object.entries(launches)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 15);

      out("measure_r_summary", {
        window_ms: WINDOW_MS,
        started_at: new Date(startedMs).toISOString(),
        ended_at: new Date(endedMs).toISOString(),
        host_cpus: cpus().length,
        host_memory_gb: totalmem() / 2 ** 30,
        agent_exit_code: result.exitCode,
        ended_by_harness: result.endedByHarness,
        posts_logged_by_agent: posts,
        events_logged_by_agent: postedEvents,
        events_stored: events.length,
        harness_connection_events: events.length - host.length,
        window_on_event_clock_s: (t1 - t0) / 1000,
        all_classes: rate(times, t0, t1),
        class_1007: rate(
          host.filter((r) => r.class_uid === 1007).map((r) => chMs(r.time)),
          t0,
          t1,
        ),
        by_class: byClass,
        agent_log_levels: levels,
        agent_warn_error_messages: messages,
      });
      out("measure_r_top_launches", { top: topLaunches });
      expect(result.endedByHarness, "the agent must run the whole window").toBe(true);
    } finally {
      await server.close();
    }
  },
  WINDOW_MS + 300_000,
);
