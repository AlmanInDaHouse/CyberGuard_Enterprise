// Session 111's measurement for debt #61 (docs/product/sizing-note.md, *#61*): whether the
// agent's ETW session, in the buffering mode it opens it in, loses events at a ladder of event
// rates, and whether the ring drops what the session kept. Not a test of the suite: run it alone,
// elevated, with bench/vitest.measure.config.ts (bench/README.md); Session 111's gate 2 ran it
// copied into test/. It asserts only that the agent ran the whole window; it prints JSON lines
// whose `event` starts with `measure_61`.
//
// The real cg-agent at the production heartbeat defaults runs against the in-process ingest.
// Generators, in processes of their own, make the load in rising steps of 60 s over the host's
// own background: short-lived processes (cmd.exe /d /c exit 0, started detached so that no
// console host joins them: two events each), loopback TCP connections reset by the client
// once connected (a connect and an accept: two events each), then both together. Before and
// after each step: `logman query <name> -ets` of the agent's two sessions. After the run: what
// arrived in cges_events against what the generators made, per step, and the agent's warn lines. The
// ladder (ladder.json), the generators (generators/) and the counts (analysis.ts) are the lab's
// instrument's too (lab-endpoint.mjs, lab-analyze.ts).
import { execFileSync, spawn } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { cpus } from "node:os";
import { join } from "node:path";
import { createClient } from "@clickhouse/client";
import { expect, inject, test } from "vitest";
import type { Config } from "../../src/config.js";
import { startIngest } from "../../src/server.js";
import { issueToken } from "../../test/helpers/db.js";
import {
  AGENT_ETW_SESSIONS,
  isElevatedWindows,
  prepareAgent,
} from "../../test/helpers/marquee-agent.js";
import {
  type EventRow,
  GENERATORS,
  type LogmanReading,
  type StepRecord,
  parseLogmanLost,
  readLadder,
  stepArrivals,
  summarizeAgentLog,
} from "./analysis.js";

const LADDER = readLadder();

const config: Config = inject("ingestConfig");

function out(event: string, fields: Record<string, unknown>): void {
  console.info(JSON.stringify({ event, ...fields }));
}

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

async function chRows<T>(query: string, params: Record<string, unknown>): Promise<T[]> {
  const ch = createClient({
    url: config.INGEST_CH_URL,
    username: config.INGEST_CH_USER,
    password: config.INGEST_CH_PASSWORD,
    database: config.INGEST_CH_DB,
    request_timeout: 300_000,
  });
  try {
    const rs = await ch.query({ query, query_params: params, format: "JSONEachRow" });
    return (await rs.json()) as T[];
  } finally {
    await ch.close();
  }
}

/** The two sessions' counters as logman prints them, with every line that names a loss. */
function logman(): LogmanReading {
  try {
    return parseLogmanLost(
      AGENT_ETW_SESSIONS.map((name) => {
        const text = execFileSync("logman", ["query", name, "-ets"], { encoding: "utf8" });
        return `== ${name}\n${text}`;
      }).join("\n"),
    );
  } catch (e) {
    return { lines: [`logman failed: ${String(e)}`], lost: null };
  }
}

interface Worker {
  pid: number;
  done: Promise<Record<string, number>>;
}

function startWorker(script: string, args: string[]): Promise<Worker> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [script, ...args], {
      stdio: ["ignore", "pipe", "inherit"],
    });
    let buf = "";
    let pid: number | null = null;
    let resolveDone: (v: Record<string, number>) => void = () => {};
    const done = new Promise<Record<string, number>>((r) => {
      resolveDone = r;
    });
    child.stdout.on("data", (d: Buffer) => {
      buf += d.toString("utf8");
      let nl = buf.indexOf("\n");
      while (nl >= 0) {
        const line = buf.slice(0, nl);
        buf = buf.slice(nl + 1);
        nl = buf.indexOf("\n");
        const m = JSON.parse(line) as Record<string, number>;
        if (pid === null && typeof m.pid === "number") {
          pid = m.pid;
          resolve({ pid, done });
        } else if (m.done) {
          resolveDone(m);
        }
      }
    });
    child.on("error", reject);
  });
}

test.skipIf(process.platform !== "win32" || !isElevatedWindows())(
  "measure_61: the ETW session and the ring under a ladder of event rates",
  async () => {
    const steps = LADDER.steps;
    // Each step also waits for its workers to start and to report: 10 s of margin per step.
    const windowMs =
      LADDER.settleMs + steps.length * (LADDER.stepMs + LADDER.quietMs + 10_000) + LADDER.tailMs;

    const server = await startIngest({ ...config, INGEST_ENROLL_TLS: true });
    try {
      const token = await issueToken(config);
      const agent = prepareAgent({
        enrollUrl: server.enrollUrl,
        heartbeatUrl: server.heartbeatUrl,
        caCertPem: server.caCertPem,
        token,
      });
      const toml = readFileSync(agent.agentTomlPath, "utf8");
      const at = toml.indexOf("[enrollment]");
      const head = toml
        .slice(0, at)
        .replace("interval_seconds = 1\n", "interval_seconds = 30\n")
        .replace("request_timeout_seconds = 5\n", "request_timeout_seconds = 10\n")
        .replace("backoff_initial_ms = 100\n", "backoff_initial_ms = 1000\n")
        .replace("backoff_max_ms = 1000\n", "backoff_max_ms = 60000\n");
      expect(head).toContain("interval_seconds = 30\n");
      writeFileSync(agent.agentTomlPath, head + toml.slice(at));

      // The TCP server lives for the whole run.
      const tcpServer = spawn(process.execPath, [GENERATORS.tcpServer], {
        stdio: ["pipe", "pipe", "inherit"],
      });
      const serverInfo = await new Promise<{ pid: number; port: number }>((resolve) => {
        tcpServer.stdout.once("data", (d: Buffer) => resolve(JSON.parse(d.toString("utf8"))));
      });

      const records: StepRecord[] = [];
      const run = agent.run(windowMs);
      const runStarted = Date.now();
      try {
        // The session opens and the agent enrolls first.
        await sleep(LADDER.settleMs);
        for (const { name, proc: procRate, tcp: tcpRate } of steps) {
          const lostBefore = logman();
          const startMs = Date.now();
          const procWorkers: Worker[] = [];
          const tcpWorkers: Worker[] = [];
          for (let left = procRate; left > 0; left -= LADDER.perWorker.proc) {
            procWorkers.push(
              await startWorker(GENERATORS.proc, [
                String(Math.min(left, LADDER.perWorker.proc)),
                String(LADDER.stepMs),
              ]),
            );
          }
          for (let left = tcpRate; left > 0; left -= LADDER.perWorker.tcp) {
            tcpWorkers.push(
              await startWorker(GENERATORS.tcp, [
                String(serverInfo.port),
                String(Math.min(left, LADDER.perWorker.tcp)),
                String(LADDER.stepMs),
              ]),
            );
          }
          const procDone = await Promise.all(procWorkers.map((w) => w.done));
          const tcpDone = await Promise.all(tcpWorkers.map((w) => w.done));
          const endMs = Date.now();
          await sleep(LADDER.quietMs);
          records.push({
            name,
            procRate,
            tcpRate,
            startMs,
            endMs,
            procWorkers: procWorkers.map((w) => w.pid),
            made: {
              processes: procDone.reduce((a, d) => a + (d.exited ?? 0), 0),
              procFailed: procDone.reduce((a, d) => a + (d.failed ?? 0), 0),
              connections: tcpDone.reduce((a, d) => a + (d.connected ?? 0), 0),
              tcpFailed: tcpDone.reduce((a, d) => a + (d.failed ?? 0), 0),
            },
            lostBefore,
            lostAfter: logman(),
          });
          out("measure_61_step_made", { ...records[records.length - 1] });
        }
      } finally {
        const result = await run;
        tcpServer.stdin.write("x");
        await sleep(500);
        tcpServer.kill();

        const identity = JSON.parse(
          readFileSync(join(agent.identityDir, "identity.json"), "utf-8"),
        ) as { agent_id: string };
        const log = summarizeAgentLog(result.stdout);

        const rows = await chRows<EventRow>(
          `SELECT class_uid, activity_id, process_pid, process_uid, process_parent_pid,
                  image_file_name, src_port, dst_port, net_direction, toString(time) AS time
           FROM cges_events FINAL WHERE agent_id = {id:String}`,
          { id: identity.agent_id },
        );
        for (const step of stepArrivals(rows, records, serverInfo.port)) {
          out("measure_61_step", { ...step });
        }
        out("measure_61_summary", {
          host_cpus: cpus().length,
          agent_exit_code: result.exitCode,
          ended_by_harness: result.endedByHarness,
          run_ms: Date.now() - runStarted,
          posts_logged_by_agent: log.posts,
          events_logged_by_agent: log.postedEvents,
          events_stored: rows.length,
          tcp_server: serverInfo,
          warn_lines: log.warnLines.slice(0, 100),
        });
        expect(result.endedByHarness, "the agent must run the whole window").toBe(true);
      }
    } finally {
      await server.close();
    }
  },
  60 * 60_000,
);
