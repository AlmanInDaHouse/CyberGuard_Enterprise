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
// after each step: `logman query CGAgent-KernelProcess -ets`. After the run: what arrived in
// cges_events against what the generators made, per step, and the agent's warn lines.
import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { cpus, tmpdir } from "node:os";
import { join } from "node:path";
import { createClient } from "@clickhouse/client";
import { expect, inject, test } from "vitest";
import type { Config } from "../../src/config.js";
import { startIngest } from "../../src/server.js";
import { issueToken } from "../../test/helpers/db.js";
import { isElevatedWindows, prepareAgent } from "../../test/helpers/marquee-agent.js";

const STEP_MS = 60_000;
const QUIET_MS = 15_000;
const TAIL_MS = 90_000;
const SESSION = "CGAgent-KernelProcess";
const PROCESS_RATES = [25, 50, 100, 200];
const TCP_RATES = [250, 500, 1000, 2000, 4000];
const BOTH = [
  [25, 250],
  [50, 500],
  [100, 1000],
  [200, 2000],
];
/** A worker's share of a rate: processes and connections a second, each. */
const PER_WORKER = { proc: 40, tcp: 500 };

const config: Config = inject("ingestConfig");

function out(event: string, fields: Record<string, unknown>): void {
  console.info(JSON.stringify({ event, ...fields }));
}

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

function chMs(text: string): number {
  return Date.parse(`${text.slice(0, 10)}T${text.slice(11, 23)}Z`);
}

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

/** The session's counters as logman prints them, with every line that names a loss. */
function logman(): { lines: string[]; lost: number | null } {
  try {
    const text = execFileSync("logman", ["query", SESSION, "-ets"], { encoding: "utf8" });
    const lines = text.split(/\r?\n/).filter((l) => l.trim() !== "");
    const lossLines = lines.filter((l) => /lost|perdid/i.test(l));
    const first = lossLines[0]?.match(/(\d+)\s*$/);
    return { lines: lossLines, lost: first ? Number(first[1]) : null };
  } catch (e) {
    return { lines: [`logman failed: ${String(e)}`], lost: null };
  }
}

// The generators, as scripts of their own: each prints its pid, then one JSON line when done.
const PROC_WORKER = `
const { spawn } = require("node:child_process");
const rate = Number(process.argv[2]);
const ms = Number(process.argv[3]);
const end = Date.now() + ms;
let started = 0, failed = 0, exited = 0;
console.log(JSON.stringify({ pid: process.pid }));
const tick = 50;
let due = 0;
const timer = setInterval(() => {
  if (Date.now() >= end) {
    clearInterval(timer);
    const wait = setInterval(() => {
      if (exited + failed >= started) {
        clearInterval(wait);
        console.log(JSON.stringify({ done: true, started, failed, exited }));
      }
    }, 100);
    return;
  }
  due += rate * tick / 1000;
  while (due >= 1) {
    due -= 1;
    try {
      const c = spawn("C:/Windows/System32/cmd.exe", ["/d", "/c", "exit 0"], {
        detached: true, stdio: "ignore", windowsHide: true,
      });
      started++;
      c.on("exit", () => exited++);
      c.on("error", () => failed++);
    } catch { failed++; }
  }
}, tick);
`;

const TCP_SERVER = `
const net = require("node:net");
let accepted = 0;
const server = net.createServer((s) => { accepted++; s.on("error", () => {}); s.resetAndDestroy(); });
server.listen(0, "127.0.0.1", () => {
  console.log(JSON.stringify({ pid: process.pid, port: server.address().port }));
});
process.stdin.on("data", () => {
  console.log(JSON.stringify({ accepted }));
});
`;

const TCP_WORKER = `
const net = require("node:net");
const port = Number(process.argv[2]);
const rate = Number(process.argv[3]);
const ms = Number(process.argv[4]);
const end = Date.now() + ms;
let attempted = 0, connected = 0, failed = 0;
console.log(JSON.stringify({ pid: process.pid }));
const tick = 20;
let due = 0;
const timer = setInterval(() => {
  if (Date.now() >= end) {
    clearInterval(timer);
    setTimeout(() => console.log(JSON.stringify({ done: true, attempted, connected, failed })), 2000);
    return;
  }
  due += rate * tick / 1000;
  while (due >= 1) {
    due -= 1;
    attempted++;
    const s = net.connect({ host: "127.0.0.1", port });
    s.on("connect", () => { connected++; s.resetAndDestroy(); });
    s.on("error", () => { failed++; });
  }
}, tick);
`;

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

interface StepRecord {
  name: string;
  procRate: number;
  tcpRate: number;
  startMs: number;
  endMs: number;
  procWorkers: number[];
  made: { processes: number; procFailed: number; connections: number; tcpFailed: number };
  lostBefore: { lines: string[]; lost: number | null };
  lostAfter: { lines: string[]; lost: number | null };
}

test.skipIf(process.platform !== "win32" || !isElevatedWindows())(
  "measure_61: the ETW session and the ring under a ladder of event rates",
  async () => {
    const dir = mkdtempSync(join(tmpdir(), "cg-measure-61-"));
    const procScript = join(dir, "proc-worker.cjs");
    const tcpServerScript = join(dir, "tcp-server.cjs");
    const tcpScript = join(dir, "tcp-worker.cjs");
    writeFileSync(procScript, PROC_WORKER);
    writeFileSync(tcpServerScript, TCP_SERVER);
    writeFileSync(tcpScript, TCP_WORKER);

    const steps: [string, number, number][] = [
      ...PROCESS_RATES.map((r): [string, number, number] => [`proc_${r}`, r, 0]),
      ...TCP_RATES.map((r): [string, number, number] => [`tcp_${r}`, 0, r]),
      ...BOTH.map(([p, t]): [string, number, number] => [`both_${p}_${t}`, p ?? 0, t ?? 0]),
    ];
    // Each step also waits for its workers to start and to report: 10 s of margin per step.
    const windowMs = 30_000 + steps.length * (STEP_MS + QUIET_MS + 10_000) + TAIL_MS;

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
      const tcpServer = spawn(process.execPath, [tcpServerScript], {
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
        await sleep(30_000);
        for (const [name, procRate, tcpRate] of steps) {
          const lostBefore = logman();
          const startMs = Date.now();
          const procWorkers: Worker[] = [];
          const tcpWorkers: Worker[] = [];
          for (let left = procRate; left > 0; left -= PER_WORKER.proc) {
            procWorkers.push(
              await startWorker(procScript, [
                String(Math.min(left, PER_WORKER.proc)),
                String(STEP_MS),
              ]),
            );
          }
          for (let left = tcpRate; left > 0; left -= PER_WORKER.tcp) {
            tcpWorkers.push(
              await startWorker(tcpScript, [
                String(serverInfo.port),
                String(Math.min(left, PER_WORKER.tcp)),
                String(STEP_MS),
              ]),
            );
          }
          const procDone = await Promise.all(procWorkers.map((w) => w.done));
          const tcpDone = await Promise.all(tcpWorkers.map((w) => w.done));
          const endMs = Date.now();
          await sleep(QUIET_MS);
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
        const warnLines: { t: string; message: string; fields: Record<string, unknown> }[] = [];
        let posts = 0;
        let postedEvents = 0;
        for (const line of result.stdout.split(/\r?\n/)) {
          let j: { timestamp?: string; level?: string; fields?: Record<string, unknown> };
          try {
            j = JSON.parse(line);
          } catch {
            continue;
          }
          const message = String(j.fields?.message ?? "");
          if (j.level === "WARN" || j.level === "ERROR") {
            warnLines.push({ t: String(j.timestamp), message, fields: j.fields ?? {} });
          }
          if (message === "signed heartbeat sent") {
            posts += 1;
            postedEvents += Number(j.fields?.events_count ?? 0);
          }
        }

        // What arrived, per step: the generators' cmd.exe Launches (by parent pid) and the
        // Terminates of those processes, and the connections to the server's port, both ways.
        interface Row {
          class_uid: number;
          activity_id: number;
          process_pid: number;
          process_uid: string;
          process_parent_pid: number | null;
          image_file_name: string;
          src_port: number;
          dst_port: number;
          net_direction: string;
          time: string;
        }
        const rows = await chRows<Row>(
          `SELECT class_uid, activity_id, process_pid, process_uid, process_parent_pid,
                  image_file_name, src_port, dst_port, net_direction, toString(time) AS time
           FROM cges_events FINAL WHERE agent_id = {id:String}`,
          { id: identity.agent_id },
        );
        const workerPids = new Set(records.flatMap((r) => r.procWorkers));
        const isCmd = (r: Row) => /\\cmd\.exe$/i.test(r.image_file_name);
        const launchUids = new Map<string, number>();
        for (const r of rows) {
          if (
            r.class_uid === 1007 &&
            r.activity_id === 1 &&
            isCmd(r) &&
            r.process_parent_pid !== null &&
            workerPids.has(r.process_parent_pid)
          ) {
            launchUids.set(r.process_uid, chMs(r.time));
          }
        }
        const inStep = (rec: StepRecord, t: number) =>
          t >= rec.startMs - 1000 && t <= rec.endMs + 5000;
        for (const rec of records) {
          const pids = new Set(rec.procWorkers);
          let launches = 0;
          let terminates = 0;
          let connects = 0;
          let accepts = 0;
          let otherEvents = 0;
          for (const r of rows) {
            const t = chMs(r.time);
            if (!inStep(rec, t)) continue;
            if (
              r.class_uid === 1007 &&
              r.activity_id === 1 &&
              isCmd(r) &&
              r.process_parent_pid !== null &&
              pids.has(r.process_parent_pid)
            ) {
              launches += 1;
            } else if (
              r.class_uid === 1007 &&
              r.activity_id === 2 &&
              launchUids.has(r.process_uid)
            ) {
              terminates += 1;
            } else if (
              r.class_uid === 4001 &&
              r.net_direction === "outbound" &&
              r.dst_port === serverInfo.port
            ) {
              connects += 1;
            } else if (
              r.class_uid === 4001 &&
              r.net_direction === "inbound" &&
              r.dst_port === serverInfo.port
            ) {
              accepts += 1;
            } else {
              otherEvents += 1;
            }
          }
          const made = rec.made.processes * 2 + rec.made.connections * 2;
          const arrived = launches + terminates + connects + accepts;
          out("measure_61_step", {
            name: rec.name,
            process_rate: rec.procRate,
            tcp_rate: rec.tcpRate,
            event_rate_made: made / ((rec.endMs - rec.startMs) / 1000),
            made: rec.made,
            arrived: { launches, terminates, connects, accepts, other_events: otherEvents },
            missing: made - arrived,
            session_lost_before: rec.lostBefore.lost,
            session_lost_after: rec.lostAfter.lost,
            session_lost_in_step:
              rec.lostBefore.lost === null || rec.lostAfter.lost === null
                ? null
                : rec.lostAfter.lost - rec.lostBefore.lost,
            logman_after: rec.lostAfter.lines,
            ms: rec.endMs - rec.startMs,
          });
        }
        out("measure_61_summary", {
          host_cpus: cpus().length,
          agent_exit_code: result.exitCode,
          ended_by_harness: result.endedByHarness,
          run_ms: Date.now() - runStarted,
          posts_logged_by_agent: posts,
          events_logged_by_agent: postedEvents,
          events_stored: rows.length,
          tcp_server: serverInfo,
          warn_lines: warnLines.slice(0, 100),
        });
        expect(result.endedByHarness, "the agent must run the whole window").toBe(true);
      }
    } finally {
      await server.close();
    }
  },
  60 * 60_000,
);
