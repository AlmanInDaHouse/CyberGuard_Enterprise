// The endpoint's part of #61's and r's measurements in the lab (docs/product/validation-plan.md,
// *What Claude Code prepares*, P2; docs/product/sizing-note.md, *#61* and *The load*). It runs on
// an endpoint with Node.js alone, beside ladder.json and generators/, against the agent the setup
// installed, which reports to the lab's server; the server's part is lab-export.sh, and
// lab-analyze.ts reads both on the development host.
//
//   node lab-endpoint.mjs 61 --out <dir> [--agent-id <id>] [--dry]
//   node lab-endpoint.mjs r --minutes <n> --out <dir> [--agent-id <id>] [--dry]
//
// 61 runs the sizing note's ladder with #61's generators, reading `logman query <name> -ets` of
// the agent's two ETW sessions before and after each step; r marks a window of ordinary work.
// Both then copy the agent's log lines of their window. Unless --dry, it refuses to start (3)
// unless it is elevated, the service CyberGuardAgent runs and its ETW sessions exist. It changes
// nothing of the agent, and reads its log by opening and closing each file: a reader that holds
// agent.jsonl open stops its rotation (docs/operations/install.md, *The agent's log*). --dry runs
// two short steps (or the window) unelevated, with no agent, to check the generators and the
// records. --log-dir and --toml name other folders than the installed agent's, for the dry mode.
//
// Exit codes: 0 done, 1 failed, 2 usage, 3 refused.
import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  writeFileSync,
} from "node:fs";
import { cpus, release, totalmem } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
/** The agent's ETW sessions, by name (AGENT_ETW_SESSIONS, test/helpers/marquee-agent.ts). */
export const SESSIONS = ["CGAgent-KernelProcess", "CGAgent-KernelTrace"];
const SERVICE = "CyberGuardAgent";
const FILES = [
  "lab-endpoint.mjs",
  "ladder.json",
  "generators/proc-worker.cjs",
  "generators/tcp-server.cjs",
  "generators/tcp-worker.cjs",
];
const PROC_WORKER = join(HERE, "generators/proc-worker.cjs");
const TCP_SERVER = join(HERE, "generators/tcp-server.cjs");
const TCP_WORKER = join(HERE, "generators/tcp-worker.cjs");
const LADDER = join(HERE, "ladder.json");
const AGENT_DIR = join(process.env.ProgramData ?? "C:/ProgramData", "CyberGuard", "agent");
/** The dry mode's ladder: two short steps, on the real ladder's workers. */
const DRY = {
  stepMs: 5000,
  quietMs: 1000,
  tailMs: 1000,
  settleMs: 1000,
  steps: [
    { name: "dry_proc_10", proc: 10, tcp: 0 },
    { name: "dry_tcp_100", proc: 0, tcp: 100 },
  ],
};

class UsageError extends Error {}

/** The command line, without node and the script; throws an Error naming what is wrong. */
export function parseArgs(argv) {
  const [mode, ...rest] = argv;
  if (mode !== "61" && mode !== "r") {
    throw new UsageError(`the mode must be 61 or r, not ${mode ?? "nothing"}`);
  }
  const args = {
    mode,
    out: null,
    dry: false,
    agentId: null,
    minutes: null,
    logDir: join(AGENT_DIR, "logs"),
    tomlPath: join(AGENT_DIR, "agent.toml"),
  };
  for (let i = 0; i < rest.length; i++) {
    const flag = rest[i];
    const value = () => {
      const v = rest[++i];
      if (v === undefined || v.startsWith("--")) throw new UsageError(`${flag} needs a value`);
      return v;
    };
    if (flag === "--out") args.out = value();
    else if (flag === "--dry") args.dry = true;
    else if (flag === "--agent-id") args.agentId = value();
    else if (flag === "--minutes") args.minutes = Number(value());
    else if (flag === "--log-dir") args.logDir = value();
    else if (flag === "--toml") args.tomlPath = value();
    else throw new UsageError(`unknown argument ${flag}`);
  }
  if (args.out === null) throw new UsageError("--out <dir> is required");
  if (mode === "r") {
    if (args.minutes === null || !Number.isFinite(args.minutes) || args.minutes <= 0) {
      throw new UsageError("r needs --minutes, a positive number");
    }
    if (args.minutes > 240) throw new UsageError("--minutes is at most 240");
  } else if (args.minutes !== null) {
    throw new UsageError("--minutes is r's alone");
  }
  return args;
}

/** The agent's log files among `names`, oldest first, the active file last. */
export function logFiles(names) {
  const order = (n) => (n === "agent.jsonl" ? 0 : Number(n.slice(6, 7)));
  return names
    .filter((n) => /^agent(\.[1-5])?\.jsonl$/.test(n))
    .sort((a, b) => order(b) - order(a));
}

/** A log line's timestamp in ms, its fraction cut to milliseconds; null when it has none. */
function lineMs(line) {
  let j;
  try {
    j = JSON.parse(line);
  } catch {
    return null;
  }
  if (j === null || typeof j !== "object" || typeof j.timestamp !== "string") return null;
  const t = Date.parse(j.timestamp.replace(/(\.\d{3})\d+/, "$1"));
  return Number.isNaN(t) ? null : t;
}

/** The lines of the files' texts whose `timestamp` falls in [fromMs, toMs], in order. */
export function selectLogLines(texts, fromMs, toMs) {
  const out = [];
  for (const text of texts) {
    for (const line of text.split(/\r?\n/)) {
      const t = lineMs(line);
      if (t !== null && t >= fromMs && t <= toMs) out.push(line);
    }
  }
  return out;
}

/** The ports of agent.toml's `url` and `heartbeat_url` lines, sorted and distinct. */
export function serverPortsFromToml(text) {
  const ports = new Set();
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(/^\s*(url|heartbeat_url)\s*=\s*"([^"]+)"/);
    if (m === null) continue;
    try {
      const u = new URL(m[2]);
      ports.add(u.port === "" ? (u.protocol === "http:" ? 80 : 443) : Number(u.port));
    } catch {
      // Not a URL: not a port of the server.
    }
  }
  return [...ports].sort((a, b) => a - b);
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function sha256(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function succeeds(file, args) {
  try {
    execFileSync(file, args, { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

/**
 * Why the measurement cannot run, or null, from the platform and the probes, each called only
 * when the ones before it passed: `elevated()`, `scQuery()` (sc.exe query's text, or null when
 * the service is not installed) and `sessionOpen()`, whether every session of SESSIONS is.
 */
export function refusalOf(platform, probes) {
  if (platform !== "win32") return "not a Windows endpoint";
  if (!probes.elevated()) return "not elevated";
  const sc = probes.scQuery();
  if (sc === null) return `the service ${SERVICE} is not installed`;
  // sc.exe writes its labels in Windows' language, its values in English (install.md).
  if (!/\b4\s+RUNNING\b/.test(sc)) return `the service ${SERVICE} is not running`;
  if (!probes.sessionOpen()) return `the session ${SESSIONS.join(" or ")} is not open`;
  return null;
}

/** Why the measurement cannot run on this endpoint, or null. */
function refusal() {
  return refusalOf(process.platform, {
    // The token's mandatory level, high or system: `net session` would need the Server service.
    elevated: () => {
      try {
        const whoami = join(process.env.SystemRoot ?? "C:/Windows", "System32", "whoami.exe");
        const text = execFileSync(whoami, ["/groups"], { encoding: "utf8" });
        return /S-1-16-(12288|16384)\b/.test(text);
      } catch {
        return false;
      }
    },
    scQuery: () => {
      try {
        return execFileSync("sc.exe", ["query", SERVICE], { encoding: "utf8" });
      } catch {
        return null;
      }
    },
    sessionOpen: () => SESSIONS.every((name) => succeeds("logman", ["query", name, "-ets"])),
  });
}

/** What logman says of each session, each after a line `== <name>` (parseLogmanLost reads it). */
function logman() {
  return SESSIONS.map((name) => {
    try {
      const text = execFileSync("logman", ["query", name, "-ets"], { encoding: "utf8" });
      return `== ${name}\n${text}`;
    } catch (e) {
      return `== ${name}\nlogman failed: ${String(e)}\n`;
    }
  }).join("\n");
}

/** A generator: resolves with its pid once it prints it, and `done` with its last line. */
function startWorker(script, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [script, ...args], {
      stdio: ["ignore", "pipe", "inherit"],
    });
    let buf = "";
    let pid = null;
    let resolveDone = () => {};
    const done = new Promise((r) => {
      resolveDone = r;
    });
    child.stdout.on("data", (d) => {
      buf += d.toString("utf8");
      let nl = buf.indexOf("\n");
      while (nl >= 0) {
        const line = buf.slice(0, nl);
        buf = buf.slice(nl + 1);
        nl = buf.indexOf("\n");
        const m = JSON.parse(line);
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

function startTcpServer() {
  const server = spawn(process.execPath, [TCP_SERVER], { stdio: ["pipe", "pipe", "inherit"] });
  const info = new Promise((resolve) => {
    server.stdout.once("data", (d) => resolve(JSON.parse(d.toString("utf8"))));
  });
  return { server, info };
}

async function stopTcpServer(server) {
  const accepted = new Promise((resolve) => {
    server.stdout.once("data", (d) => resolve(JSON.parse(d.toString("utf8")).accepted));
    setTimeout(() => resolve(null), 2000);
  });
  server.stdin.write("x");
  const n = await accepted;
  server.kill();
  return n;
}

/**
 * The agent's id in its log's texts, the last given: `enrollment response received`'s
 * `agent_id`, once after the enrollment, or `agent identity ready`'s `agent.id`, at each start of
 * the service (docs/operations/install.md, *Check that the agent reports*); null when neither is
 * there.
 */
export function agentIdFrom(texts) {
  let agentId = null;
  for (const text of texts) {
    for (const line of text.split(/\r?\n/)) {
      if (
        !line.includes("enrollment response received") &&
        !line.includes("agent identity ready")
      ) {
        continue;
      }
      try {
        const fields = JSON.parse(line).fields ?? {};
        const id =
          fields.message === "enrollment response received" ? fields.agent_id : fields["agent.id"];
        if (typeof id === "string") agentId = id;
      } catch {
        // Not a JSON line.
      }
    }
  }
  return agentId;
}

/** The agent's id from its log, the server's ports from agent.toml, its log lines in a window. */
function readAgent(args, fromMs, toMs) {
  let names = [];
  try {
    names = logFiles(readdirSync(args.logDir));
  } catch {
    names = [];
  }
  // Each file is read whole and closed at once: readFileSync holds no handle past its call.
  const texts = names.map((n) => {
    try {
      return readFileSync(join(args.logDir, n), "utf8");
    } catch {
      return "";
    }
  });
  const agentId = args.agentId ?? agentIdFrom(texts);
  let serverPorts = [];
  try {
    serverPorts = serverPortsFromToml(readFileSync(args.tomlPath, "utf8"));
  } catch {
    serverPorts = [];
  }
  return { agentId, serverPorts, logFiles: names, lines: selectLogLines(texts, fromMs, toMs) };
}

function record(args, startMs) {
  const files = {};
  for (const f of FILES) files[f] = sha256(join(HERE, f));
  return {
    instrument: "lab-endpoint",
    mode: args.mode,
    dry: args.dry,
    started_at: new Date(startMs).toISOString(),
    startMs,
    endMs: null,
    host: {
      platform: process.platform,
      os_release: release(),
      cpus: cpus().length,
      cpu_model: cpus()[0]?.model ?? null,
      total_memory_gb: totalmem() / 2 ** 30,
    },
    node: { version: process.version, path: process.execPath, sha256: sha256(process.execPath) },
    files,
  };
}

function finish(args, run, out) {
  const agent = readAgent(args, run.startMs, run.endMs);
  run.agent_id = agent.agentId;
  if (agent.agentId === null) {
    console.error(
      "lab-endpoint: the agent's id is not in its log; give it to lab-export.sh from the dashboard",
    );
  }
  run.server_ports = agent.serverPorts;
  run.agent_log_files = agent.logFiles;
  run.agent_log_lines = agent.lines.length;
  writeFileSync(join(out, "agent-log.jsonl"), agent.lines.map((l) => `${l}\n`).join(""));
  writeFileSync(join(out, "run.json"), `${JSON.stringify(run, null, 2)}\n`);
  console.log(
    JSON.stringify({
      event: "lab_endpoint_done",
      mode: run.mode,
      out,
      agent_id: run.agent_id,
      startMs: run.startMs,
      endMs: run.endMs,
    }),
  );
}

async function run61(args, out) {
  const ladder = args.dry ? DRY : JSON.parse(readFileSync(LADDER, "utf8"));
  const perWorker = JSON.parse(readFileSync(LADDER, "utf8")).perWorker;
  const run = record(args, Date.now());
  run.ladder = {
    stepMs: ladder.stepMs,
    quietMs: ladder.quietMs,
    tailMs: ladder.tailMs,
    settleMs: ladder.settleMs,
    perWorker,
    steps: ladder.steps.length,
  };
  writeFileSync(join(out, "run.json"), `${JSON.stringify(run, null, 2)}\n`);

  const { server, info } = startTcpServer();
  const serverInfo = await info;
  try {
    await sleep(ladder.settleMs);
    let index = 0;
    for (const step of ladder.steps) {
      index += 1;
      const tag = `${String(index).padStart(2, "0")}-${step.name}`;
      const logmanBefore = `logman-${tag}-before.txt`;
      const logmanAfter = `logman-${tag}-after.txt`;
      writeFileSync(join(out, logmanBefore), logman());
      const startMs = Date.now();
      const procWorkers = [];
      const tcpWorkers = [];
      for (let left = step.proc; left > 0; left -= perWorker.proc) {
        procWorkers.push(
          await startWorker(PROC_WORKER, [
            String(Math.min(left, perWorker.proc)),
            String(ladder.stepMs),
          ]),
        );
      }
      for (let left = step.tcp; left > 0; left -= perWorker.tcp) {
        tcpWorkers.push(
          await startWorker(TCP_WORKER, [
            String(serverInfo.port),
            String(Math.min(left, perWorker.tcp)),
            String(ladder.stepMs),
          ]),
        );
      }
      const procDone = await Promise.all(procWorkers.map((w) => w.done));
      const tcpDone = await Promise.all(tcpWorkers.map((w) => w.done));
      const endMs = Date.now();
      await sleep(ladder.quietMs);
      writeFileSync(join(out, logmanAfter), logman());
      const rec = {
        name: step.name,
        procRate: step.proc,
        tcpRate: step.tcp,
        startMs,
        endMs,
        procWorkers: procWorkers.map((w) => w.pid),
        tcpWorkers: tcpWorkers.map((w) => w.pid),
        made: {
          processes: procDone.reduce((a, d) => a + (d.exited ?? 0), 0),
          procFailed: procDone.reduce((a, d) => a + (d.failed ?? 0), 0),
          connections: tcpDone.reduce((a, d) => a + (d.connected ?? 0), 0),
          tcpFailed: tcpDone.reduce((a, d) => a + (d.failed ?? 0), 0),
        },
        logmanBefore,
        logmanAfter,
      };
      appendFileSync(join(out, "steps.jsonl"), `${JSON.stringify(rec)}\n`);
      console.log(JSON.stringify({ event: "lab_endpoint_step", ...rec }));
    }
    // The agent sends what it holds within its heartbeat interval: the tail lets it deliver.
    await sleep(ladder.tailMs);
  } finally {
    const accepted = await stopTcpServer(server);
    run.tcp_server = { ...serverInfo, accepted };
  }
  run.endMs = Date.now();
  run.ended_at = new Date(run.endMs).toISOString();
  finish(args, run, out);
}

async function runR(args, out) {
  const run = record(args, Date.now());
  run.minutes = args.minutes;
  writeFileSync(join(out, "run.json"), `${JSON.stringify(run, null, 2)}\n`);
  const end = run.startMs + args.minutes * 60_000;
  while (Date.now() < end) {
    await sleep(Math.min(300_000, end - Date.now()));
    const left = Math.max(0, Math.round((end - Date.now()) / 60_000));
    console.log(JSON.stringify({ event: "lab_endpoint_r_window", minutes_left: left }));
  }
  run.endMs = Date.now();
  run.ended_at = new Date(run.endMs).toISOString();
  finish(args, run, out);
}

async function main() {
  let args;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (e) {
    console.error(`lab-endpoint: ${e.message}`);
    return e instanceof UsageError ? 2 : 1;
  }
  if (existsSync(args.out) && readdirSync(args.out).length > 0) {
    console.error(`lab-endpoint: ${args.out} is in use; give a new folder`);
    return 2;
  }
  if (!args.dry) {
    const why = refusal();
    if (why !== null) {
      console.error(`lab-endpoint: refused: ${why}`);
      return 3;
    }
  }
  mkdirSync(args.out, { recursive: true });
  if (args.mode === "61") await run61(args, args.out);
  else await runR(args, args.out);
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().then(
    (code) => {
      process.exitCode = code;
    },
    (e) => {
      console.error(`lab-endpoint: ${e?.stack ?? e}`);
      process.exitCode = 1;
    },
  );
}
