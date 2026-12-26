import { type ChildProcess, execFileSync, spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

// services/ingest/test/helpers -> repo root is four levels up.
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "..");

/** Locate the compiled cg-agent binary (built by `cargo build -p cg-agent`). */
export function agentBinaryPath(): string {
  const exe = process.platform === "win32" ? "cg-agent.exe" : "cg-agent";
  for (const profile of ["release", "debug"]) {
    const p = join(REPO_ROOT, "target", profile, exe);
    if (existsSync(p)) {
      return p;
    }
  }
  throw new Error(
    "cg-agent binary not found under target/{release,debug}; run `cargo build -p cg-agent` first",
  );
}

/**
 * True on Windows when this process is elevated. On Windows the agent's
 * secure path opens its ETW sessions and an unelevated agent exits with
 * code 9 before its first heartbeat (SPEC-017 §Operational §1), so a
 * suite that needs the agent's heartbeats runs there only elevated.
 * `net session` succeeds only for an elevated process.
 */
export function isElevatedWindows(): boolean {
  if (process.platform !== "win32") {
    return false;
  }
  try {
    execFileSync("net", ["session"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

/** The ETW sessions the agent opens, by name (`SESSION_NAMES`, agent/cg-agent/src/etw/mod.rs). */
export const AGENT_ETW_SESSIONS: readonly string[] = [
  "CGAgent-KernelProcess",
  "CGAgent-KernelTrace",
];

/** `logman`'s exit status when no session of the name exists (PLA_E_DCS_NOT_FOUND). */
const PLA_E_DCS_NOT_FOUND = 0x80300002;
/** `logman`'s exit status for a session this process may not query or stop (E_ACCESSDENIED). */
const E_ACCESSDENIED = 0x80070005;
/**
 * `logman`'s exit status for a session being torn down, its provider already gone
 * (HRESULT_FROM_WIN32(ERROR_WMI_GUID_NOT_FOUND)): a passing answer, asked again (debt #161).
 */
const WMI_GUID_NOT_FOUND = 0x80071068;
/** How many times, and how often, a query is asked again (debt #161). */
const SESSION_POLLS = 20;
const SESSION_POLL_MS = 250;
/**
 * How many queries a stopped session is awaited for (15 s), and every how many of them the
 * stop is issued again: after a full suite a session has outlived its stop for more than
 * 5 s, which alone it never did (debt #174). A stop refused for access is final.
 */
const STOP_POLLS = 60;
const RESTOP_EVERY = 4;

/** An exit status as the logs write it. */
function hex(status: number | null): string | null {
  return status === null ? null : `0x${status.toString(16)}`;
}

/** Blocks for `ms` (the harness's teardown and exit handlers are synchronous). */
export type Wait = (ms: number) => void;
const sleepSync: Wait = (ms) => {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
};

/** Runs `logman` with `args` and returns its exit status (`null` if it did not run). */
export type Logman = (args: readonly string[]) => number | null;

const runLogman: Logman = (args) => spawnSync("logman", [...args], { stdio: "ignore" }).status;

/**
 * Whether a session of the name exists. A query answered with access denied
 * means it exists and this process may not query it: for a name with no
 * session the answer is PLA_E_DCS_NOT_FOUND, elevated or not.
 */
function etwSessionRunning(name: string, logman: Logman, wait: Wait): boolean {
  let status = logman(["query", name, "-ets"]);
  // A session being torn down answers so for a moment: asked again, with a bound.
  for (let i = 1; i < SESSION_POLLS && status === WMI_GUID_NOT_FOUND; i++) {
    wait(SESSION_POLL_MS);
    status = logman(["query", name, "-ets"]);
  }
  if (status === 0 || status === E_ACCESSDENIED) {
    return true;
  }
  if (status === PLA_E_DCS_NOT_FOUND) {
    return false;
  }
  throw new Error(
    `logman query ${name} -ets failed: ${status === null ? "it did not run" : `exit status 0x${status.toString(16)}`}`,
  );
}

/**
 * Stop each named ETW session that is running (Windows). Returns the names
 * still running afterwards: an unelevated process cannot stop a session an
 * elevated agent started (debt #63, docs/handoff-session-37.md). A stopped
 * session is awaited until it is gone, with a bound (debt #161), the stop issued
 * again meanwhile, unless it was refused for access; a session left is logged with
 * each stop's exit status (debt #174).
 */
export function stopEtwSessions(
  names: readonly string[],
  logman: Logman = runLogman,
  wait: Wait = sleepSync,
): string[] {
  const left: string[] = [];
  for (const name of names) {
    if (!etwSessionRunning(name, logman, wait)) {
      continue;
    }
    const stops = [logman(["stop", name, "-ets"])];
    const refused = stops[0] === E_ACCESSDENIED;
    let running = refused || etwSessionRunning(name, logman, wait);
    for (let i = 1; i < STOP_POLLS && running && !refused; i++) {
      if (i % RESTOP_EVERY === 0) {
        stops.push(logman(["stop", name, "-ets"]));
      }
      wait(SESSION_POLL_MS);
      running = etwSessionRunning(name, logman, wait);
    }
    if (running) {
      left.push(name);
      console.log(
        JSON.stringify({
          event: "marquee_agent_etw_session_left",
          session: name,
          stop_statuses: stops.map(hex),
        }),
      );
    } else {
      console.log(JSON.stringify({ event: "marquee_agent_etw_session_stopped", session: name }));
    }
  }
  return left;
}

/**
 * The marquee agents still running. vitest runs each test file in a
 * process of its own (`vitest.config.ts`), so the set holds one file's
 * agents; it lives on `globalThis`, whatever the number of times the file
 * evaluates this module.
 */
function liveAgents(): Set<ChildProcess> {
  const g = globalThis as { __cgMarqueeLiveAgents?: Set<ChildProcess> };
  g.__cgMarqueeLiveAgents ??= new Set();
  return g.__cgMarqueeLiveAgents;
}

/**
 * Once a marquee's agent has exited (Windows): stop the agent's ETW
 * sessions and return the names still running. While another marquee agent
 * of the same file runs — this one outlived a test that failed before it
 * awaited the run — the name is that agent's, whose start reclaimed this
 * one's session, so nothing is stopped. An agent its file leaves running
 * ends with the file's process, and the suite's teardown stops the session
 * it leaves (`global-setup.ts`).
 */
export function stopSessionsAfterExit(
  othersRunning: boolean,
  logman: Logman = runLogman,
  wait: Wait = sleepSync,
): string[] {
  if (othersRunning) {
    console.log(
      JSON.stringify({
        event: "marquee_agent_etw_stop_skipped",
        reason: "another marquee agent is running",
      }),
    );
    return [];
  }
  return stopEtwSessions(AGENT_ETW_SESSIONS, logman, wait);
}

export interface AgentRunResult {
  exitCode: number | null;
  stdout: string;
  stderr: string;
  /** The agent process's PID (SPEC-019 net_ac_010: its own connections are not reported). */
  pid: number | undefined;
  /**
   * True when the harness ended the agent after `runMs`; false when the agent
   * exited on its own first (SPEC-006 Amendment 2026-10-31, debt #4).
   */
  endedByHarness: boolean;
}

export interface MarqueeAgent {
  identityDir: string;
  agentTomlPath: string;
  /**
   * Run the agent (enroll + heartbeat), then SIGINT after `runMs`, or when
   * `stop` aborts if that is sooner. On Windows it then stops the agent's ETW
   * sessions unless another marquee agent is running, and rejects if one is
   * still running.
   */
  run(runMs?: number, stop?: AbortSignal): Promise<AgentRunResult>;
}

/**
 * Prepare a real cg-agent: write its `agent.toml` with `server.url` (enrollment, over
 * TLS since SPEC-023, the agent trusting its anchor), `server.heartbeat_url` (mTLS), the
 * server CA as `trust_anchor_path`,
 * and an `[enrollment]` block carrying the issued token. One `main()` run does
 * enroll-then-heartbeat (SPEC-003 Amendment 2026-05-22) on the secure path,
 * which on Windows also captures processes (SPEC-017). With `commandKey`, a console's
 * `[response]` table too: the key it pins and its state file, `response.json` beside its
 * identity (SPEC-037 §Operational §7).
 */
export function prepareAgent(args: {
  enrollUrl: string;
  heartbeatUrl: string;
  caCertPem: string;
  token: string;
  commandKey?: string;
}): MarqueeAgent {
  const dir = mkdtempSync(join(tmpdir(), "cg-agent-marquee-"));
  const caPath = join(dir, "server-ca.pem");
  writeFileSync(caPath, args.caCertPem);
  const tomlPath = join(dir, "agent.toml");
  const toml = [
    "[server]",
    `url = ${JSON.stringify(args.enrollUrl)}`,
    `heartbeat_url = ${JSON.stringify(args.heartbeatUrl)}`,
    `trust_anchor_path = ${JSON.stringify(caPath)}`,
    "",
    "[agent]",
    'id = "01934abc-def0-7000-89ab-0000000000bb"',
    'hostname = "MARQUEE-PC"',
    "",
    "[heartbeat]",
    "interval_seconds = 1",
    "request_timeout_seconds = 5",
    "max_retries = 3",
    "backoff_initial_ms = 100",
    "backoff_factor = 2.0",
    "backoff_max_ms = 1000",
    "",
    "[enrollment]",
    `token = ${JSON.stringify(args.token)}`,
    `cert_path = ${JSON.stringify(join(dir, "cert.pem"))}`,
    `key_path = ${JSON.stringify(join(dir, "key.dat"))}`,
    `identity_path = ${JSON.stringify(join(dir, "identity.json"))}`,
    "timeout_seconds = 30",
    "max_retries = 3",
    "backoff_initial_ms = 100",
    "backoff_factor = 2.0",
    "",
    "[tls]",
    'minimum_version = "1.3"',
    "",
    "[envelope]",
    'canonical_form = "JCS"',
    "",
    ...(args.commandKey === undefined
      ? []
      : [
          "[response]",
          `command_key = ${JSON.stringify(args.commandKey)}`,
          `state_path = ${JSON.stringify(join(dir, "response.json"))}`,
          "",
        ]),
  ].join("\n");
  writeFileSync(tomlPath, toml);

  return {
    identityDir: dir,
    agentTomlPath: tomlPath,
    run(runMs = 4000, stop?: AbortSignal): Promise<AgentRunResult> {
      const running = new Promise<AgentRunResult>((resolveRun, rejectRun) => {
        const child = spawn(agentBinaryPath(), ["--config", tomlPath], {
          stdio: ["ignore", "pipe", "pipe"],
        });
        const live = liveAgents();
        live.add(child);
        let stdout = "";
        let stderr = "";
        child.stdout.on("data", (d: Buffer) => {
          stdout += d.toString("utf8");
        });
        child.stderr.on("data", (d: Buffer) => {
          stderr += d.toString("utf8");
        });
        let endedByHarness = false;
        const end = () => {
          endedByHarness = true;
          child.kill("SIGINT");
        };
        const timer = setTimeout(end, runMs);
        stop?.addEventListener("abort", end, { once: true });
        const settled = () => {
          clearTimeout(timer);
          stop?.removeEventListener("abort", end);
        };
        child.on("error", (e) => {
          settled();
          live.delete(child);
          rejectRun(e);
        });
        child.on("exit", (code) => {
          settled();
          live.delete(child);
          // On Windows `kill("SIGINT")` is a forced termination: the agent's
          // shutdown, which stops its ETW session, does not run (debt #63).
          // A rejection names the agent's exit code, not its stderr: the
          // marquees print their output redacted (SPEC-020 §Operational §11).
          const agentExit = `agent exit code ${code}`;
          let left: string[];
          try {
            left = process.platform === "win32" ? stopSessionsAfterExit(live.size > 0) : [];
          } catch (e) {
            rejectRun(new Error(`${(e as Error).message}; ${agentExit}`, { cause: e }));
            return;
          }
          if (left.length > 0) {
            rejectRun(
              new Error(
                `the agent's ETW session ${left.join(", ")} is still running after the run and could not be stopped; a session an elevated agent started stops only elevated (logman stop <name> -ets); ${agentExit}`,
              ),
            );
            return;
          }
          resolveRun({ exitCode: code, stdout, stderr, pid: child.pid, endedByHarness });
        });
      });
      // A marquee awaits the run seconds after it starts; a rejection that
      // comes first must reach that await, not count as unhandled.
      running.catch(() => {});
      return running;
    },
  };
}
