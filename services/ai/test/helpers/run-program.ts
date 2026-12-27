import { type ChildProcess, spawn } from "node:child_process";
import { once } from "node:events";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const PACKAGE_DIR = join(dirname(fileURLToPath(import.meta.url)), "../..");

export interface Program {
  child: ChildProcess;
  /** Everything it wrote. */
  readonly out: string;
  readonly err: string;
  /** Its address, once it listens; it throws when the program ends first. */
  listening(): Promise<string>;
  /** Its exit code, once it ends. */
  ended(): Promise<number | null>;
  /** SIGTERM, or what stands for it on Windows. */
  stop(): void;
}

/**
 * `file` as a process of its own, with `env` beside the few variables Node needs. The variables of
 * the test's own process do not reach it.
 */
export function runProgram(file: string, env: Record<string, string>): Program {
  const kept = ["PATH", "Path", "SystemRoot", "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE"];
  const child = spawn(process.execPath, ["--import", "tsx", file], {
    cwd: PACKAGE_DIR,
    env: {
      ...Object.fromEntries(
        kept.flatMap((name) => {
          const value = process.env[name];
          return value === undefined ? [] : [[name, value]];
        }),
      ),
      ...env,
    },
    stdio: ["ignore", "pipe", "pipe", "ipc"],
  });
  let out = "";
  let err = "";
  child.stdout?.setEncoding("utf8").on("data", (part: string) => {
    out += part;
  });
  child.stderr?.setEncoding("utf8").on("data", (part: string) => {
    err += part;
  });
  const ended = once(child, "close").then(([code]) => code as number | null);
  return {
    child,
    get out() {
      return out;
    },
    get err() {
      return err;
    },
    async listening() {
      const begun = Date.now();
      for (;;) {
        const port = /listening on port (\d+)/.exec(err)?.[1];
        if (port !== undefined) return `http://127.0.0.1:${port}`;
        if (child.exitCode !== null) throw new Error(`it ended with ${child.exitCode}: ${err}`);
        if (Date.now() - begun > 60_000) throw new Error("it did not listen within 60 s");
        await new Promise((r) => setTimeout(r, 25));
      }
    },
    ended: () => ended,
    stop() {
      if (process.platform === "win32") child.send("stop");
      else child.kill("SIGTERM");
    },
  };
}
