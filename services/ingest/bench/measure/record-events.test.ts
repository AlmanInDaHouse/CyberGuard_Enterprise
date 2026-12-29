// SPEC-039 Amendment 2026-12-29: an hour of ordinary use of this computer, kept for the triage's
// evaluation. Not a test of the suite: run it alone, elevated, with bench/vitest.measure.config.ts
// (bench/README.md), on a computer whose owner agreed to it.
//
// The real cg-agent captures this computer for CG_MEASURE_MINUTES (60 without it), or until the
// file that CG_MEASURE_STOP names is deleted, as measure-alerts.test.ts does. Its rows are then
// written to the folder CG_RECORD_DIR, which must exist and be empty and which no part of the
// repository is, and the containers that held them are removed. They hold command lines: whoever
// runs this closes that folder to other accounts and deletes it once the evaluation ends. What is
// printed is counts.
import { existsSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, inject, test } from "vitest";
import type { Config } from "../../src/config.js";
import { startIngest } from "../../src/server.js";
import { issueToken } from "../../test/helpers/db.js";
import { isElevatedWindows, prepareAgent } from "../../test/helpers/marquee-agent.js";
import { recordEvents, runningProcesses, writeSurroundings } from "./events-record.js";

const MINUTES = Number(process.env.CG_MEASURE_MINUTES ?? "60");
const STOP_FILE = process.env.CG_MEASURE_STOP;
const DIR = process.env.CG_RECORD_DIR ?? "";
const REPOSITORY = resolve(dirname(fileURLToPath(import.meta.url)), "../../../..");
const TOLD_EVERY_MS = 5 * 60_000;
const LOOKED_EVERY_MS = 2_000;

const config: Config = {
  ...inject("ingestConfig"),
  INGEST_DETECT_INTERVAL_MS: 0,
  INGEST_LOG_LEVEL: "error",
};

const out = (event: string, fields: Record<string, number>): void => {
  console.info(JSON.stringify({ event, ...fields }));
};

test.skipIf(process.platform !== "win32" || !isElevatedWindows())(
  "record_events: an hour of ordinary use, kept on this computer",
  async () => {
    expect(MINUTES > 0 && MINUTES <= 24 * 60, "CG_MEASURE_MINUTES is a number of minutes").toBe(
      true,
    );
    expect(
      STOP_FILE === undefined || existsSync(STOP_FILE),
      "the file that CG_MEASURE_STOP names is there when the run begins",
    ).toBe(true);
    expect(DIR !== "" && existsSync(DIR) && readdirSync(DIR).length === 0, "an empty folder").toBe(
      true,
    );
    expect(relative(REPOSITORY, resolve(DIR)).startsWith(".."), "outside the repository").toBe(
      true,
    );

    const server = await startIngest({ ...config, INGEST_ENROLL_TLS: true });
    let identityDir: string | undefined;
    try {
      const agent = prepareAgent({
        enrollUrl: server.enrollUrl,
        heartbeatUrl: server.heartbeatUrl,
        caCertPem: server.caCertPem,
        token: await issueToken(config),
      });
      identityDir = agent.identityDir;
      const toml = readFileSync(agent.agentTomlPath, "utf8");
      writeFileSync(
        agent.agentTomlPath,
        toml.replace("interval_seconds = 1\n", "interval_seconds = 30\n"),
      );

      const running = runningProcesses();
      const stop = new AbortController();
      const started = Date.now();
      let told = started;
      out("record_events_started", { minutes: MINUTES, running: running.length });
      const watch = setInterval(() => {
        if (STOP_FILE !== undefined && !existsSync(STOP_FILE)) stop.abort();
        if (Date.now() - told >= TOLD_EVERY_MS) {
          told = Date.now();
          out("record_events_running", { minutes: Math.round((told - started) / 60_000) });
        }
      }, LOOKED_EVERY_MS);
      const result = await agent
        .run(MINUTES * 60_000, stop.signal)
        .finally(() => clearInterval(watch));
      const minutes = Math.round((Date.now() - started) / 60_000);

      const identity = JSON.parse(readFileSync(join(identityDir, "identity.json"), "utf8")) as {
        agent_id: string;
      };
      // Kept before anything is asserted: an agent that ended early leaves the minutes it had. A
      // store's error can quote a value, so its name and code alone go on.
      writeSurroundings(DIR, running, { recorder: [process.pid, process.ppid], minutes });
      const events = await recordEvents(config, identity.agent_id, DIR).catch((err: unknown) => {
        const { name, code } = err as { name?: string; code?: string | number };
        throw new Error(`the recording failed: ${name ?? "error"} ${code ?? ""}`);
      });
      out("record_events_kept", { minutes, events });
      expect(
        result.endedByHarness,
        `the agent ended by itself, with exit code ${result.exitCode}`,
      ).toBe(true);
      expect(events, "events captured").toBeGreaterThan(0);
    } finally {
      await server.close();
      if (identityDir !== undefined) rmSync(identityDir, { recursive: true, force: true });
    }
  },
  MINUTES * 60_000 + 15 * 60_000,
);
