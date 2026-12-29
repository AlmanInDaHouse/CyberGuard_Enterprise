// SPEC-040 §Operational §4: how many alerts each rule raises over ordinary use of this computer,
// told as counts alone. Not a test of the suite: run it alone, elevated, with
// bench/vitest.measure.config.ts (bench/README.md), on a computer whose owner agreed to it.
//
// The real cg-agent captures this computer for CG_MEASURE_MINUTES (60 without it), or until the
// file that CG_MEASURE_STOP names is deleted. Its events go to the suite's containers, which the
// run removes at its end, and the agent's folder with them. Then the production cycle runs over
// them with the repository's rules, as detection would have. What is printed holds numbers and
// rule ids (alerts-report.ts). It asserts only that the agent ran to the end and that its events
// were read.
import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, inject, test } from "vitest";
import type { Config } from "../../src/config.js";
import { startIngest } from "../../src/server.js";
import { issueToken } from "../../test/helpers/db.js";
import { isElevatedWindows, prepareAgent } from "../../test/helpers/marquee-agent.js";
import { type Out, reportAlerts } from "./alerts-report.js";

const MINUTES = Number(process.env.CG_MEASURE_MINUTES ?? "60");
const STOP_FILE = process.env.CG_MEASURE_STOP;
/** How often a line says how far the run is, and how often the stop file is looked for. */
const TOLD_EVERY_MS = 5 * 60_000;
const LOOKED_EVERY_MS = 2_000;

// The server's warnings name events by their ids: only its errors are printed.
const config: Config = {
  ...inject("ingestConfig"),
  INGEST_DETECT_INTERVAL_MS: 0,
  INGEST_LOG_LEVEL: "error",
};

const out: Out = (event, fields) => {
  console.info(JSON.stringify({ event, ...fields }));
};

test.skipIf(process.platform !== "win32" || !isElevatedWindows())(
  "measure_alerts: the alerts each rule raises over ordinary use, as counts",
  async () => {
    expect(MINUTES > 0 && MINUTES <= 24 * 60, "CG_MEASURE_MINUTES is a number of minutes").toBe(
      true,
    );
    expect(
      STOP_FILE === undefined || existsSync(STOP_FILE),
      "the file that CG_MEASURE_STOP names is there when the run begins",
    ).toBe(true);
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
      // The production heartbeat, in place of the marquees' one second.
      const toml = readFileSync(agent.agentTomlPath, "utf8");
      writeFileSync(
        agent.agentTomlPath,
        toml.replace("interval_seconds = 1\n", "interval_seconds = 30\n"),
      );

      const stop = new AbortController();
      const started = Date.now();
      let told = started;
      out("measure_alerts_started", { minutes: MINUTES });
      const watch = setInterval(() => {
        if (STOP_FILE !== undefined && !existsSync(STOP_FILE)) stop.abort();
        if (Date.now() - told >= TOLD_EVERY_MS) {
          told = Date.now();
          out("measure_alerts_running", { minutes: Math.round((told - started) / 60_000) });
        }
      }, LOOKED_EVERY_MS);
      const result = await agent
        .run(MINUTES * 60_000, stop.signal)
        .finally(() => clearInterval(watch));
      const minutes = (Date.now() - started) / 60_000;
      expect(
        result.endedByHarness,
        `the agent ended by itself, with exit code ${result.exitCode}`,
      ).toBe(true);

      const identity = JSON.parse(readFileSync(join(identityDir, "identity.json"), "utf8")) as {
        agent_id: string;
      };
      // A store's error can quote a stored value, and vitest prints an error whole: its name and
      // code alone go on.
      const read = await reportAlerts(config, "default", identity.agent_id, minutes, out).catch(
        (err: unknown) => {
          const { name, code } = err as { name?: string; code?: string | number };
          throw new Error(`the report failed: ${name ?? "error"} ${code ?? ""}`);
        },
      );
      expect(read.stored, "events captured").toBeGreaterThan(0);
      expect(read.evaluated, "every event was read").toBeGreaterThanOrEqual(read.stored);
    } finally {
      await server.close();
      if (identityDir !== undefined) rmSync(identityDir, { recursive: true, force: true });
    }
  },
  MINUTES * 60_000 + 15 * 60_000,
);
