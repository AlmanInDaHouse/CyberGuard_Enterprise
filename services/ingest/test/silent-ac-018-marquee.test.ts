import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, expect, inject, onTestFinished, test } from "vitest";
import type { Config } from "../src/config.js";
import { type IngestServer, startIngest } from "../src/server.js";
import { issueToken } from "./helpers/db.js";
import { agentBinaryPath, prepareAgent, stopSessionsAfterExit } from "./helpers/marquee-agent.js";
import { startInOwnConsole } from "./helpers/own-console.js";
import {
  type SilenceDatabase,
  builtInAlerts,
  incidentsOf,
  minutes,
  scanHarness,
  silenceDatabase,
  silencesOf,
  silentFor,
} from "./helpers/silence.js";

// SPEC-036 silent_ac_018 — a real agent's goodbye. The real cg-agent binary in a console of its own,
// against the in-process ingest server and the suite's stores, says what the computer is with every
// heartbeat and, ended with a Ctrl+C, why it leaves. Six minutes later by the database's clock, which
// the test moves, a scan raises `cg.agent_stopped` for it, in an incident of its own.
//
// Windows only, elevated: an unelevated agent exits with code 9 before its first heartbeat. The
// scanner of ingest is off with its detection driver, so the only scan is the test's.

/** From the agent's start to its first heartbeat: the enrollment and the ETW session. */
const HEARD_WITHIN_MS = 30_000;
const POLL_MS = 100;

let db: SilenceDatabase;
let config: Config;
let server: IngestServer;

beforeAll(async () => {
  db = await silenceDatabase(inject("ingestConfig"), "ac_018");
  // The server's certificate is this database's CA's, so its pair is this file's too.
  const certDir = mkdtempSync(join(tmpdir(), "cg-silent-ac-018-"));
  config = {
    ...db.config,
    INGEST_SERVER_CERT_PATH: join(certDir, "server.pem"),
    INGEST_SERVER_KEY_PATH: join(certDir, "server-key.pem"),
    INGEST_ENROLL_TLS: true,
    INGEST_DETECT_INTERVAL_MS: 0,
  };
  server = await startIngest(config);
});

afterAll(async () => {
  await server?.close();
  await db?.drop();
});

interface AgentRow {
  agent_id: string;
  host_kind: string | null;
  leaving: string | null;
}

/** The database's one agent, once it was heard. */
async function heard(): Promise<AgentRow | undefined> {
  const read = await db.pool.query<AgentRow>(
    "SELECT agent_id, host_kind, leaving FROM agents WHERE last_seen IS NOT NULL",
  );
  return read.rows[0];
}

test.skipIf(process.platform !== "win32")(
  "silent_ac_018 marquee: a real agent ended with Ctrl+C says so, and raises one High alert",
  async () => {
    const startedAt = Date.now();
    const agent = prepareAgent({
      enrollUrl: server.enrollUrl,
      heartbeatUrl: server.heartbeatUrl,
      caCertPem: server.caCertPem,
      token: await issueToken(config, { orgId: "default" }),
    });
    const console_ = startInOwnConsole(agentBinaryPath(), ["--config", agent.agentTomlPath]);
    let exitCode: number | undefined;
    const settled = console_.exited.then(
      (code) => {
        exitCode = code;
      },
      () => {},
    );
    // Also when an assertion fails or vitest's timeout abandons the body.
    onTestFinished(async () => {
      console_.ctrlC();
      await settled;
      expect(stopSessionsAfterExit(false), "an ETW session of the agent's is left").toEqual([]);
      console.info(
        JSON.stringify({
          event: "silent_ac_018_marquee_complete",
          marquee_elapsed_seconds: (Date.now() - startedAt) / 1000,
        }),
      );
    });

    // (1) Its first heartbeat says what the computer is, and that it goes on.
    let row: AgentRow | undefined;
    while (row === undefined) {
      expect(
        exitCode === undefined,
        `the agent exited on its own, exit code ${exitCode} (9: a capture source refused for privilege at startup, as for an unelevated agent)`,
      ).toBe(true);
      expect(Date.now() - startedAt, "the agent's first heartbeat").toBeLessThan(HEARD_WITHIN_MS);
      await new Promise((r) => setTimeout(r, POLL_MS));
      row = await heard();
    }
    expect(row.host_kind).toMatch(/^(server|workstation)$/);
    expect(row.leaving).toBeNull();

    // (2) Ctrl+C: it stops as it should, and its last request says why.
    console_.ctrlC();
    expect(await console_.exited, "the agent's exit code").toBe(0);
    expect(await heard()).toEqual({ ...row, leaving: "stop" });

    // (3) Six minutes later.
    await silentFor(db.pool, row.agent_id, minutes(6));
    const harness = scanHarness(db.pool);
    await harness.scan();
    expect(harness.logged("silence_scan_failed")).toEqual([]);
    const alerts = await builtInAlerts(db.pool);
    expect(alerts).toEqual([
      expect.objectContaining({
        agent_id: row.agent_id,
        rule_id: "cg.agent_stopped",
        title: "Agent stopped while the computer was on",
        severity_id: 4,
      }),
    ]);
    expect(await incidentsOf(db.pool)).toEqual([
      expect.objectContaining({
        agent_id: row.agent_id,
        severity_id: 4,
        status: "open",
        alert_ids: [alerts[0]?.alert_id],
      }),
    ]);
    expect(await silencesOf(db.pool)).toEqual([
      expect.objectContaining({ agent_id: row.agent_id, leaving: "stop", open: true, ended: null }),
    ]);
  },
  90_000,
);
