import { type ChildProcess, spawn, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createClient } from "@clickhouse/client";
import pg from "pg";
import { afterAll, beforeAll, expect, inject, onTestFinished, test } from "vitest";
import type { Config } from "../src/config.js";
import { type IngestServer, startIngest } from "../src/server.js";
import { type ApiHarness, startApiHarness } from "./helpers/api-harness.js";
import { issueToken } from "./helpers/db.js";
import { type AgentRunResult, prepareAgent } from "./helpers/marquee-agent.js";
import { type OrderRow, channelRow, orderRow } from "./helpers/response.js";
import { createPgDatabase, dropPgDatabase, pgDatabaseUrl } from "./helpers/throwaway.js";

// SPEC-037 response_ac_012 — the response marquee, the whole path. The real cg-agent binary from
// a console, with its `[response]` table (the api's command key and a state file of its own),
// against the real stack: testcontainers, the in-process ingest server and the api.
//
// The test starts two processes of the same image. The Launch the agent captures of the first is
// stored with the creation time the kernel keeps of it, which the test reads by itself. A kill of
// that event, ordered through the api's own route, reaches the agent in a heartbeat's answer; the
// process ends, the other goes on, and the order's row reads `done` with `recorded_at`. An
// `isolate` for the same agent is `failed`, `not_installed` (§Operational §7), and Windows' own
// reading of its filtering platform names nothing of the product's.
//
// Ingest and the api share a Postgres database of this file's own, since no other test's has the
// api's schema, and the suite's ClickHouse and Redis. The detection driver is off.
//
// The elapsed times are logged on every run; the output holds no path and no name (SPEC-020
// §Operational §11). Windows only, elevated: an unelevated agent exits with code 9, and `netsh`
// reads the filtering platform for an administrator alone. Nothing here isolates the host: a
// console has no act on the filters.

const PG_DATABASE = "response_ac_012";
const ORG = "default";

/** The longest the agent runs; the test ends it as soon as it has read everything. */
const WINDOW_MS = 100_000;
/** From the agent's start to its first request: the enrollment and the ETW session. */
const READY_WITHIN_MS = 30_000;
/** From a process's start to its Launch in `cges_events`. */
const STORED_WITHIN_MS = 20_000;
/** NFR-037-001: an order is obeyed within one heartbeat interval, 1 s here and a loaded host's
 *  delays allowed for, and its outcome is recorded within 10 s of the act. */
const OBEYED_WITHIN_MS = 10_000;
const RECORDED_WITHIN_MS = 10_000;
const POLL_MS = 100;

/** The exit code the agent leaves an ended process with (`EXIT_CODE`, response/kill.rs). */
const ENDED_BY_AGENT = 1;
/** Between 1601-01-01, a FILETIME's, and 1970-01-01, in units of 100 ns. */
const EPOCHS_APART = 116_444_736_000_000_000n;

const FILTERS_RS = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "../../../agent/cg-agent/src/response/filters.rs",
);

let config: Config;
let server: IngestServer;
let api: ApiHarness;
let pool: pg.Pool;

beforeAll(async () => {
  const suite = inject("ingestConfig");
  await createPgDatabase(suite.INGEST_PG_URL, PG_DATABASE);
  // The server's certificate is this database's CA's, so its pair is this file's too.
  const certDir = mkdtempSync(join(tmpdir(), "cg-response-ac-012-"));
  config = {
    ...suite,
    INGEST_PG_URL: pgDatabaseUrl(suite.INGEST_PG_URL, PG_DATABASE),
    INGEST_SERVER_CERT_PATH: join(certDir, "server.pem"),
    INGEST_SERVER_KEY_PATH: join(certDir, "server-key.pem"),
    // Enrollment over TLS, as the agent requires it with [enrollment] (SPEC-023 §Operational §6).
    INGEST_ENROLL_TLS: true,
    INGEST_DETECT_INTERVAL_MS: 0,
  };
  server = await startIngest(config);
  api = await startApiHarness(config, ORG);
  pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
});

afterAll(async () => {
  await pool?.end();
  await api?.close();
  await server?.close();
  await dropPgDatabase(inject("ingestConfig").INGEST_PG_URL, PG_DATABASE);
});

/** A command interpreter that waits for a line of its input, and so ends with this process. */
function waiting(): ChildProcess {
  return spawn(join(process.env.SystemRoot ?? "C:\\Windows", "System32", "cmd.exe"), ["/d", "/k"], {
    stdio: ["pipe", "ignore", "ignore"],
    windowsHide: true,
  });
}

function running(process: ChildProcess): boolean {
  return process.pid !== undefined && process.exitCode === null && process.signalCode === null;
}

/** The creation time Windows keeps of a running process (`GetProcessTimes`), in Unix nanoseconds:
 *  read here, and not by the code under test. */
function kernelCreationTime(pid: number): string {
  const read = `[Diagnostics.Process]::GetProcessById(${pid}).StartTime.ToFileTimeUtc()`;
  const out = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", read], {
    encoding: "utf-8",
    windowsHide: true,
  });
  const filetime = out.stdout?.trim() ?? "";
  if (!/^\d+$/.test(filetime)) throw new Error(`no creation time of ${pid}: status ${out.status}`);
  return ((BigInt(filetime) - EPOCHS_APART) * 100n).toString();
}

interface LaunchRow {
  event_id: string;
  image_file_name: string;
  /** Unix nanoseconds, decimal. */
  kernel_created_time: string | null;
}

/** The agent's Launch of the process `pid` that this one started, once it is stored. */
async function launchOf(agentId: string, pid: number): Promise<LaunchRow | undefined> {
  const ch = createClient({
    url: config.INGEST_CH_URL,
    username: config.INGEST_CH_USER,
    password: config.INGEST_CH_PASSWORD,
    database: config.INGEST_CH_DB,
  });
  try {
    const rs = await ch.query({
      query: `
        SELECT toString(event_id) AS event_id, image_file_name,
               toString(toUnixTimestamp64Nano(process_kernel_created_time)) AS kernel_created_time
        FROM cges_events FINAL
        WHERE agent_id = {agent:String} AND class_uid = 1007 AND activity_id = 1
          AND process_pid = {pid:UInt32} AND process_parent_pid = {parent:UInt32}
      `,
      query_params: { agent: agentId, pid, parent: process.pid },
      format: "JSONEachRow",
    });
    return (await rs.json<LaunchRow>())[0];
  } finally {
    await ch.close();
  }
}

/** The order's row once ingest recorded its report. */
async function reported(commandId: string): Promise<OrderRow | undefined> {
  const row = await orderRow(pool, commandId);
  return row.recorded_at === null ? undefined : row;
}

/** The keys of the product's provider and sublayer, which each filter of an isolation names, from
 *  the agent's source and as Windows writes them. */
function productKeys(): string[] {
  const source = readFileSync(FILTERS_RS, "utf8");
  return ["PROVIDER", "SUBLAYER"].map((name) => {
    const found = new RegExp(`^pub const ${name}: u128 = 0x([0-9a-f_]+);`, "m").exec(source)?.[1];
    if (found === undefined) throw new Error(`no ${name} in ${FILTERS_RS}`);
    const hex = found.replaceAll("_", "").padStart(32, "0");
    return hex.replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, "$1-$2-$3-$4-$5");
  });
}

/** What `netsh wfp show state` writes of the host's filtering platform, in lower case. It reads,
 *  and changes nothing. */
function filteringState(): string {
  const dir = mkdtempSync(join(tmpdir(), "cg-response-wfp-"));
  try {
    const file = join(dir, "state.xml");
    const { status } = spawnSync("netsh", ["wfp", "show", "state", `file=${file}`], {
      stdio: "ignore",
      windowsHide: true,
    });
    expect(status, "netsh reads the filtering platform, for an administrator alone").toBe(0);
    return readFileSync(file, "utf8").toLowerCase();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test.skipIf(process.platform !== "win32")(
  "response_ac_012 marquee: a kill of a captured Launch ends the process and is recorded, and a console isolates nothing",
  async () => {
    const startedAt = Date.now();
    const seconds = (since: number) => (Date.now() - since) / 1000;
    const times: Record<string, number> = {};
    const processes: ChildProcess[] = [];
    const stop = new AbortController();

    const agent = prepareAgent({
      enrollUrl: server.enrollUrl,
      heartbeatUrl: server.heartbeatUrl,
      caCertPem: server.caCertPem,
      token: await issueToken(config, { orgId: ORG }),
      commandKey: api.commandKey.text,
    });
    const run = agent.run(WINDOW_MS, stop.signal);
    let ended: AgentRunResult | undefined;
    let runFailure: unknown;
    const settled = run.then(
      (result) => {
        ended = result;
      },
      (err: unknown) => {
        runFailure = err;
      },
    );
    // Also when an assertion fails or vitest's timeout abandons the body.
    onTestFinished(async () => {
      console.info(
        JSON.stringify({
          event: "response_ac_012_marquee_complete",
          marquee_elapsed_seconds: seconds(startedAt),
          ...times,
        }),
      );
      for (const process of processes) process.kill();
      stop.abort();
      await settled;
    });

    /** `read`'s first value, asked for until `ms` pass or the agent ends. */
    const observed = async <T>(
      what: string,
      ms: number,
      read: () => Promise<T | undefined>,
    ): Promise<T> => {
      const deadline = Date.now() + ms;
      for (;;) {
        const value = await read();
        if (value !== undefined) return value;
        if (runFailure !== undefined) throw runFailure;
        // A boolean, so that the agent's output is not printed: the marquees keep it redacted.
        expect(
          ended === undefined,
          `${what}: the agent exited on its own, exit code ${ended?.exitCode} (9: a capture source refused for privilege at startup, as for an unelevated agent; 1: among others, an instance lock refused to an unelevated token that controls ETW sessions)`,
        ).toBe(true);
        expect(Date.now(), `${what}: none within ${ms} ms`).toBeLessThan(deadline);
        await new Promise((r) => setTimeout(r, POLL_MS));
      }
    };

    // The agent's first request, which leaves once its ETW session is open: it pinned the api's
    // key from its table. The database is this file's, so its one agent is this one.
    const agentId = await observed("the agent's first request", READY_WITHIN_MS, async () => {
      const agents = await pool.query<{ agent_id: string }>(
        "SELECT agent_id FROM agents WHERE command_state_at IS NOT NULL",
      );
      return agents.rows[0]?.agent_id;
    });
    times.agent_ready_seconds = seconds(startedAt);
    expect(await channelRow(pool, agentId)).toMatchObject({
      command_key_id: api.commandKey.id,
      command_sequence: "0",
      isolation: "none",
    });

    // (1) The Launch, with the kernel's creation time.
    const spawnedAt = Date.now();
    const target = waiting();
    const other = waiting();
    processes.push(target, other);
    const pid = target.pid;
    if (pid === undefined) throw new Error("the process must start");
    const launch = await observed("the process's Launch", STORED_WITHIN_MS, () =>
      launchOf(agentId, pid),
    );
    times.launch_stored_seconds = seconds(spawnedAt);
    expect(launch.kernel_created_time, "the creation time GetProcessTimes gives").toBe(
      kernelCreationTime(pid),
    );

    // (2) The kill of that event, by the api's own route: its command holds the event's values.
    expect(running(target), "it waits for its input until it is ended").toBe(true);
    const orderedAt = Date.now();
    const kill = await api.order("kill", { event_id: launch.event_id });
    expect(kill.status, String(kill.body.error)).toBe(201);
    expect(kill.body).toMatchObject({
      agent_id: agentId,
      action: "kill",
      target: { event_id: launch.event_id, pid, image_path: launch.image_file_name },
      state: "pending",
    });
    const killId = String(kill.body.command_id);

    // (3) The process ends, by the handle this process holds of it, and it alone.
    const exitCode = await observed(
      "the process's end",
      OBEYED_WITHIN_MS,
      async () => target.exitCode ?? undefined,
    );
    const endedAt = Date.now();
    times.kill_obeyed_seconds = seconds(orderedAt);
    expect(exitCode).toBe(ENDED_BY_AGENT);

    // (4) The row: an answer carried the order, and the agent's report is recorded.
    const done = await observed("the kill's report", RECORDED_WITHIN_MS, () => reported(killId));
    times.kill_recorded_seconds = seconds(endedAt);
    expect(done).toEqual({
      first_sent_at: expect.any(Date),
      outcome: "done",
      outcome_detail: null,
      outcome_step: null,
      outcome_at: expect.any(Date),
      recorded_at: expect.any(Date),
    });
    expect((await api.readOrder(killId)).body).toMatchObject({ state: "done" });
    expect(running(other), "the other process of the same image goes on").toBe(true);

    // (5) An isolation, which a console does not do.
    const isolation = await api.order("isolate", { agent_ids: [agentId] });
    expect(isolation.status, String(isolation.body.error)).toBe(200);
    const [item] = isolation.body.items as {
      order: { command_id: string } | null;
      refused: string | null;
    }[];
    expect(item?.refused).toBeNull();
    const isolateId = String(item?.order?.command_id);
    const failed = await observed("the isolation's report", RECORDED_WITHIN_MS, () =>
      reported(isolateId),
    );
    expect(failed).toMatchObject({
      outcome: "failed",
      outcome_detail: "not_installed",
      outcome_step: null,
    });
    expect(await channelRow(pool, agentId)).toMatchObject({
      command_sequence: "2",
      isolation: "none",
      isolation_since: null,
      command_signature_refused_at: null,
    });

    // The agent obeyed both to the end: it ran until this test stopped it.
    stop.abort();
    await settled;
    if (runFailure !== undefined) throw runFailure;
    expect(ended?.endedByHarness, `the agent's exit code ${ended?.exitCode}`).toBe(true);
    expect(ended?.stderr.includes("panic"), "the agent panicked (its stderr is withheld)").toBe(
      false,
    );
    // Its state file is its table's.
    expect(
      JSON.parse(readFileSync(join(agent.identityDir, "response.json"), "utf8")),
    ).toMatchObject({ pin: api.commandKey.text, last_sequence: 2, isolation: null });

    // (6) The host has no filter of the product's. A state that names none of Windows' own was
    // not read.
    const state = filteringState();
    expect(
      ["fwpm_layer_ale_auth_connect_v4", "microsoft corporation"].some((own) =>
        state.includes(own),
      ),
      `a state of the filtering platform, of ${state.length} characters`,
    ).toBe(true);
    expect(
      productKeys().filter((key) => state.includes(key)),
      "the product's provider and sublayer on this host (cg-agent.exe --release-isolation removes them)",
    ).toEqual([]);
  },
  // Above the bounds of the steps together, which each fail first and name themselves.
  120_000,
);
