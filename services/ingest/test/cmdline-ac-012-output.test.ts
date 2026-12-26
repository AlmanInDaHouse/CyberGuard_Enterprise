import { type ChildProcess, spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { type Server, createServer, request } from "node:http";
import { type AddressInfo, createServer as createTcpServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { issueToken } from "./helpers/db.js";
import {
  type AgentIdentity,
  buildSignedEnvelope,
  enroll,
  postHeartbeat,
} from "./helpers/test-client.js";
import {
  createChDatabase,
  createPgDatabase,
  dropChDatabase,
  dropPgDatabase,
  pgDatabaseUrl,
  withChClient,
} from "./helpers/throwaway.js";

// cmdline_ac_012 — SPEC-021 §Operational §5, ingest's lines: at its most verbose level, neither a
// command line nor a user's SID is in ingest's output, in its answers or in ClickHouse's query log:
// not for an accepted POST, a refused one or an insert ClickHouse refuses, whose message quotes both
// texts, and not for a detection pass whose read brings them and then cannot be parsed (§Data
// contracts §6). Ingest runs as a process of its own, whose stdout and stderr are what is read, on
// databases of its own, and reaches ClickHouse through a proxy of the test that can spoil the
// forward read's answer. `system.text_log`, `system.errors` and the server's own log are the
// bundle's (deploy/docker/test/).

const PACKAGE_DIR = join(dirname(fileURLToPath(import.meta.url)), "..");
const CH_DB = "cmdline_ac_012";
const PG_DB = "cmdline_ac_012";

/** What the line and the SID are known by: neither is a text ingest or ClickHouse writes itself. */
const LINE = "ZQLINE";
const SID = "77192604";
/** A line that is no JSON, whose parse error quotes it whole. */
const SPOILT = `x${LINE} ${SID}`;
/** The word of a line that the test's constraint refuses. */
const REFUSED = "refuse-this-one";

let config: Config;
let child: ChildProcess;
let caCertPem: string;
let heartbeatUrl: string;
let identity: AgentIdentity;
let certDir: string;
let proxy: Awaited<ReturnType<typeof clickHouseProxy>>;
let output = "";

/**
 * An HTTP proxy to ClickHouse. While `spoil` is set, the forward read's answer (the query with the
 * `batch` parameter) ends with SPOILT after its rows; `spoiltRows` counts those that held LINE.
 */
async function clickHouseProxy(target: string) {
  const to = new URL(target);
  const state = { spoil: false, spoiltRows: 0 };
  const server: Server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks);
      const spoil = state.spoil && body.includes("LIMIT {batch:UInt32}");
      const upstream = request(
        {
          host: to.hostname,
          port: to.port,
          path: req.url,
          method: req.method,
          headers: req.headers,
        },
        (answer) => {
          const parts: Buffer[] = [];
          answer.on("data", (c: Buffer) => parts.push(c));
          answer.on("end", () => {
            const rows = Buffer.concat(parts);
            if (spoil && rows.includes(LINE)) state.spoiltRows += 1;
            const {
              "transfer-encoding": _chunked,
              "content-length": _length,
              ...headers
            } = answer.headers;
            res.writeHead(answer.statusCode ?? 502, headers);
            res.end(spoil ? Buffer.concat([rows, Buffer.from(`${SPOILT}\n`)]) : rows);
          });
        },
      );
      upstream.on("error", () => res.destroy());
      upstream.end(body);
    });
  });
  await new Promise<void>((resolve) => server.listen({ host: "127.0.0.1", port: 0 }, resolve));
  return {
    url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    state,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  };
}

/** A port on 127.0.0.1 that was free a moment ago. */
function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createTcpServer();
    server.once("error", reject);
    server.listen({ host: "127.0.0.1", port: 0 }, () => {
      const { port } = server.address() as AddressInfo;
      server.close(() => resolve(port));
    });
  });
}

/** Wait until `done`, at most `ms`; the process's end fails the wait. */
async function until(what: string, done: () => boolean | Promise<boolean>, ms = 60_000) {
  const start = Date.now();
  while (!(await done())) {
    if (child.exitCode !== null) throw new Error(`ingest ended while waiting for ${what}`);
    if (Date.now() - start > ms) throw new Error(`waited ${ms} ms for ${what}`);
    await new Promise((r) => setTimeout(r, 100));
  }
}

beforeAll(async () => {
  config = inject("ingestConfig");
  await createChDatabase(config, CH_DB);
  await createPgDatabase(config.INGEST_PG_URL, PG_DB);
  certDir = mkdtempSync(join(tmpdir(), "cg-cmdline-012-"));
  proxy = await clickHouseProxy(config.INGEST_CH_URL);
  const pgUrl = pgDatabaseUrl(config.INGEST_PG_URL, PG_DB);
  const enrollPort = await freePort();
  const heartbeatPort = await freePort();
  child = spawn(process.execPath, ["--import", "tsx", "src/index.ts"], {
    cwd: PACKAGE_DIR,
    env: {
      ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("INGEST_"))),
      INGEST_PG_URL: pgUrl,
      INGEST_REDIS_URL: config.INGEST_REDIS_URL,
      INGEST_CH_URL: proxy.url,
      INGEST_CH_USER: config.INGEST_CH_USER,
      INGEST_CH_PASSWORD: config.INGEST_CH_PASSWORD,
      INGEST_CH_DB: CH_DB,
      INGEST_SERVER_CERT_PATH: join(certDir, "server.pem"),
      INGEST_SERVER_KEY_PATH: join(certDir, "server-key.pem"),
      INGEST_CA_PASSPHRASE: config.INGEST_CA_PASSPHRASE,
      INGEST_RUN_MIGRATIONS: "true",
      INGEST_ENROLL_PORT: String(enrollPort),
      INGEST_ENROLL_TLS: "false",
      INGEST_HEARTBEAT_PORT: String(heartbeatPort),
      INGEST_LOG_LEVEL: "trace",
      INGEST_DETECT_INTERVAL_MS: "250",
      INGEST_DETECT_RULES_DIR: config.INGEST_DETECT_RULES_DIR,
      INGEST_SOAR_PLAYBOOKS_DIR: config.INGEST_SOAR_PLAYBOOKS_DIR ?? "",
    },
  });
  for (const stream of [child.stdout, child.stderr]) {
    stream?.setEncoding("utf8").on("data", (d: string) => {
      output += d;
    });
  }
  const enrollUrl = `http://127.0.0.1:${enrollPort}`;
  await until("its first answer", () =>
    fetch(`${enrollUrl}/health`).then(
      (r) => r.status === 200,
      () => false,
    ),
  );
  heartbeatUrl = `https://127.0.0.1:${heartbeatPort}`;
  const pool = new pg.Pool({ connectionString: pgUrl });
  try {
    const r = await pool.query<{ cert_pem: string }>("SELECT cert_pem FROM ca WHERE id = 1");
    caCertPem = String(r.rows[0]?.cert_pem);
  } finally {
    await pool.end();
  }
  identity = await enroll(enrollUrl, await issueToken({ ...config, INGEST_PG_URL: pgUrl }));
});

afterAll(async () => {
  if (child !== undefined && child.exitCode === null) {
    const ended = new Promise((resolve) => child.once("exit", resolve));
    child.kill();
    await ended;
  }
  await proxy?.close();
  await dropChDatabase(config, CH_DB);
  await dropPgDatabase(config.INGEST_PG_URL, PG_DB);
  if (certDir !== undefined) rmSync(certDir, { recursive: true, force: true });
});

/** A Launch whose line and SID hold the two texts, `members` over its process's. */
function launch(line: string, members: Record<string, unknown> = {}) {
  const time = (BigInt(Date.now()) * 1_000_000n).toString();
  return {
    event_id: globalThis.crypto.randomUUID(),
    class_uid: 1007,
    activity_id: 1,
    time,
    process: {
      pid: 4321,
      uid: `${identity.agentId}:4321:${time}`,
      name: "probe.exe",
      created_time: time,
      parent_pid: 4,
      command_line: line,
      user: { uid: `S-1-5-21-${SID}-1-2-1001` },
      cg_cmd_line_redacted: false,
      cg_cmd_line_possibly_truncated: false,
      cg_kernel_record_unavailable: false,
      image_file_name: "C:\\Probe\\probe.exe",
      ...members,
    },
  };
}

async function post(event: Record<string, unknown>) {
  const answer = await postHeartbeat(heartbeatUrl, {
    caCertPem,
    identity,
    envelope: await buildSignedEnvelope(identity, { events: [event] }),
  });
  expect(answer.bodyText).not.toContain(LINE);
  expect(answer.bodyText).not.toContain(SID);
  return answer;
}

/** The lines ingest has logged with this message. */
function logged(msg: string): Record<string, unknown>[] {
  return output
    .split("\n")
    .filter((line) => line.includes(`"${msg}"`))
    .map((line) => JSON.parse(line) as Record<string, unknown>)
    .filter((entry) => entry.msg === msg);
}

/** Rows of ClickHouse; the statement, whose parameters hold the texts, stays out of its query log. */
async function read<T>(query: string, params: Record<string, unknown> = {}): Promise<T[]> {
  return withChClient(config, CH_DB, async (ch) => {
    const rs = await ch.query({
      query,
      query_params: params,
      format: "JSONEachRow",
      clickhouse_settings: { log_queries: 0 },
    });
    return rs.json<T>();
  });
}

const count = async (query: string, params: Record<string, unknown> = {}) =>
  Number((await read<{ n: string }>(query, params))[0]?.n);

/** The entries of `system.query_log` one of whose columns, whatever it is, holds `text`. */
async function queryLogEntries(text: string): Promise<number> {
  await withChClient(config, CH_DB, (ch) => ch.command({ query: "SYSTEM FLUSH LOGS" }));
  return count(
    "SELECT count() AS n FROM system.query_log WHERE position(toString(tuple(*)), {text:String}) > 0",
    { text },
  );
}

/** The statements of this test's database in the query log that insert into `table`. */
const loggedInserts = (table: string) =>
  count(
    `SELECT count() AS n FROM system.query_log
      WHERE current_database = {db:String} AND query ILIKE {insert:String}`,
    { db: CH_DB, insert: `INSERT INTO ${table}%` },
  );

/** Neither text is in the output so far, nor in the query log. */
async function expectNeither(): Promise<void> {
  for (const text of [LINE, SID]) {
    expect(output, `${text} in ingest's output`).not.toContain(text);
    expect(await queryLogEntries(text), `${text} in system.query_log`).toBe(0);
  }
}

describe("cmdline_ac_012 — a POST", () => {
  test("accepted: stored, and in no log", async () => {
    const accepted = launch(`probe.exe ${LINE}`);
    expect((await post(accepted)).status).toBe(200);
    expect(
      await read(
        "SELECT process_command_line AS line FROM cges_events WHERE event_id = {id:UUID}",
        {
          id: accepted.event_id,
        },
      ),
    ).toEqual([{ line: `probe.exe ${LINE}` }]);
    await until("the accepted POST's line", () => logged("heartbeat accepted").length > 0);
    await expectNeither();
  });

  test("refused: in no log, and its answer names no value", async () => {
    for (const refused of [
      launch(`probe.exe ${LINE}${"a".repeat(4096)}`),
      launch(`probe.exe ${LINE}`, { user: { uid: `S-1-5-21-${SID}-` } }),
      launch(`probe.exe ${LINE}`, { cg_cmd_line_redacted: LINE }),
    ]) {
      const answer = await post(refused);
      expect(answer.status).toBe(400);
      expect(JSON.parse(answer.bodyText)).toEqual({ error: "invalid_request" });
    }
    await until("the refused POSTs' lines", () => logged("heartbeat rejected").length === 3);
    await expectNeither();
  });

  test("whose insert ClickHouse refuses, quoting both: kept apart, and in no log", async () => {
    // ClickHouse quotes the columns a constraint reads, so it reads both.
    const constraint = `process_command_line NOT LIKE '%${REFUSED}%' AND process_user_uid != ''`;
    await withChClient(config, CH_DB, (ch) =>
      ch.command({ query: `ALTER TABLE cges_events ADD CONSTRAINT refusing CHECK ${constraint}` }),
    );
    const refused = launch(`probe.exe ${REFUSED} ${LINE}`);
    try {
      // The control: the message does quote both, to a client that inserts the row itself.
      const message = await withChClient(config, CH_DB, (ch) =>
        ch
          .insert({
            table: "cges_events",
            format: "JSONEachRow",
            values: [
              {
                agent_id: identity.agentId,
                event_id: refused.event_id,
                process_command_line: refused.process.command_line,
                process_user_uid: refused.process.user.uid,
                time: "2026-12-01 09:00:00.000000000",
              },
            ],
            clickhouse_settings: { log_queries: 0 },
          })
          .then(
            () => "",
            (e: unknown) => String(e),
          ),
      );
      expect(message).toContain(LINE);
      expect(message).toContain(SID);
      expect((await post(refused)).status).toBe(200);
    } finally {
      await withChClient(config, CH_DB, (ch) =>
        ch.command({ query: "ALTER TABLE cges_events DROP CONSTRAINT refusing" }),
      );
    }
    expect(
      await count("SELECT count() AS n FROM cges_quarantine WHERE event_id = {id:UUID}", {
        id: refused.event_id,
      }),
    ).toBe(1);
    await until("the line of the element kept apart", () =>
      logged("cges_events element kept apart").some((l) => l.event_id === refused.event_id),
    );
    await expectNeither();
  });

  test("of the inserts, those into the two tables alone stay out of the query log", async () => {
    await withChClient(config, CH_DB, (ch) => ch.command({ query: "SYSTEM FLUSH LOGS" }));
    expect(await loggedInserts("cges_events")).toBe(0);
    expect(await loggedInserts("cges_quarantine")).toBe(0);
    expect(await loggedInserts("heartbeats")).toBeGreaterThan(0);
  });
});

describe("cmdline_ac_012 — a detection pass", () => {
  test("that gets rows and then an answer it cannot parse logs the error's name, and neither text", async () => {
    expect(() => JSON.parse(SPOILT)).toThrow(LINE);
    expect(() => JSON.parse(SPOILT)).toThrow(SID);
    expect((await post(launch(`probe.exe ${LINE}`))).status).toBe(200);
    proxy.state.spoil = true;
    try {
      // The rows are read once they are older than the settle margin, 5 s.
      await until("a read with rows", () => proxy.state.spoiltRows > 0);
      const before = logged("detect_driver_pass_error").length;
      await until("a failed pass's line", () => logged("detect_driver_pass_error").length > before);
    } finally {
      proxy.state.spoil = false;
    }
    const failed = logged("detect_driver_pass_error").at(-1);
    expect(failed).toMatchObject({ err_name: "SyntaxError", err_code: null, err_type: null });
    expect(failed).not.toHaveProperty("error");
    await expectNeither();
  });
});
