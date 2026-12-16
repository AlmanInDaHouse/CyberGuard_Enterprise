// explore_ac_013 (SPEC-032): the event explorer measured on the sizing harness's volume. Not a
// test of the suite; see bench/README.md. Its results go in the session's handoff.
//
// The api's routes run in this process, over the suite's backends (test/helpers/backends.ts,
// which hold ingest's tables), on a store that services/ingest/bench/detect-sizing.ts fills: run
// as a child with `--attach` and `--hold`, it places one step's history as it places its own
// (N endpoints, a day at the step's rate) and holds. This harness then runs each query of the
// criterion on the quiet store, `--runs` times, and lets the child go on: the detection driver
// under the load of N agents, with its canaries, while four searches run here back to back, two
// users with two each, the api's searches in flight. One JSON line, `events_sizing`, holds what
// each query took, and the child's `sizing_step` line the canaries' lag.
import { type ChildProcess, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { appendFileSync, mkdtempSync, writeFileSync } from "node:fs";
import { cpus, tmpdir, totalmem } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { type ClickHouseClient, createClient } from "@clickhouse/client";
import type { FastifyInstance } from "fastify";
import { buildApp } from "../src/app.js";
import type { Config } from "../src/config.js";
import { buildServices } from "../src/services.js";
import { startBackends } from "../test/helpers/backends.js";
import { seedSession } from "../test/helpers/db.js";
import { insertAlertRow, insertIncidentRow } from "../test/helpers/read-schema.js";

const here = dirname(fileURLToPath(import.meta.url));
const INGEST_DIR = join(here, "..", "..", "ingest");
const DETECT_SIZING = join(INGEST_DIR, "bench", "detect-sizing.ts");
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;

// The criterion's values are the defaults: N = 500, Session 110's r (as lab-sizing.sh passes it),
// logons at 0.01 a second per endpoint, f = 0.1 %, a day of history, 30 runs, 15 minutes of load.
const { values: opt } = parseArgs({
  options: {
    n: { type: "string", default: "500" },
    launch: { type: "string", default: "0.535" },
    terminate: { type: "string", default: "0.535" },
    network: { type: "string", default: "0.10" },
    logon: { type: "string", default: "0.01" },
    f: { type: "string", default: "0.001" },
    "history-hours": { type: "string", default: "24" },
    runs: { type: "string", default: "30" },
    "load-minutes": { type: "string", default: "15" },
    "canary-every-s": { type: "string", default: "10" },
    image: { type: "string", default: "cmd.exe" },
    "parent-image": { type: "string", default: "explorer.exe" },
    out: { type: "string" },
  },
});

function num(name: string, value: string | undefined): number {
  const v = Number(value);
  if (value === undefined || !Number.isFinite(v) || v < 0) {
    throw new Error(`--${name} takes a number at least 0`);
  }
  return v;
}

const N = num("n", opt.n);
const RUNS = Math.max(1, Math.round(num("runs", opt.runs)));
const LOAD_MINUTES = num("load-minutes", opt["load-minutes"]);
const IMAGE = opt.image ?? "cmd.exe";
const PARENT_IMAGE = opt["parent-image"] ?? "explorer.exe";
/** The child's arguments, the step's rates and history among them. */
const SIZING_ARGS = [
  ["--n", opt.n],
  ["--launch", opt.launch],
  ["--terminate", opt.terminate],
  ["--network", opt.network],
  ["--logon", opt.logon],
  ["--f", opt.f],
  ["--history-hours", opt["history-hours"]],
  ["--canary-every-s", opt["canary-every-s"]],
  ["--step-minutes", opt["load-minutes"]],
]
  .flatMap(([name, value]) => [name as string, String(num((name as string).slice(2), value))])
  // The child's lines, its `sizing_step` among them, go to the same file.
  .concat(opt.out === undefined ? [] : ["--out", opt.out]);

/** The criterion's thresholds, p95 in milliseconds (SPEC-032 explore_ac_013). */
const LIMITS = {
  lastHour: 1000,
  imagePage: 5000,
  pivot: 2000,
  parentImage: 10_000,
  drill: 300_000,
  lagP95: 25_000,
  lagDrift: 5000,
};

function out(event: string, fields: Record<string, unknown>): void {
  const line = JSON.stringify({ event, at: new Date().toISOString(), ...fields });
  console.info(line);
  if (opt.out !== undefined) appendFileSync(opt.out, `${line}\n`);
}

function stats(values: number[]) {
  const s = [...values].sort((a, b) => a - b);
  const at = (q: number) => s[Math.min(s.length - 1, Math.floor(q * s.length))] ?? null;
  const mean = s.length > 0 ? s.reduce((a, b) => a + b, 0) / s.length : null;
  return { n: s.length, mean, p50: at(0.5), p95: at(0.95), max: s[s.length - 1] ?? null };
}

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));
const iso = (ms: number) => new Date(ms).toISOString();

/** The child's JSON lines, by their `event`; a wait for one rejects when the child exits first. */
class ChildLines {
  private readonly seen = new Map<string, Record<string, unknown>>();
  private readonly waiting = new Map<string, (line: Record<string, unknown>) => void>();
  private exitCode: number | null | undefined;
  private readonly onExit: (() => void)[] = [];

  constructor(readonly child: ChildProcess) {
    let buffered = "";
    child.stdout?.on("data", (d: Buffer) => {
      buffered += d.toString("utf8");
      let nl = buffered.indexOf("\n");
      while (nl >= 0) {
        const text = buffered.slice(0, nl);
        buffered = buffered.slice(nl + 1);
        nl = buffered.indexOf("\n");
        let line: Record<string, unknown>;
        try {
          line = JSON.parse(text) as Record<string, unknown>;
        } catch {
          continue;
        }
        if (typeof line.event !== "string") continue;
        this.seen.set(line.event, line);
        this.waiting.get(line.event)?.(line);
      }
    });
    child.on("exit", (code) => {
      this.exitCode = code;
      for (const f of this.onExit) f();
    });
  }

  waitFor(event: string): Promise<Record<string, unknown>> {
    const line = this.seen.get(event);
    if (line !== undefined) return Promise.resolve(line);
    return new Promise((resolve, reject) => {
      const gone = () =>
        reject(new Error(`detect-sizing exited (${this.exitCode}) before ${event}`));
      if (this.exitCode !== undefined) return gone();
      this.waiting.set(event, resolve);
      this.onExit.push(gone);
    });
  }

  exited(): Promise<number | null> {
    if (this.exitCode !== undefined) return Promise.resolve(this.exitCode);
    return new Promise((resolve) => this.onExit.push(() => resolve(this.exitCode ?? null)));
  }
}

interface Sample {
  ms: number;
  status: number;
  /** The request's id, the query's in ClickHouse's `query_log`. */
  queryId: string | null;
  body: unknown;
}

/** One GET as `token`'s session, its wall time measured around the route. */
async function timed(app: FastifyInstance, token: string, url: string): Promise<Sample> {
  const t0 = performance.now();
  const res = await app.inject({
    method: "GET",
    url,
    cookies: { cgsess: token },
    remoteAddress: "198.51.100.13",
  });
  const ms = performance.now() - t0;
  const id = res.headers["x-bench-request-id"];
  const json = String(res.headers["content-type"] ?? "").startsWith("application/json");
  return {
    ms,
    status: res.statusCode,
    queryId: typeof id === "string" ? id : null,
    // The report is a PDF: only a JSON answer is kept, for its cursor.
    body: res.statusCode === 200 && json ? res.json() : null,
  };
}

const eventsUrl = (path: string, params: Record<string, string>) =>
  `${path}?${new URLSearchParams(params).toString()}`;

/** A fresh analyst's session in `org`: each run its own user, so that no run reaches the rate. */
async function analyst(config: Config, org: string): Promise<string> {
  const token = `tok-sizing-${randomUUID()}`;
  await seedSession(config, {
    token,
    userId: randomUUID(),
    role: "analyst",
    orgId: org,
    ttlSeconds: 24 * 3600,
  });
  return token;
}

function counts(samples: Sample[]): Record<string, number> {
  const c: Record<string, number> = {};
  for (const s of samples) c[s.status] = (c[s.status] ?? 0) + 1;
  return c;
}

/** ClickHouse's own reading of the queries: their time, rows read and memory, by request id. */
async function queryLog(ch: ClickHouseClient, samples: Sample[]) {
  const ids = samples.map((s) => s.queryId).filter((id): id is string => id !== null);
  if (ids.length === 0) return null;
  await ch.command({ query: "SYSTEM FLUSH LOGS" });
  const rows = await (
    await ch.query({
      query: `SELECT toString(type) AS type, query_duration_ms AS ms, read_rows AS rows,
                     memory_usage AS mem, exception_code AS code
                FROM system.query_log
               WHERE query_id IN {ids:Array(String)} AND type != 'QueryStart'`,
      query_params: { ids },
      format: "JSONEachRow",
    })
  ).json<{ type: string; ms: string; rows: string; mem: string; code: number }>();
  return {
    finished: rows.filter((r) => r.type === "QueryFinish").length,
    failed_codes: rows.filter((r) => r.type !== "QueryFinish").map((r) => r.code),
    duration_ms: stats(rows.map((r) => Number(r.ms))),
    read_rows: stats(rows.map((r) => Number(r.rows))),
    memory_bytes: stats(rows.map((r) => Number(r.mem))),
  };
}

/** A query's report: the route's wall time, its statuses, ClickHouse's reading, and whether its
 *  p95 is within `limitMs` with every answer a 200; null where the criterion holds it to none. */
async function report(ch: ClickHouseClient | null, samples: Sample[], limitMs: number | null) {
  const wall = stats(samples.map((s) => s.ms));
  const statuses = counts(samples);
  return {
    wall_ms: wall,
    statuses,
    clickhouse: ch === null ? null : await queryLog(ch, samples),
    within:
      limitMs === null
        ? null
        : wall.p95 !== null && wall.p95 <= limitMs && (statuses[200] ?? 0) === samples.length,
  };
}

/** The search's first five pages of 100 for one agent and an image over a day. */
async function imagePages(
  app: FastifyInstance,
  token: string,
  params: Record<string, string>,
): Promise<Sample[]> {
  const pages: Sample[] = [];
  let cursor: string | null = null;
  for (let page = 0; page < 5; page++) {
    const s = await timed(
      app,
      token,
      eventsUrl("/v1/events", { ...params, ...(cursor === null ? {} : { cursor }) }),
    );
    pages.push(s);
    cursor = s.status === 200 ? (s.body as { next_cursor: string | null }).next_cursor : null;
    if (cursor === null) break;
  }
  return pages;
}

async function main(): Promise<void> {
  const backends = await startBackends();
  // Docker Desktop on Windows now and then hangs a new connection to localhost that goes to
  // ::1 (Session 111): this harness and its child connect to 127.0.0.1.
  const v4 = (url: string) =>
    url.replace("//localhost:", "//127.0.0.1:").replace("@localhost:", "@127.0.0.1:");
  const config: Config = {
    ...backends.config,
    API_PG_URL: v4(backends.config.API_PG_URL),
    API_REDIS_URL: v4(backends.config.API_REDIS_URL),
    API_CH_URL: v4(backends.config.API_CH_URL),
  };
  const dir = mkdtempSync(join(tmpdir(), "cg-events-sizing-"));
  const specPath = join(dir, "attach.json");
  // Ingest's tables are in the suite's Postgres under ingest's schema.
  writeFileSync(
    specPath,
    JSON.stringify({
      pgUrl: config.API_PG_URL.replace("search_path%3Dapi%2C", "search_path%3Dingest%2C"),
      chUrl: config.API_CH_URL,
      chUser: config.API_CH_USER,
      chPassword: config.API_CH_PASSWORD,
      chDb: config.API_CH_DB,
      redisUrl: config.API_REDIS_URL,
    }),
  );
  const ch = createClient({
    url: config.API_CH_URL,
    username: config.API_CH_USER,
    password: config.API_CH_PASSWORD,
    database: config.API_CH_DB,
    request_timeout: 600_000,
    // A long read keeps its connection busy with progress headers, as detect-sizing.ts's do.
    clickhouse_settings: {
      send_progress_in_http_headers: 1,
      http_headers_progress_interval_ms: "10000",
    },
  });
  const services = await buildServices(config);
  const app = buildApp(services, false);
  // This harness alone reads each request's id, its query's id in `query_log`.
  app.addHook("onSend", async (req, reply, payload) => {
    reply.header("x-bench-request-id", req.id);
    return payload;
  });
  await app.ready();

  const child = spawn(
    process.execPath,
    [
      "--import",
      "tsx",
      DETECT_SIZING,
      "--attach",
      specPath,
      "--hold",
      "--steps",
      "1",
      "--connection-bench",
      "0",
      ...SIZING_ARGS,
    ],
    { cwd: INGEST_DIR, stdio: ["pipe", "pipe", "inherit"] },
  );
  const lines = new ChildLines(child);
  try {
    const [version] = await (
      await ch.query({ query: "SELECT version() AS v", format: "JSONEachRow" })
    ).json<{ v: string }>();
    out("events_sizing_start", {
      n: N,
      runs: RUNS,
      load_minutes: LOAD_MINUTES,
      sizing_args: SIZING_ARGS,
      image: IMAGE,
      parent_image: PARENT_IMAGE,
      host: { cpus: cpus().length, memory_gb: totalmem() / 2 ** 30, node: process.version },
      clickhouse: version?.v,
    });

    // The history in place, the store quiet.
    const history = await lines.waitFor("sizing_history");
    const org = String(history.org);
    const agents = history.agent_ids as string[];
    const end = Number(history.end_ms);
    const agent = agents[0];
    if (agent === undefined) throw new Error("the history has no agent");

    // An incident of ten alerts on the first agent, each citing one of its latest Launches.
    const cited = await (
      await ch.query({
        query: `SELECT toString(event_id) AS id FROM cges_events
                 WHERE org_id = {org:String} AND agent_id = {agent:UUID}
                   AND class_uid = 1007 AND activity_id = 1
                 ORDER BY time DESC LIMIT 10`,
        query_params: { org, agent },
        format: "JSONEachRow",
      })
    ).json<{ id: string }>();
    const alertIds: string[] = [];
    for (const e of cited) {
      const alertId = randomUUID();
      await insertAlertRow(config, { alertId, agentId: agent, orgId: org, sourceEvents: [e.id] });
      alertIds.push(alertId);
    }
    const incidentId = randomUUID();
    await insertIncidentRow(config, { incidentId, agentId: agent, orgId: org, alertIds });

    const lastHour = { from: iso(end - HOUR), to: iso(end) };
    const lastDay = { from: iso(end - 24 * HOUR), to: iso(end) };
    const last12h = { from: iso(end - 12 * HOUR), to: iso(end) };
    const pivot = { from: iso(end - 90 * MINUTE), to: iso(end) };
    const imageParams = { ...lastDay, agent_id: agent, image: IMAGE, limit: "100" };

    const q1: Sample[] = [];
    const q2: Sample[][] = [[], [], [], [], []];
    const q3: Sample[] = [];
    const q4: Sample[] = [];
    const q5: Record<"drill" | "export" | "report", Sample[]> = {
      drill: [],
      export: [],
      report: [],
    };
    const reader = await analyst(config, org);
    for (let run = 0; run < RUNS; run++) {
      q1.push(
        await timed(
          app,
          await analyst(config, org),
          eventsUrl("/v1/events", { ...lastHour, limit: "100" }),
        ),
      );
      const pages = await imagePages(app, await analyst(config, org), imageParams);
      pages.forEach((s, i) => q2[i]?.push(s));
      q3.push(
        await timed(
          app,
          await analyst(config, org),
          eventsUrl("/v1/events/timeline", { ...pivot, agent_id: agent, limit: "500" }),
        ),
      );
      q4.push(
        await timed(
          app,
          await analyst(config, org),
          eventsUrl("/v1/events", { ...last12h, parent_image: PARENT_IMAGE }),
        ),
      );
      q5.drill.push(await timed(app, reader, `/v1/incidents/${incidentId}/events`));
      q5.export.push(await timed(app, reader, `/v1/incidents/${incidentId}/forensic-export`));
      q5.report.push(await timed(app, reader, `/v1/incidents/${incidentId}/report`));
    }
    const quiet = {
      last_hour: await report(ch, q1, LIMITS.lastHour),
      image_pages: await Promise.all(q2.map((p) => report(ch, p, LIMITS.imagePage))),
      pivot: await report(ch, q3, LIMITS.pivot),
      parent_image: await report(ch, q4, LIMITS.parentImage),
      drill: await report(null, q5.drill, LIMITS.drill),
      export: await report(null, q5.export, LIMITS.drill),
      report: await report(null, q5.report, LIMITS.drill),
    };

    // The load: the child runs the driver at the step's rate with its canaries; here, the second
    // query back to back at the api's four searches in flight, two users with two each. A search
    // refused for the rate waits a second.
    child.stdin?.end("go\n");
    await lines.waitFor("sizing_load_start");
    const [startRow] = await (
      await ch.query({ query: "SELECT toUnixTimestamp(now()) AS s", format: "JSONEachRow" })
    ).json<{ s: number }>();
    const loadEnd = Date.now() + LOAD_MINUTES * MINUTE;
    const users = [await analyst(config, org), await analyst(config, org)];
    const loaded: Sample[] = [];
    const worker = async (token: string) => {
      while (Date.now() < loadEnd) {
        const pages = await imagePages(app, token, imageParams);
        loaded.push(...pages);
        if (pages.some((s) => s.status === 429)) await sleep(1000);
      }
    };
    await Promise.all(users.flatMap((token) => [worker(token), worker(token)]));
    const step = await lines.waitFor("sizing_step");
    const exitCode = await lines.exited();

    // Detection's queries that failed during the load: the SELECTs on cges_events but the
    // explorer's, whose inner read is `(time, event_id) IN`, and this harness's.
    await ch.command({ query: "SYSTEM FLUSH LOGS" });
    const [failed] = await (
      await ch.query({
        query: `SELECT count() AS n FROM system.query_log
                 WHERE event_time >= toDateTime({since:UInt32})
                   AND type IN ('ExceptionBeforeStart', 'ExceptionWhileProcessing')
                   AND query_kind = 'Select'
                   AND position(query, 'cges_events') > 0
                   AND position(query, '(time, event_id) IN') = 0
                   AND position(query, 'system.') = 0`,
        query_params: { since: startRow?.s ?? 0 },
        format: "JSONEachRow",
      })
    ).json<{ n: string }>();
    const canaries = step.canaries as {
      sent: number;
      alerted: number;
      lag_ms: { p95: number | null };
      median_first_5_min_ms: number | null;
      median_last_5_min_ms: number | null;
    };
    const driver = step.driver as { pass_error_count: number; cycles: number };
    const drift =
      canaries.median_first_5_min_ms === null || canaries.median_last_5_min_ms === null
        ? null
        : canaries.median_last_5_min_ms - canaries.median_first_5_min_ms;
    const detectionFailures = Number(failed?.n ?? 0);
    const underLoad = {
      exit_code: exitCode,
      // What the searches took under load, and the rate's refusals: the criterion holds the
      // canaries to their thresholds here, not the searches.
      explorer: await report(ch, loaded, null),
      canaries: {
        sent: canaries.sent,
        alerted: canaries.alerted,
        lag_p95_ms: canaries.lag_ms.p95,
        median_drift_ms: drift,
      },
      driver: { cycles: driver.cycles, pass_errors: driver.pass_error_count },
      detection_query_failures: detectionFailures,
      within:
        canaries.lag_ms.p95 !== null &&
        canaries.lag_ms.p95 <= LIMITS.lagP95 &&
        drift !== null &&
        drift <= LIMITS.lagDrift &&
        canaries.alerted === canaries.sent &&
        driver.pass_error_count === 0 &&
        detectionFailures === 0,
    };

    out("events_sizing", {
      history: { org, agents: agents.length, rows: history.rows, hours: history.hours },
      incident: { alerts: alertIds.length },
      limits_ms: LIMITS,
      quiet,
      under_load: underLoad,
      within: {
        last_hour: quiet.last_hour.within,
        image_pages: quiet.image_pages.every((p) => p.within),
        pivot: quiet.pivot.within,
        parent_image: quiet.parent_image.within,
        drill_export_report: quiet.drill.within && quiet.export.within && quiet.report.within,
        under_load: underLoad.within,
      },
    });
  } finally {
    if (child.exitCode === null) child.kill();
    await app.close();
    await services.close();
    await ch.close();
    await backends.stop();
  }
}

main().catch((e: unknown) => {
  console.error(e);
  process.exitCode = 1;
});
