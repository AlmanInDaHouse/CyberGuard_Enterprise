import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import pg from "pg";
import { expect } from "vitest";
import type { Config } from "../../src/config.js";
import { runPgMigrations } from "../../src/db/migrate.js";
import type { NotifyConfig, NotifyMessage } from "../../src/notify/index.js";
import type { HostState } from "../../src/schemas.js";
import { HealthGuard } from "../../src/silence/health.js";
import {
  type SilenceScan,
  type SilenceScanDeps,
  createSilenceScan,
} from "../../src/silence/scan.js";
import { type SpyOptions, spyNotify } from "./notify.js";
import { createPgDatabase, dropPgDatabase, pgDatabaseUrl } from "./throwaway.js";

// SPEC-036 — the silent agents' fixtures. A scan reads every org's agents, so each test file that
// scans has a Postgres database of its own, where its agents are the only ones; ClickHouse and
// Redis are the suite's. Times are set relative to the database's `now()`: to move an agent's
// `last_seen` back is to let the database's time go by.

export interface SilenceDatabase {
  config: Config;
  pool: pg.Pool;
  drop(): Promise<void>;
}

/**
 * A database at ingest's latest migration, and a pool on it. The authority is in the database, so
 * a server on it has a certificate of its own too: at the suite's path it would leave the files
 * that run after it a certificate that their database's authority did not sign.
 */
export async function silenceDatabase(base: Config, name: string): Promise<SilenceDatabase> {
  const database = `silent_${name}_${Date.now()}`;
  await createPgDatabase(base.INGEST_PG_URL, database);
  const certDir = mkdtempSync(join(tmpdir(), "cg-silent-certs-"));
  const config = {
    ...base,
    INGEST_PG_URL: pgDatabaseUrl(base.INGEST_PG_URL, database),
    INGEST_SERVER_CERT_PATH: join(certDir, "server.pem"),
    INGEST_SERVER_KEY_PATH: join(certDir, "server-key.pem"),
  };
  await runPgMigrations(config);
  const pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
  pool.on("error", () => {});
  return {
    config,
    pool,
    async drop() {
      await pool.end();
      await dropPgDatabase(base.INGEST_PG_URL, database);
      rmSync(certDir, { recursive: true, force: true });
    },
  };
}

export interface DatabaseClock {
  /** A pool on `url` whose `now()` is this clock's; its session's time zone is not UTC. */
  through(url: string): pg.Pool;
  /** Stops the clock at `at`, a time in ISO 8601. */
  set(at: string): Promise<void>;
}

/**
 * A database's clock that a test sets, for what happens at an hour of the day: a `now()` found
 * before Postgres's own in the search path of the pools it gives, those of `cg_ingest` included. The
 * columns' defaults and the functions with a search path of their own keep the real one.
 */
export async function databaseClock(owner: pg.Pool): Promise<DatabaseClock> {
  await owner.query(`
    CREATE SCHEMA test_clock;
    CREATE TABLE test_clock.present (at timestamptz NOT NULL);
    INSERT INTO test_clock.present VALUES (pg_catalog.now());
    CREATE FUNCTION test_clock.now() RETURNS timestamptz LANGUAGE sql STABLE
      AS 'SELECT at FROM test_clock.present';
    GRANT USAGE ON SCHEMA test_clock TO cg_ingest;
    GRANT SELECT ON test_clock.present TO cg_ingest`);
  return {
    through(url) {
      const timed = new URL(url);
      timed.searchParams.set(
        "options",
        "-c search_path=test_clock,pg_catalog,ingest,public -c timezone=Asia/Tokyo",
      );
      const pool = new pg.Pool({ connectionString: timed.toString() });
      pool.on("error", () => {});
      return pool;
    },
    async set(at) {
      await owner.query("UPDATE test_clock.present SET at = $1", [at]);
    },
  };
}

/** A `host_state` of §1's form: a workstation up for a day, its agent with it. */
export function hostState(members: Partial<HostState> = {}): HostState {
  return { kind: "workstation", windows_seconds: 86_400, agent_seconds: 86_400, ...members };
}

/** The columns of an agent's row that a request writes of its silences. */
export interface SilenceColumns {
  host_kind: string | null;
  leaving: string | null;
  last_silence_leaving: string | null;
  last_silence_ended: string | null;
  last_silence_taken: boolean | null;
  /** The two ends of the last silence, in seconds before the database's present: read with `about`. */
  since_ago: number | null;
  until_ago: number | null;
}

export async function silenceColumnsOf(pool: pg.Pool, agentId: string): Promise<SilenceColumns> {
  const r = await pool.query<SilenceColumns>(
    `SELECT host_kind, leaving, last_silence_leaving, last_silence_ended, last_silence_taken,
            extract(epoch FROM now() - last_silence_since)::float8 AS since_ago,
            extract(epoch FROM now() - last_silence_until)::float8 AS until_ago
       FROM agents WHERE agent_id = $1`,
    [agentId],
  );
  const row = r.rows[0];
  if (row === undefined) throw new Error(`no agent ${agentId}`);
  return row;
}

/** Lets `seconds` go by since the agent was last heard. */
export async function silentFor(pool: pg.Pool, agentId: string, seconds: number): Promise<void> {
  await pool.query(
    "UPDATE agents SET last_seen = now() - make_interval(secs => $2) WHERE agent_id = $1",
    [agentId, seconds],
  );
}

/** `seconds` give or take 5, for what a test reads some moments after it set it. */
export const about = (seconds: number): number => expect.closeTo(seconds, -1) as number;

export interface AgentFixture {
  orgId?: string;
  /** Seconds since it was last heard; null for an agent never heard. */
  ago: number | null;
  /** Windows' kind; a server, always on, unless the test says otherwise. Null: it never sent one. */
  kind?: "server" | "workstation" | null;
  leaving?: "stop" | "shutdown" | "suspend";
  alwaysOn?: boolean;
  revoked?: boolean;
  /** The computer's name, as its agent sent it. */
  hostname?: string;
}

/** Agents as the route and an admin would have left their rows; returns their ids, in order. */
export async function insertAgents(pool: pg.Pool, agents: AgentFixture[]): Promise<string[]> {
  const ids = agents.map(() => globalThis.crypto.randomUUID());
  await pool.query(
    `INSERT INTO agents (agent_id, org_id, pubkey, cert_pem, expires_at, last_seen, host_kind, leaving,
                         always_on, revoked_at, revocation_reason, hostname)
     SELECT id, org, '\\x00', 'c', now() + interval '1 year', now() - make_interval(secs => ago), kind,
            leaving, always_on, CASE WHEN revoked THEN now() END, CASE WHEN revoked THEN 'r' END,
            hostname
       FROM unnest($1::uuid[], $2::text[], $3::float8[], $4::text[], $5::text[], $6::boolean[],
                   $7::boolean[], $8::text[])
              AS a (id, org, ago, kind, leaving, always_on, revoked, hostname)`,
    [
      ids,
      agents.map((a) => a.orgId ?? "default"),
      agents.map((a) => a.ago),
      agents.map((a) => (a.kind === undefined ? "server" : a.kind)),
      agents.map((a) => a.leaving ?? null),
      agents.map((a) => a.alwaysOn ?? null),
      agents.map((a) => a.revoked ?? false),
      agents.map((a) => a.hostname ?? null),
    ],
  );
  return ids;
}

/** One agent; see `insertAgents`. */
export async function insertAgent(pool: pg.Pool, agent: AgentFixture): Promise<string> {
  return (await insertAgents(pool, [agent]))[0] as string;
}

/** Empties the tables a scan reads and writes, whose triggers would refuse it. */
export async function emptied(pool: pg.Pool): Promise<void> {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("SET LOCAL session_replication_role = replica");
    for (const table of [
      "agent_silences",
      "playbook_executions",
      "triage_history",
      "incidents",
      "alerts",
      "agents",
      "silence_summaries",
    ]) {
      await client.query(`DELETE FROM ${table}`);
    }
    await client.query("COMMIT");
  } finally {
    client.release();
  }
}

export interface LoggedLine {
  level: "info" | "error";
  event: string;
  fields: Record<string, unknown>;
}

export interface ScanHarness {
  scan: SilenceScan;
  health: HealthGuard;
  /** Ingest's two clocks, in milliseconds, which stand still until a test moves them. */
  clock: { mono: number; wall: number };
  lines: LoggedLine[];
  /** The lines of one event. */
  logged(event: string): LoggedLine[];
}

/** A scan on `pool` with its own clocks and log, its health guard an hour old unless said. */
export function scanHarness(
  pool: pg.Pool,
  options: Partial<Omit<SilenceScanDeps, "pool" | "log" | "health">> & { healthyMs?: number } = {},
): ScanHarness {
  const { healthyMs, ...deps } = options;
  const clock = { mono: 0, wall: Date.now() };
  const health = new HealthGuard(() => clock.mono);
  clock.mono = healthyMs ?? 3_600_000;
  const lines: LoggedLine[] = [];
  const line = (level: LoggedLine["level"]) => (fields: Record<string, unknown>, event: string) => {
    lines.push({ level, event, fields });
  };
  const scan = createSilenceScan({
    pool,
    health,
    log: { info: line("info"), error: line("error") },
    now: () => clock.wall,
    ...deps,
  });
  return {
    scan,
    health,
    clock,
    lines,
    logged: (event) => lines.filter((l) => l.event === event),
  };
}

export interface RaisedRow {
  agent_id: string;
  org_id: string;
  rule_id: string;
  title: string;
  severity_id: number;
  alert_id: string;
  status: string;
}

/** The alerts of the built-in rules, oldest first. */
export async function builtInAlerts(pool: pg.Pool): Promise<RaisedRow[]> {
  const r = await pool.query<RaisedRow>(
    `SELECT agent_id, org_id, rule_id, title, severity_id, alert_id, status FROM alerts
      WHERE rule_id LIKE 'cg.%' ORDER BY created_at, alert_id`,
  );
  return r.rows;
}

export interface IncidentOf {
  incident_id: string;
  agent_id: string;
  org_id: string;
  title: string;
  severity_id: number;
  status: string;
  alert_ids: string[];
}

export async function incidentsOf(pool: pg.Pool): Promise<IncidentOf[]> {
  const r = await pool.query<IncidentOf>(
    `SELECT incident_id, agent_id, org_id, title, severity_id, status, alert_ids FROM incidents
      ORDER BY created_at, incident_id`,
  );
  return r.rows;
}

export interface SilenceRow {
  agent_id: string;
  org_id: string;
  leaving: string | null;
  after_alert: boolean;
  alert_id: string | null;
  incident_id: string | null;
  open: boolean;
  ended: string | null;
}

/** The rows of `agent_silences`, by their start. */
export async function silencesOf(pool: pg.Pool): Promise<SilenceRow[]> {
  const r = await pool.query<SilenceRow>(
    `SELECT agent_id, org_id, leaving, after_alert, alert_id, incident_id, resumed_at IS NULL AS open,
            ended
       FROM agent_silences ORDER BY silent_since, agent_id`,
  );
  return r.rows;
}

export interface SentNotices {
  notify: NotifyConfig;
  /** What each fake sender took. */
  emails: NotifyMessage[];
  posts: Record<string, unknown>[];
  /** What `notify` logged of a send that failed. */
  failures: Record<string, unknown>[];
}

/** Both of a deployment's channels, faked. */
export function bothChannels(opts: SpyOptions = {}): SentNotices {
  const spy = spyNotify(opts);
  const posts: Record<string, unknown>[] = [];
  const failures: Record<string, unknown>[] = [];
  return {
    notify: {
      ...spy.notify,
      webhook: {
        format: "generic",
        sender: {
          post: async (body) => {
            posts.push(JSON.parse(body) as Record<string, unknown>);
          },
        },
      },
      log: { warn: (fields) => failures.push(fields) },
    },
    emails: spy.sent,
    posts,
    failures,
  };
}

/** `n` minutes in seconds. */
export const minutes = (n: number): number => n * 60;
