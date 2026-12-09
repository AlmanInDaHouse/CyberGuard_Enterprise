import { type ClickHouseClient, createClient } from "@clickhouse/client";
import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { buildDetectConfig } from "../src/detect/driver.js";
import { runDetectionCycle } from "../src/detect/index.js";
import { enrollTestAgent, getAlerts, insertCgesEvents } from "./helpers/db.js";

// Debt #25 (docs/debts.md; docs/product/sizing-note.md, *#25*): the production driver hands each
// detection cycle the service's Postgres pool and ClickHouse client, as ADR-0012's Amendment
// 2026-06-07 says it shares them. With them, a cycle that writes an alert and its incident opens no
// Postgres session and no ClickHouse client of its own, and leaves both open. Without them, as in
// the suites' explicit cycles, it opens and ends its own. Postgres's sessions are counted in
// pg_stat_database; the ClickHouse client that ran each query is told by its application name,
// which query_log keeps in http_user_agent.

const ID_PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const APP = `cg-stores-${ID_PREFIX}`;
const win = (...parts: string[]) => parts.join(String.fromCharCode(92));
const WINWORD = win("C:", "Program Files", "Microsoft Office", "root", "Office16", "winword.exe");
const POWERSHELL = win("C:", "Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
// A backend's session statistics reach pg_stat_database when it reports them, at the latest when it
// exits: each count waits this long after the last connection that could change it.
const STATS_SETTLE_MS = 1500;

const delay = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

let config: Config;
let pool: pg.Pool;
let ch: ClickHouseClient;

beforeAll(async () => {
  config = inject("ingestConfig");
  pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
  ch = createClient({
    url: config.INGEST_CH_URL,
    username: config.INGEST_CH_USER,
    password: config.INGEST_CH_PASSWORD,
    database: config.INGEST_CH_DB,
    application: APP,
  });
});

afterAll(async () => {
  await pool.end();
  await ch.close();
});

async function sessions(): Promise<number> {
  const r = await pool.query<{ sessions: string }>(
    "SELECT sessions FROM pg_stat_database WHERE datname = current_database()",
  );
  return Number(r.rows[0]?.sessions ?? Number.NaN);
}

/**
 * An Office parent and its script-host child, which the office_spawns rule matches, in one insert
 * the helpers stamp before ClickHouse's present (debt #41). Each case reads them about 1.5 s after
 * they are stored, with no settle margin: rows stamped at the present would be read only if
 * ClickHouse's clock had not stepped back past their stamp in between (debt #196).
 */
async function storeOfficeSpawn(orgId: string, agentId: string, seq: number): Promise<void> {
  await insertCgesEvents(config, [
    {
      agentId,
      orgId,
      eventId: `${ID_PREFIX}-5700-4000-89ab-${String(seq).padStart(12, "0")}`,
      activityId: 1,
      processPid: 7100,
      processName: "winword.exe",
      imageFileName: WINWORD,
      time: "2026-12-07 08:00:00.000000000",
    },
    {
      agentId,
      orgId,
      eventId: `${ID_PREFIX}-5700-4000-89ab-${String(seq + 1).padStart(12, "0")}`,
      activityId: 1,
      processPid: 7101,
      processName: "powershell.exe",
      imageFileName: POWERSHELL,
      processParentPid: 7100,
      time: "2026-12-07 08:00:01.000000000",
    },
  ]);
  await enrollTestAgent(config, agentId);
}

/** The read model's queries of `orgId` in query_log: how many carried this file's client's name. */
async function readModelQueries(orgId: string): Promise<{ ours: number; others: number }> {
  await ch.command({ query: "SYSTEM FLUSH LOGS" });
  const rs = await ch.query({
    query: `
      SELECT countIf(position(http_user_agent, {app:String}) > 0) AS ours,
             countIf(position(http_user_agent, {app:String}) = 0) AS others
      FROM system.query_log
      WHERE type = 'QueryFinish'
        AND position(query, 'FROM cges_events') > 0
        AND position(query, {org:String}) > 0
        AND position(query, 'system.query_log') = 0
        AND position(query, 'INSERT') = 0`,
    query_params: { app: APP, org: `'${orgId}'` },
    format: "JSONEachRow",
  });
  const [row] = await rs.json<{ ours: string; others: string }>();
  return { ours: Number(row?.ours ?? 0), others: Number(row?.others ?? 0) };
}

test("debt #25: with the service's clients, a cycle that writes an alert opens no Postgres session and no ClickHouse client of its own, and leaves both open", async () => {
  const orgId = `stores-${ID_PREFIX}`;
  const agentId = globalThis.crypto.randomUUID();
  await storeOfficeSpawn(orgId, agentId, 100);
  await pool.query("SELECT 1");
  await delay(STATS_SETTLE_MS);
  const before = await sessions();

  const result = await runDetectionCycle({
    ...buildDetectConfig(config, orgId, { pool, ch }),
    settleMarginMs: 0,
  });

  expect(result.alertsWritten).toBe(1);
  await delay(STATS_SETTLE_MS);
  const after = await sessions();
  expect(after - before).toBe(0);
  expect(await getAlerts(config, { agentId })).toHaveLength(1);
  // Every read-model query of the org ran on this file's client.
  const queries = await readModelQueries(orgId);
  expect(queries.ours).toBeGreaterThanOrEqual(1);
  expect(queries.others).toBe(0);
  // Both clients are still open.
  await expect(pool.query("SELECT 1")).resolves.toBeDefined();
  await expect(ch.query({ query: "SELECT 1", format: "JSONEachRow" })).resolves.toBeDefined();
});

test("debt #25: without them, as in the suites' explicit cycles, the cycle opens and ends its own", async () => {
  const orgId = `own-${ID_PREFIX}`;
  const agentId = globalThis.crypto.randomUUID();
  await storeOfficeSpawn(orgId, agentId, 200);
  await pool.query("SELECT 1");
  await delay(STATS_SETTLE_MS);
  const before = await sessions();

  const result = await runDetectionCycle({
    ...buildDetectConfig(config, orgId),
    settleMarginMs: 0,
  });

  expect(result.alertsWritten).toBe(1);
  await delay(STATS_SETTLE_MS);
  const after = await sessions();
  // The cursor's read and advance, the alert and the incident: a pool each.
  expect(after - before).toBeGreaterThanOrEqual(4);
  const queries = await readModelQueries(orgId);
  expect(queries.ours).toBe(0);
  expect(queries.others).toBeGreaterThanOrEqual(1);
});
