import { type ClickHouseClient, createClient } from "@clickhouse/client";
import { Redis } from "ioredis";
import { Kysely, PostgresDialect } from "kysely";
import pg from "pg";
import { pino } from "pino";
import { type CaLog, type ServerCa, ensureCa } from "./ca.js";
import type { Config } from "./config.js";
import type { Database } from "./db/schema.js";
import type { NotifyConfig } from "./notify/index.js";
import { buildNotifyConfig } from "./notify/transport.js";
import { HealthGuard } from "./silence/health.js";
import type { Playbook, SoarConfig } from "./soar/types.js";
import { clickHouseLogger, watchPool, watchRedis } from "./store-events.js";

/**
 * The shared persistence + crypto layer behind both listeners (FR-002):
 * Postgres (agents, tokens, CA), Redis (nonce anti-replay), ClickHouse
 * (heartbeats), and the server CA. Built once per process.
 */
export interface Services {
  config: Config;
  pool: pg.Pool;
  db: Kysely<Database>;
  redis: Redis;
  ch: ClickHouseClient;
  ca: ServerCa;
  /**
   * SPEC-014 — the incident notify dependency, its email part, its webhook part
   * (Amendment 2026-12-15) or both, or `null` when neither the SMTP block nor
   * INGEST_NOTIFY_WEBHOOK_URL is set (notify disabled cleanly). Built once at boot (ADR-0017
   * §Decision §2); consumed by the production detection driver (`driver.ts`) —
   * the inherited test-validated-altitude gap is now resolved by the prod-driver
   * merge (ADR-0017 §Consequences).
   */
  notify: NotifyConfig | null;
  /**
   * SPEC-022 — the SOAR carrier, or `null` when no playbook loaded (SOAR idle).
   * Built once at boot from the playbooks startIngest loaded first; consumed by
   * the production detection driver, as `notify` is.
   */
  soar: SoarConfig | null;
  /**
   * SPEC-036 §Operational §2 — the health guard: the agents' routes report a store's failure to it,
   * and the silence scan reads it. The process's own; it writes nothing.
   */
  health: HealthGuard;
  close(): Promise<void>;
}

export async function buildServices(
  config: Config,
  playbooks: Playbook[] = [],
  log?: CaLog,
): Promise<Services> {
  const pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
  // A lost connection, idle or checked out, neither ends the process nor goes unlogged.
  const storeLog = pino({ name: "ingest-stores", level: config.INGEST_LOG_LEVEL });
  watchPool(pool, storeLog);
  const db = new Kysely<Database>({ dialect: new PostgresDialect({ pool }) });
  const redis = new Redis(config.INGEST_REDIS_URL, { maxRetriesPerRequest: 1 });
  watchRedis(redis, storeLog);
  const ch = createClient({
    url: config.INGEST_CH_URL,
    username: config.INGEST_CH_USER,
    password: config.INGEST_CH_PASSWORD,
    database: config.INGEST_CH_DB,
    // SPEC-020 §Operational §7: no row of a failed insert in the log.
    log: { LoggerClass: clickHouseLogger(storeLog) },
  });

  // SPEC-028 §Operational §2: the CA's key sealed in this process, a key pgcrypto wrote
  // converted, and the key checked against the CA's certificate, before any listener opens.
  // A key that does not open stops the start, and closes what was opened.
  let ca: ServerCa;
  try {
    ca = await ensureCa(
      pool,
      config.INGEST_CA_PASSPHRASE,
      log ?? pino({ name: "ingest-boot", level: config.INGEST_LOG_LEVEL }),
    );
  } catch (err) {
    await Promise.allSettled([db.destroy(), redis.quit(), ch.close()]);
    throw err;
  }
  const notify = buildNotifyConfig(config);
  const soar: SoarConfig | null =
    playbooks.length > 0
      ? {
          playbooks,
          pg: pool,
          log: pino({ name: "ingest-soar", level: config.INGEST_LOG_LEVEL }),
        }
      : null;

  return {
    config,
    pool,
    db,
    redis,
    ch,
    ca,
    notify,
    soar,
    health: new HealthGuard(),
    async close() {
      await Promise.allSettled([db.destroy(), redis.quit(), ch.close()]);
    },
  };
}
