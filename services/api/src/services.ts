import { type ClickHouseClient, createClient } from "@clickhouse/client";
import { Redis } from "ioredis";
import pg from "pg";
import { pino } from "pino";
import { type AuthService, createAuthService } from "./auth/service.js";
import { type TrustedProxies, parseTrustedProxies } from "./auth/source-address.js";
import { convertTotpSecrets, totpSealingKey } from "./auth/totp-at-rest.js";
import type { Config } from "./config.js";
import { type ForensicKey, ensureForensicKey } from "./forensic/key.js";
import { type LevelLog, clickHouseLogClass, clickHouseLogLevel } from "./log-redaction.js";
import { type CommandKey, ensureCommandKey } from "./response/key.js";
import type { SealedLog } from "./sealed.js";
import { type StoreLog, watchPool, watchRedis } from "./store-events.js";

/**
 * The api's wired dependencies: the Postgres pool (users/audit_log + the read
 * slice's incidents/alerts) and the Redis client (opaque sessions + rate-limit
 * counters + TOTP-replay markers, ADR-0003 §Decision). The AuthService is the real
 * SPEC-008 implementation backed by both. `ch` is the read-only ClickHouse reader
 * (ADR-0015 / SPEC-010) the forensic event drill uses to read cges_events; it is a
 * singleton built once per process (the request-path pattern,
 * services/ingest/src/services.ts:52-57 + routes/heartbeat.ts:212). It is lazy
 * (no connection until the first query), so the Postgres read routes do not depend
 * on ClickHouse availability. `forensicKey` is the dedicated Ed25519 evidence-signing
 * key (SPEC-012 / ADR-0016 §5) — the api's FIRST signing key, bootstrapped + opened
 * once per process, sealed in it (SPEC-028; mirrors how ingest exposes its `ca`);
 * it is NOT the ingest CA. `commandKey` is the Ed25519 key of the orders to the agents
 * (SPEC-037 / ADR-0023 §2), made, sealed and opened as the forensic one is.
 * `trustedProxies` is `API_TRUSTED_PROXIES`, read once (SPEC-008's
 * second Amendment 2026-10-15); `null` when it lists nothing. `releaseVersion` is the release
 * version file's, read at the start (SPEC-033 §Data contracts §1), `null` when it is absent; a
 * test passes its own.
 */
export interface Services {
  pg: pg.Pool;
  redis: Redis;
  ch: ClickHouseClient;
  auth: AuthService;
  forensicKey: ForensicKey;
  commandKey: CommandKey;
  trustedProxies: TrustedProxies | null;
  releaseVersion: string | null;
  close(): Promise<void>;
}

/** How long the pool waits for a connection, whether Postgres has not established it
 *  or a busy pool has none free, before the query fails: a read then answers 503
 *  (SPEC-009 Amendment 2026-10-14 §3). */
const PG_CONNECTION_TIMEOUT_MS = 5000;
/** The server cancels a statement that runs this long (SPEC-008 Amendment 2026-10-15
 *  item 15). */
const PG_STATEMENT_TIMEOUT_MS = 5000;
/** The client fails a query with no answer for this long, a silent peer included;
 *  longer than the statement timeout, so a slow statement ends at the server first. */
const PG_QUERY_TIMEOUT_MS = 6000;

/**
 * The api's Postgres pool. A query that failed leaves the pool with its client. An idle
 * client whose connection ends, Postgres restarting or unreachable, is an `error` event of
 * the pool, which without a listener would end the process (SPEC-023 deploy_ac_017: the
 * api keeps answering /health): `watchPool` listens to the pool and to each of its clients,
 * idle or checked out, and logs the loss on `log`; the next query that needs Postgres
 * fails, is logged and answers 503.
 */
export function createPgPool(connectionString: string, log?: StoreLog): pg.Pool {
  const pool = new pg.Pool({
    connectionString,
    connectionTimeoutMillis: PG_CONNECTION_TIMEOUT_MS,
    statement_timeout: PG_STATEMENT_TIMEOUT_MS,
    query_timeout: PG_QUERY_TIMEOUT_MS,
  });
  watchPool(pool, log);
  return pool;
}

/** The bound of a connection to Redis and of each command (SPEC-008 Amendment
 *  2026-10-15 item 14). */
const REDIS_TIMEOUT_MS = 5000;

/**
 * The api's Redis client. A command it has not completed within 5 s fails, whether
 * the connection could not be made or the server does not answer, and after one
 * failed reconnection the commands it queued fail too, so no request waits for Redis
 * to return (debt #69). Every failure reaches the caller, which answers 503. A lost
 * connection is also an `error` event of the client, listened to here so that ioredis
 * does not print it as unhandled; `watchRedis` logs once that Redis is unreachable on
 * `log`, and the commands' failures are logged where they answer 503.
 */
export function createRedisClient(url: string, log?: StoreLog): Redis {
  const redis = new Redis(url, {
    connectTimeout: REDIS_TIMEOUT_MS,
    commandTimeout: REDIS_TIMEOUT_MS,
    maxRetriesPerRequest: 1,
  });
  watchRedis(redis, log);
  return redis;
}

/**
 * The api's ClickHouse reader (ADR-0015): lazy, no connection until its first query. Its lines go
 * to `log` at the api's level, each error with its type, its code and its frames and never its
 * message, which can quote a value of a search (SPEC-032 §Operational §5); the client's own
 * logger would print it whole on the console.
 */
export function createClickHouseReader(
  config: Pick<
    Config,
    "API_CH_URL" | "API_CH_USER" | "API_CH_PASSWORD" | "API_CH_DB" | "API_LOG_LEVEL"
  >,
  log: LevelLog,
): ClickHouseClient {
  return createClient({
    url: config.API_CH_URL,
    username: config.API_CH_USER,
    password: config.API_CH_PASSWORD,
    database: config.API_CH_DB,
    log: {
      LoggerClass: clickHouseLogClass(log),
      level: clickHouseLogLevel(config.API_LOG_LEVEL),
    },
  });
}

/**
 * The api's services. Before any listener opens, and after the migrations when the api runs
 * them, the start loads or makes the forensic key and the command key and converts the TOTP
 * secrets pgcrypto wrote (SPEC-028 §Operational §2), logging on `log` (pino at API_LOG_LEVEL by
 * default). A failure closes what was opened.
 */
export async function buildServices(
  config: Config,
  log?: SealedLog,
  releaseVersion: string | null = null,
): Promise<Services> {
  const trustedProxies = parseTrustedProxies(config.API_TRUSTED_PROXIES);
  const storeLog = pino({ name: "api-stores", level: config.API_LOG_LEVEL });
  const pool = createPgPool(config.API_PG_URL, storeLog);
  const redis = createRedisClient(config.API_REDIS_URL, storeLog);
  const ch = createClickHouseReader(config, storeLog);
  const startLog = log ?? pino({ name: "api-boot", level: config.API_LOG_LEVEL });
  let forensicKey: ForensicKey;
  let commandKey: CommandKey;
  let auth: AuthService;
  try {
    // SPEC-012 §Data contracts §4 — bootstrap (first run) or load the dedicated forensic
    // Ed25519 signing key, sealed in this process (SPEC-028; mirrors ingest's ensureCa).
    // Requires the 0003_forensic_key migration. No close handle: the key is in-memory
    // CryptoKey material, not a pooled connection.
    forensicKey = await ensureForensicKey(pool, config.API_FORENSIC_PASSPHRASE, startLog);
    // SPEC-037 §Data contracts §6 — the same of the command key, under the same passphrase with
    // a context of its own. Requires the 0010_command_key migration.
    commandKey = await ensureCommandKey(pool, config.API_FORENSIC_PASSPHRASE);
    // SPEC-028 §Data contracts §1: the TOTP secrets' key, the last derivation, after the two
    // signing keys'; then the TOTP secrets pgcrypto wrote are converted.
    await totpSealingKey(config.API_DB_ENC_PASSPHRASE);
    auth = createAuthService(pool, redis, config);
    await convertTotpSecrets(pool, config.API_DB_ENC_PASSPHRASE, startLog);
  } catch (err) {
    await Promise.allSettled([pool.end(), redis.quit(), ch.close()]);
    throw err;
  }
  return {
    pg: pool,
    redis,
    ch,
    auth,
    forensicKey,
    commandKey,
    trustedProxies,
    releaseVersion,
    // Promise.allSettled (aligns with services/ingest/src/services.ts:80): one
    // rejected close (e.g. pool.end()) must not prevent closing redis + ch.
    async close() {
      await Promise.allSettled([pool.end(), redis.quit(), ch.close()]);
    },
  };
}
