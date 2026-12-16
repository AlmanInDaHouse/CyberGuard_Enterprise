import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { GenericContainer, type StartedTestContainer, Wait } from "testcontainers";
import type { Config } from "../../src/config.js";
import { RETENTION_DEFAULTS } from "../../src/db/clickhouse-bootstrap.js";
import { runMigrations } from "../../src/db/migrate.js";
import { RULES_WINDOWS_DIR } from "./detect.js";

export interface Backends {
  config: Config;
  stop: () => Promise<void>;
}

/**
 * Start real Postgres / ClickHouse / Redis via testcontainers (same image
 * pins as docker-compose.dev.yml), run the migrations, and return a Config
 * pointing at them. Ports 0 ⇒ the server binds ephemeral ports the test
 * reads back from the returned `IngestServer`.
 */
export async function startBackends(): Promise<Backends> {
  const started: StartedTestContainer[] = [];
  try {
    const pg = await new GenericContainer("pgvector/pgvector:pg16")
      .withEnvironment({
        POSTGRES_USER: "cyberguard",
        POSTGRES_PASSWORD: "cyberguard_dev",
        POSTGRES_DB: "cyberguard",
      })
      .withExposedPorts(5432)
      .withWaitStrategy(Wait.forLogMessage(/database system is ready to accept connections/, 2))
      .start();
    started.push(pg);

    const redis = await new GenericContainer("valkey/valkey:9.1.2-alpine")
      .withCommand(["valkey-server", "--requirepass", "cyberguard_dev"])
      // Checked with valkey-cli (SPEC-023 §Operational §13), the password from its
      // environment.
      .withEnvironment({ VALKEYCLI_AUTH: "cyberguard_dev" })
      .withExposedPorts(6379)
      .withWaitStrategy(Wait.forSuccessfulCommand("valkey-cli ping | grep -q PONG"))
      .start();
    started.push(redis);

    const ch = await new GenericContainer("clickhouse/clickhouse-server:24.8.14.39")
      .withEnvironment({
        CLICKHOUSE_USER: "cyberguard",
        CLICKHOUSE_PASSWORD: "cyberguard_dev",
        CLICKHOUSE_DB: "cyberguard",
      })
      .withExposedPorts(8123)
      .withWaitStrategy(Wait.forHttp("/ping", 8123).forStatusCode(200))
      .start();
    started.push(ch);

    const certDir = mkdtempSync(join(tmpdir(), "cg-ingest-certs-"));
    const config: Config = {
      // Ingest's search path, as the deployments set it (SPEC-023 §Operational §4).
      INGEST_PG_URL: `postgres://cyberguard:cyberguard_dev@${pg.getHost()}:${pg.getMappedPort(5432)}/cyberguard?options=-c%20search_path%3Dingest%2Cpublic`,
      INGEST_CH_URL: `http://${ch.getHost()}:${ch.getMappedPort(8123)}`,
      INGEST_CH_USER: "cyberguard",
      INGEST_CH_PASSWORD: "cyberguard_dev",
      INGEST_CH_DB: "cyberguard",
      INGEST_REDIS_URL: `redis://:cyberguard_dev@${redis.getHost()}:${redis.getMappedPort(6379)}`,
      INGEST_ENROLL_PORT: 0,
      INGEST_HEARTBEAT_PORT: 0,
      // Manual Config literal (no loadConfig → no Zod default), so INGEST_BIND_HOST
      // is set explicitly. Loopback matches the host-process test topology (agent +
      // server both on 127.0.0.1).
      INGEST_BIND_HOST: "127.0.0.1",
      INGEST_SERVER_CERT_PATH: join(certDir, "server.pem"),
      INGEST_SERVER_KEY_PATH: join(certDir, "server-key.pem"),
      // SPEC-023 §Operational §6: the default names; the suites post enrollment in clear,
      // the tests of enrollment over TLS and the marquees turn it on.
      INGEST_SERVER_NAMES: ["localhost", "127.0.0.1"],
      INGEST_ENROLL_TLS: false,
      INGEST_CA_PASSPHRASE: "test-ca-passphrase",
      INGEST_RUN_MIGRATIONS: true,
      INGEST_LOG_LEVEL: "warn",
      // ADR-0012 Amendment 2026-06-07 — driver tunables. Added to the manual
      // Config literal because backends builds Config by hand (not via loadConfig,
      // which would supply the Zod defaults). rulesDir = the real repo rules dir
      // so the driver's buildDetectConfig loads the repo's rule set, like detectConfig().
      INGEST_DETECT_INTERVAL_MS: 10_000,
      INGEST_DETECT_RULES_DIR: RULES_WINDOWS_DIR,
      // SPEC-022 §Operational §7 — an empty playbooks directory: the marquees that
      // boot startIngest with the driver on run with SOAR idle, as they run with
      // notification unset. A soar_ac test builds its own carrier.
      INGEST_SOAR_PLAYBOOKS_DIR: mkdtempSync(join(tmpdir(), "cg-soar-none-")),
      // SPEC-023 §Operational §9: the retention's defaults, the code's own.
      INGEST_RETENTION_PROCESS_DAYS: RETENTION_DEFAULTS.processDays,
      INGEST_RETENTION_NETWORK_DAYS: RETENTION_DEFAULTS.networkDays,
      INGEST_RETENTION_LOGON_DAYS: RETENTION_DEFAULTS.logonDays,
      INGEST_RETENTION_HEARTBEAT_DAYS: RETENTION_DEFAULTS.heartbeatDays,
      // SPEC-014 Amendment 2026-12-15 §3: the webhook's default shape; no URL is set.
      INGEST_NOTIFY_WEBHOOK_FORMAT: "generic",
    };

    await runMigrations(config);

    return {
      config,
      async stop() {
        await Promise.allSettled(started.map((c) => c.stop()));
      },
    };
  } catch (err) {
    await Promise.allSettled(started.map((c) => c.stop()));
    throw err;
  }
}
