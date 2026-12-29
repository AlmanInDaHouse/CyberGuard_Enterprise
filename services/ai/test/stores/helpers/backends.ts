import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { type ClickHouseClient, createClient } from "@clickhouse/client";
import pg from "pg";
import { GenericContainer, type StartedTestContainer, Wait } from "testcontainers";
import type { MigrateConfig } from "../../../src/db/config.js";
import { runMigrations } from "../../../src/db/migrate.js";
import { clickHouseLogger } from "../../../src/reader/store-events.js";

// The stores as the bundle starts them (SPEC-023 §Operational §4; SPEC-039 §Data contracts §3):
// PostgreSQL and ClickHouse with the bundle's own initialisation, and the migrations of ingest, the
// api and the AI, each run as its owner. Started once for the whole suite (../global-setup.ts).

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "..", "..");
const SERVICES = join(REPO, "services");

/** Every login role of the bundle's PostgreSQL, with the password of the tests. */
export const PASSWORDS = {
  postgres: "stores-superuser",
  cg_ingest_owner: "stores-ingest-owner",
  cg_ingest: "stores-ingest",
  cg_api_owner: "stores-api-owner",
  cg_api: "stores-api",
  cg_ai_owner: "stores-ai-owner",
  cg_ai: "stores-ai",
} as const;
export type Login = keyof typeof PASSWORDS;

const CH_PASSWORDS = {
  cg_admin: "stores-ch-admin",
  cg_ingest: "stores-ch-ingest",
  cg_api: "stores-ch-api",
  cg_ai: "stores-ch-ai",
} as const;
export type ChLogin = keyof typeof CH_PASSWORDS;

/** Where the suite's stores are: what vitest hands from the global setup to each file. */
export interface Stores {
  pg: { host: string; port: number };
  ch: { url: string };
}

/** The database that `freshDatabase` copies: the bundle's, with every migration applied. */
const TEMPLATE = "stores_template";
/** The bundle's own, as its initialisation leaves it: the three schemas, and no table. */
const BUNDLE = "cyberguard";
const EMPTY = "stores_empty";

export const RETENTION: Omit<MigrateConfig, "AI_PG_URL"> = {
  AI_RETENTION_PROCESS_DAYS: 365,
  AI_RETENTION_NETWORK_DAYS: 365,
  AI_RETENTION_LOGON_DAYS: 365,
};

/** The schema each role's service works in. */
const SCHEMA: Record<Login, string> = {
  postgres: "ai",
  cg_ingest_owner: "ingest",
  cg_ingest: "ingest",
  cg_api_owner: "api",
  cg_api: "api",
  cg_ai_owner: "ai",
  cg_ai: "ai",
};

export function pgUrl(stores: Stores, user: Login, database = BUNDLE): string {
  const path = encodeURIComponent(`-c search_path=${SCHEMA[user]}`);
  return `postgres://${user}:${PASSWORDS[user]}@${stores.pg.host}:${stores.pg.port}/${database}?options=${path}`;
}

/** A ClickHouse client as one of the bundle's users. The caller closes it. As `cg_ai` it reads the
 *  view `cges_events` of `cyberguard_ai`, its default database; the others, ingest's table. */
export function clickHouse(stores: Stores, user: ChLogin): ClickHouseClient {
  return createClient({
    url: stores.ch.url,
    username: user,
    password: CH_PASSWORDS[user],
    database: user === "cg_ai" ? "cyberguard_ai" : "cyberguard",
    // The client's own logger writes to the console what ClickHouse quotes of a row, and the evaluation's
    // tool stores recorded hours with this one. The error itself still reaches whoever asked.
    log: { LoggerClass: clickHouseLogger({ warn: () => {}, error: () => {} }) },
  });
}

async function load<T>(...path: string[]): Promise<T> {
  return (await import(pathToFileURL(join(SERVICES, ...path)).href)) as T;
}

/** A pool whose lost connections are heard: a dropped database ends the ones left closing. */
function poolOf(url: string, max = 4): pg.Pool {
  const pool = new pg.Pool({ connectionString: url, max });
  pool.on("error", () => {});
  pool.on("connect", (client) => {
    client.on("error", () => {});
  });
  return pool;
}

export interface StartedStores {
  stores: Stores;
  postgres: StartedTestContainer;
  clickhouse: StartedTestContainer;
  stop(): Promise<void>;
}

/** `ports` are the host's, for a test that stops a store and starts it again: Docker gives another
 *  port at each start to a container that asks for none. */
export async function startStores(ports?: { pg: number; ch: number }): Promise<StartedStores> {
  const started: StartedTestContainer[] = [];
  const stop = async () => {
    await Promise.all(started.map((c) => c.stop()));
  };
  try {
    const [postgres, clickhouse] = await Promise.all([
      new GenericContainer("pgvector/pgvector:pg16")
        .withEnvironment({
          POSTGRES_USER: "postgres",
          POSTGRES_PASSWORD: PASSWORDS.postgres,
          POSTGRES_DB: BUNDLE,
          CG_PG_INGEST_OWNER_PASSWORD: PASSWORDS.cg_ingest_owner,
          CG_PG_INGEST_PASSWORD: PASSWORDS.cg_ingest,
          CG_PG_API_OWNER_PASSWORD: PASSWORDS.cg_api_owner,
          CG_PG_API_PASSWORD: PASSWORDS.cg_api,
          CG_PG_AI_OWNER_PASSWORD: PASSWORDS.cg_ai_owner,
          CG_PG_AI_PASSWORD: PASSWORDS.cg_ai,
        })
        .withCopyDirectoriesToContainer([
          {
            source: join(REPO, "deploy", "docker", "postgres"),
            target: "/docker-entrypoint-initdb.d",
          },
        ])
        .withExposedPorts(ports ? { container: 5432, host: ports.pg } : 5432)
        .withWaitStrategy(Wait.forLogMessage(/database system is ready to accept connections/, 2))
        .start()
        .then((c) => {
          started.push(c);
          return c;
        }),
      new GenericContainer("clickhouse/clickhouse-server:24.8.14.39")
        .withEnvironment({
          CLICKHOUSE_USER: "cg_admin",
          CLICKHOUSE_PASSWORD: CH_PASSWORDS.cg_admin,
          CLICKHOUSE_DB: "cyberguard",
          CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT: "1",
          CG_CH_INGEST_PASSWORD: CH_PASSWORDS.cg_ingest,
          CG_CH_API_PASSWORD: CH_PASSWORDS.cg_api,
          CG_CH_AI_PASSWORD: CH_PASSWORDS.cg_ai,
        })
        .withCopyDirectoriesToContainer([
          {
            source: join(REPO, "deploy", "docker", "clickhouse", "initdb"),
            target: "/docker-entrypoint-initdb.d",
          },
        ])
        .withExposedPorts(ports ? { container: 8123, host: ports.ch } : 8123)
        .withWaitStrategy(Wait.forHttp("/ping", 8123).forStatusCode(200))
        .start()
        .then((c) => {
          started.push(c);
          return c;
        }),
    ]);
    const stores: Stores = {
      pg: { host: postgres.getHost(), port: postgres.getMappedPort(5432) },
      ch: { url: `http://${clickhouse.getHost()}:${clickhouse.getMappedPort(8123)}` },
    };

    const superuser = poolOf(pgUrl(stores, "postgres", "postgres"), 1);
    try {
      await superuser.query(`CREATE DATABASE ${EMPTY} TEMPLATE ${BUNDLE}`);
      const ingest = await load<{
        runPgMigrations(config: { INGEST_PG_URL: string }): Promise<boolean>;
      }>("ingest", "src", "db", "migrate.ts");
      await ingest.runPgMigrations({ INGEST_PG_URL: pgUrl(stores, "cg_ingest_owner") });
      const api = await load<{ runMigrations(config: { API_PG_URL: string }): Promise<void> }>(
        "api",
        "src",
        "db",
        "migrate.ts",
      );
      await api.runMigrations({ API_PG_URL: pgUrl(stores, "cg_api_owner") });
      await runMigrations({ ...RETENTION, AI_PG_URL: pgUrl(stores, "cg_ai_owner") });
      await superuser.query(`CREATE DATABASE ${TEMPLATE} TEMPLATE ${BUNDLE}`);
    } finally {
      await superuser.end();
    }

    const { bootstrapClickHouseTables, RETENTION_DEFAULTS } = await load<{
      bootstrapClickHouseTables(ch: ClickHouseClient, retention: unknown): Promise<void>;
      RETENTION_DEFAULTS: unknown;
    }>("ingest", "src", "db", "clickhouse-bootstrap.ts");
    const admin = clickHouse(stores, "cg_admin");
    try {
      await bootstrapClickHouseTables(admin, RETENTION_DEFAULTS);
    } finally {
      await admin.close();
    }
    return { stores, postgres, clickhouse, stop };
  } catch (err) {
    await stop();
    throw err;
  }
}

export interface Database {
  name: string;
  url(user: Login): string;
  /** A pool as `user`, in its service's schema; one for each role, ended by `drop`. */
  as(user: Login): pg.Pool;
  drop(): Promise<void>;
}

/**
 * A database of the test's own on the suite's PostgreSQL, with every migration applied and no row
 * but `installation`'s, so that a file shares nothing with another. With `migrated` false, as the
 * bundle's initialisation leaves it: the schemas and no table.
 */
export async function freshDatabase(
  stores: Stores,
  { migrated = true }: { migrated?: boolean } = {},
): Promise<Database> {
  const name = `t_${globalThis.crypto.randomUUID().replaceAll("-", "")}`;
  const maintenance = poolOf(pgUrl(stores, "postgres", "postgres"), 1);
  try {
    await maintenance.query(`CREATE DATABASE ${name} TEMPLATE ${migrated ? TEMPLATE : EMPTY}`);
    // A copy has the schemas' and the tables' rights but not the database's own.
    await maintenance.query(`REVOKE ALL ON DATABASE ${name} FROM PUBLIC`);
    await maintenance.query(
      `GRANT CONNECT ON DATABASE ${name}
          TO cg_ingest_owner, cg_ingest, cg_api_owner, cg_api, cg_ai_owner, cg_ai`,
    );
  } finally {
    await maintenance.end();
  }
  const pools = new Map<Login, pg.Pool>();
  return {
    name,
    url: (user) => pgUrl(stores, user, name),
    as(user) {
      let pool = pools.get(user);
      if (!pool) {
        pool = poolOf(pgUrl(stores, user, name));
        pools.set(user, pool);
      }
      return pool;
    },
    async drop() {
      await Promise.all([...pools.values()].map((p) => p.end()));
      const client = poolOf(pgUrl(stores, "postgres", "postgres"), 1);
      try {
        await client.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
      } finally {
        await client.end();
      }
    },
  };
}
