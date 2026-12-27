import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { GenericContainer, Wait } from "testcontainers";
import type { Config } from "../../src/config.js";
import { runPgMigrations } from "../../src/db/migrate.js";

// A Postgres as the bundle starts one (SPEC-023 §Operational §4): its own initialisation, with the
// seven roles, and ingest's migrations run as `cg_ingest_owner`. For the tests whose subject is what
// ingest's runtime role may do.

const INIT = join(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "..",
  "..",
  "..",
  "deploy",
  "docker",
  "postgres",
);
const PASSWORDS = {
  postgres: "runtime-superuser",
  cg_ingest_owner: "runtime-ingest-owner",
  cg_ingest: "runtime-ingest",
  cg_api_owner: "runtime-api-owner",
  cg_api: "runtime-api",
  cg_ai_owner: "runtime-ai-owner",
  cg_ai: "runtime-ai",
} as const;

export interface RuntimePostgres {
  /** The suite's config on this Postgres, as `cg_ingest`. */
  runtime: Config;
  /** The same as the superuser, which seeds what the roles may not write. */
  owner: Config;
  runtimePool: pg.Pool;
  superPool: pg.Pool;
  /** The URL of another of the bundle's roles, whose search path is `schema`. */
  urlOf(role: keyof typeof PASSWORDS, schema: string): string;
  stop(): Promise<void>;
}

export async function startRuntimePostgres(suite: Config): Promise<RuntimePostgres> {
  const container = await new GenericContainer("pgvector/pgvector:pg16")
    .withEnvironment({
      POSTGRES_USER: "postgres",
      POSTGRES_PASSWORD: PASSWORDS.postgres,
      POSTGRES_DB: "cyberguard",
      CG_PG_INGEST_OWNER_PASSWORD: PASSWORDS.cg_ingest_owner,
      CG_PG_INGEST_PASSWORD: PASSWORDS.cg_ingest,
      CG_PG_API_OWNER_PASSWORD: PASSWORDS.cg_api_owner,
      CG_PG_API_PASSWORD: PASSWORDS.cg_api,
      CG_PG_AI_OWNER_PASSWORD: PASSWORDS.cg_ai_owner,
      CG_PG_AI_PASSWORD: PASSWORDS.cg_ai,
    })
    .withCopyDirectoriesToContainer([{ source: INIT, target: "/docker-entrypoint-initdb.d" }])
    .withExposedPorts(5432)
    .withWaitStrategy(Wait.forLogMessage(/database system is ready to accept connections/, 2))
    .start();
  const url = (user: keyof typeof PASSWORDS, schema = "ingest") =>
    `postgres://${user}:${PASSWORDS[user]}@${container.getHost()}:${container.getMappedPort(5432)}/cyberguard?options=-c%20search_path%3D${schema}%2Cpublic`;
  try {
    await runPgMigrations({ INGEST_PG_URL: url("cg_ingest_owner") });
  } catch (err) {
    await container.stop();
    throw err;
  }
  const runtimePool = new pg.Pool({ connectionString: url("cg_ingest") });
  const superPool = new pg.Pool({ connectionString: url("postgres") });
  // The container's stop ends a backend a pool's end left closing.
  runtimePool.on("error", () => {});
  superPool.on("error", () => {});
  return {
    runtime: { ...suite, INGEST_PG_URL: url("cg_ingest") },
    owner: { ...suite, INGEST_PG_URL: url("postgres") },
    runtimePool,
    superPool,
    urlOf: url,
    async stop() {
      await runtimePool.end();
      await superPool.end();
      await container.stop();
    },
  };
}
