import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import type { FastifyInstance } from "fastify";
import pg from "pg";
import { GenericContainer, type StartedTestContainer, Wait } from "testcontainers";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import { buildApp } from "../src/app.js";
import { createUserFromCli } from "../src/cli/create-user.js";
import type { Config } from "../src/config.js";
import { MIGRATION_LOCK_KEY as API_LOCK_KEY, runMigrations } from "../src/db/migrate.js";
import { fingerprintOf } from "../src/forensic/fingerprint.js";
import { buildServices } from "../src/services.js";
import { RECIPIENT, seedCopy, seedFunction, seedMark, seedText } from "./helpers/ai.js";
import {
  DEFAULT_PASSWORD,
  currentTotp,
  freshCode,
  insertUserDirect,
  seedSession,
} from "./helpers/db.js";
import { insertCgesEvent } from "./helpers/events-schema.js";
import { ensureAgent, insertAlertRow, insertIncidentRow } from "./helpers/read-schema.js";
import {
  type OrderObject,
  type Submission,
  request,
  seedAgent,
  seedLaunch,
  signedIn,
  submit,
} from "./helpers/response.js";
import { seedRaised, seedSilence } from "./helpers/silence.js";

// deploy_ac_004 and deploy_ac_005 — SPEC-023 §Operational §4: the bundle's Postgres
// initialisation (deploy/docker/postgres/) and the three services' migrations, run as their
// owner roles, give each runtime role the rights its code uses and no other, and the server
// logs no statement's parameters. And the api's own code runs as `cg_api`: the forensic key,
// the bootstrap command, a sign-in and the reads of ingest's tables.
//
// deploy_ac_004's and deploy_ac_005's test (SPEC-023 Amendment 2026-10-25, item 6): here,
// against a Postgres started with the bundle's own initialisation files.

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const INIT = join(REPO, "deploy", "docker", "postgres");
const INGEST_MIGRATE = join(REPO, "services", "ingest", "src", "db", "migrate.ts");
const AI_MIGRATE = join(REPO, "services", "ai", "src", "db", "migrate.ts");

const PASSWORDS = {
  postgres: "deploy-004-superuser",
  cg_ingest_owner: "deploy-004-ingest-owner",
  cg_ingest: "deploy-004-ingest",
  cg_api_owner: "deploy-004-api-owner",
  cg_api: "deploy-004-api",
  cg_ai_owner: "deploy-004-ai-owner",
  cg_ai: "deploy-004-ai",
} as const;
type Login = keyof typeof PASSWORDS;
const RUNTIME = ["cg_ingest", "cg_api", "cg_ai"] as const;
const SCHEMA_OF = { cg_ingest: "ingest", cg_api: "api", cg_ai: "ai" } as const;
type Schema = (typeof SCHEMA_OF)[keyof typeof SCHEMA_OF];

let container: StartedTestContainer;
let suite: Config;
const pools = new Map<string, pg.Pool>();

/** A role's URL, with a search path when given (as each service's connection sets it). */
function url(user: Login, schema?: Schema): string {
  const base = `postgres://${user}:${PASSWORDS[user]}@${container.getHost()}:${container.getMappedPort(5432)}/cyberguard`;
  return schema ? `${base}?options=-c%20search_path%3D${schema}%2Cpublic` : base;
}

/** A pool for `user` with `schema`'s search path, kept for the file. */
function as(user: Login, schema?: Schema): pg.Pool {
  const key = `${user}/${schema ?? ""}`;
  let pool = pools.get(key);
  if (!pool) {
    pool = new pg.Pool({ connectionString: url(user, schema), max: 2 });
    pool.on("error", () => {});
    pools.set(key, pool);
  }
  return pool;
}

/** The superuser's pool, for the fixtures of a test that names another thing `as`. */
const superuser = (): pg.Pool => as("postgres");

/** The statement is refused for want of a privilege (SQLSTATE 42501). */
async function refused(pool: pg.Pool, text: string): Promise<void> {
  const err = await pool.query(text).then(
    () => null,
    (e: unknown) => e as { code?: string; message?: string },
  );
  expect(err, `${text} was allowed`).not.toBeNull();
  expect(err?.code, `${text}: ${err?.message}`).toBe("42501");
}

/** The statement is refused with the SQLSTATE `code` (a trigger's raises P0001). */
async function refusedWith(pool: pg.Pool, text: string, code: string): Promise<void> {
  const err = await pool.query(text).then(
    () => null,
    (e: unknown) => e as { code?: string; message?: string },
  );
  expect(err, `${text} was allowed`).not.toBeNull();
  expect(err?.code, `${text}: ${err?.message}`).toBe(code);
}

async function allowed(pool: pg.Pool, text: string): Promise<void> {
  await expect(pool.query(text)).resolves.toBeDefined();
}

/** A Postgres as the bundle starts one: its own initialisation, on an empty data directory. With
 *  `files`, each at its path. */
function startBundlePostgres(
  files: { content: Buffer; target: string }[] = [],
): Promise<StartedTestContainer> {
  return new GenericContainer("pgvector/pgvector:pg16")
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
    .withCopyContentToContainer(files)
    .withExposedPorts(5432)
    .withWaitStrategy(Wait.forLogMessage(/database system is ready to accept connections/, 2))
    .start();
}

/** The AI's one-shot (SPEC-039 §Data contracts §2), as `user`. */
async function migrateAi(user: Login): Promise<void> {
  const ai = (await import(pathToFileURL(AI_MIGRATE).href)) as {
    runMigrations(config: Record<string, unknown>): Promise<void>;
  };
  await ai.runMigrations({
    AI_PG_URL: url(user, "ai"),
    AI_RETENTION_PROCESS_DAYS: 365,
    AI_RETENTION_NETWORK_DAYS: 365,
    AI_RETENTION_LOGON_DAYS: 365,
  });
}

beforeAll(async () => {
  suite = inject("apiConfig");
  container = await startBundlePostgres();

  // Each service's migrations as its owner role, as the bundle's one-shots run them.
  const ingest = (await import(pathToFileURL(INGEST_MIGRATE).href)) as {
    runPgMigrations(config: { INGEST_PG_URL: string }): Promise<boolean>;
  };
  expect(await ingest.runPgMigrations({ INGEST_PG_URL: url("cg_ingest_owner", "ingest") })).toBe(
    true,
  );
  await runMigrations({ API_PG_URL: url("cg_api_owner", "api") });
  await migrateAi("cg_ai_owner");
  // A table in `public`, for the refusals there that need one.
  await as("postgres").query("CREATE TABLE public.deploy_004_probe (x int)");
}, 240_000);

afterAll(async () => {
  for (const pool of pools.values()) await pool.end().catch(() => {});
  await container?.stop();
});

describe("deploy_ac_004 — the roles", () => {
  test("none of the seven roles is a superuser, or creates databases or roles", async () => {
    const r = await as("postgres").query<{ rolname: string; flags: boolean }>(
      `SELECT rolname, (rolsuper OR rolcreatedb OR rolcreaterole) AS flags FROM pg_roles
        WHERE rolname IN ('cg_ingest_owner', 'cg_ingest', 'cg_api_owner', 'cg_api', 'cg_ai_owner', 'cg_ai',
                          'cg_incident_reader')
        ORDER BY rolname`,
    );
    expect(r.rows).toEqual([
      { rolname: "cg_ai", flags: false },
      { rolname: "cg_ai_owner", flags: false },
      { rolname: "cg_api", flags: false },
      { rolname: "cg_api_owner", flags: false },
      { rolname: "cg_incident_reader", flags: false },
      { rolname: "cg_ingest", flags: false },
      { rolname: "cg_ingest_owner", flags: false },
    ]);
  });

  test("no runtime role owns an object", async () => {
    const r = await as("postgres").query<{ n: string }>(
      `SELECT (SELECT count(*) FROM pg_class WHERE relowner IN (SELECT oid FROM pg_roles WHERE rolname IN ('cg_ingest', 'cg_api', 'cg_ai')))
            + (SELECT count(*) FROM pg_namespace WHERE nspowner IN (SELECT oid FROM pg_roles WHERE rolname IN ('cg_ingest', 'cg_api', 'cg_ai')))
            + (SELECT count(*) FROM pg_proc WHERE proowner IN (SELECT oid FROM pg_roles WHERE rolname IN ('cg_ingest', 'cg_api', 'cg_ai')))
            + (SELECT count(*) FROM pg_type WHERE typowner IN (SELECT oid FROM pg_roles WHERE rolname IN ('cg_ingest', 'cg_api', 'cg_ai')))
            + (SELECT count(*) FROM pg_largeobject_metadata WHERE lomowner IN (SELECT oid FROM pg_roles WHERE rolname IN ('cg_ingest', 'cg_api', 'cg_ai'))) AS n`,
    );
    expect(Number(r.rows[0]?.n)).toBe(0);
  });

  test("no runtime role connects to the server's other databases", async () => {
    for (const role of RUNTIME) {
      for (const database of ["postgres", "template1"]) {
        const other = new URL(url(role));
        other.pathname = `/${database}`;
        const client = new pg.Client({ connectionString: other.toString() });
        client.on("error", () => {});
        const err = await client.connect().then(
          () => null,
          (e: unknown) => e as { code?: string },
        );
        if (err === null) await client.end();
        expect(err?.code, `${role} connected to ${database}`).toBe("42501");
      }
    }
  });

  test("no runtime role owns anything the server tracks, in any database", async () => {
    // pg_shdepend records an owner of every kind of object, across the databases.
    const r = await as("postgres").query<{ n: string }>(
      `SELECT count(*) AS n FROM pg_shdepend
        WHERE deptype = 'o' AND refobjid IN (SELECT oid FROM pg_roles WHERE rolname IN ('cg_ingest', 'cg_api', 'cg_ai'))`,
    );
    expect(Number(r.rows[0]?.n)).toBe(0);
  });

  test("no runtime role creates a large object", async () => {
    for (const role of RUNTIME) {
      const pool = as(role, SCHEMA_OF[role]);
      await refused(pool, "SELECT lo_create(0)");
      await refused(pool, "SELECT lo_creat(-1)");
      await refused(pool, "SELECT lo_from_bytea(0, '\\x00')");
    }
  });

  // SPEC-023 Amendment 2026-10-25 (debt #122): a runtime role takes no advisory lock, so it
  // cannot hold a migration's key; the owner roles, which the migrations above ran as, do.
  test("no runtime role takes an advisory lock; the owner roles do", async () => {
    // The sixteen: four functions and their pg_try_ forms, each with a bigint key and with
    // two integer keys.
    const takers = [
      "advisory_lock",
      "advisory_lock_shared",
      "advisory_xact_lock",
      "advisory_xact_lock_shared",
    ].flatMap((f) =>
      [`pg_${f}`, `pg_try_${f}`].flatMap((fn) => [`${fn}(4927004)`, `${fn}(8927008, 1)`]),
    );
    expect(takers).toHaveLength(16);
    for (const role of RUNTIME) {
      const pool = as(role, SCHEMA_OF[role]);
      for (const call of takers) await refused(pool, `SELECT ${call}`);
    }
    for (const owner of ["cg_ingest_owner", "cg_api_owner", "cg_ai_owner"] as const) {
      const r = await as(owner).query<{ locked: boolean }>(
        "SELECT pg_try_advisory_xact_lock(424242) AS locked",
      );
      expect(r.rows[0]?.locked).toBe(true);
    }
  });

  // SPEC-023 Amendment 2026-10-25, item 2: a service's own run (`*_RUN_MIGRATIONS=true`) as
  // its runtime role is refused the lock, held or not, and fails.
  test("a service's own run as its runtime role is refused the lock, held or not, and fails", async () => {
    const ingest = (await import(pathToFileURL(INGEST_MIGRATE).href)) as {
      MIGRATION_LOCK_KEY: number;
      runPgMigrations(config: { INGEST_PG_URL: string }): Promise<boolean>;
    };
    const runs = [
      () => ingest.runPgMigrations({ INGEST_PG_URL: url("cg_ingest", "ingest") }),
      () => runMigrations({ API_PG_URL: url("cg_api", "api") }),
    ];
    async function refusedRuns(): Promise<void> {
      for (const run of runs) {
        const err = await run().then(
          () => null,
          (e: unknown) => e as { code?: string; message?: string },
        );
        expect(err, "the run was not refused").not.toBeNull();
        expect(err?.code, err?.message).toBe("42501");
        // Refused the lock itself, not a later statement of the migrator's.
        expect(err?.message).toBe("permission denied for function pg_try_advisory_lock");
      }
    }
    await refusedRuns();
    // Held by another session: refused all the same, rather than skipped.
    const holder = new pg.Client({ connectionString: url("postgres") });
    holder.on("error", () => {});
    await holder.connect();
    try {
      await holder.query("SELECT pg_advisory_lock($1), pg_advisory_lock($2)", [
        ingest.MIGRATION_LOCK_KEY,
        API_LOCK_KEY,
      ]);
      await refusedRuns();
    } finally {
      await holder.end();
    }
  });

  test("each ingest table the api reads or writes is owned by cg_ingest_owner, in the schema ingest", async () => {
    const tables = [
      "agents",
      "alerts",
      "enrollment_tokens",
      "incidents",
      "playbook_executions",
      "triage_history",
      // SPEC-031 §Data contracts §1.
      "alert_suppressions",
      "detection_control_history",
      "detection_rules",
      "rule_states",
      // SPEC-037 §Data contracts §4.
      "response_orders",
      // SPEC-036 Amendment 2026-12-25 §3.
      "agent_silences",
    ].sort();
    const r = await as("postgres").query<{ tablename: string; tableowner: string }>(
      `SELECT tablename, tableowner FROM pg_tables
        WHERE schemaname = 'ingest' AND tablename = ANY($1)
        ORDER BY tablename`,
      [tables],
    );
    expect(r.rows).toEqual(
      tables.map((tablename) => ({ tablename, tableowner: "cg_ingest_owner" })),
    );
  });

  test("cg_ingest: no SELECT on the api's users, forensic_key, command_key and audit_log", async () => {
    const ingest = as("cg_ingest", "ingest");
    for (const t of ["users", "forensic_key", "command_key", "audit_log"])
      await refused(ingest, `SELECT 1 FROM api.${t}`);
  });

  // SPEC-025 renew_ac_013 (the grants): ingest's runtime role writes the agents' columns its
  // code writes, and never a revocation, nor a copy signal at the insert.
  test("cg_ingest: on agents, last_seen written, revoked_at never, nor revocation or signal columns at insert (renew_ac_013)", async () => {
    const ingest = as("cg_ingest", "ingest");
    const agentId = "01934abc-def0-7000-89ab-0000000a0d13";
    await allowed(
      ingest,
      `INSERT INTO agents (agent_id, org_id, pubkey, cert_pem, enrolled_at, expires_at, hostname, platform, agent_version)
       VALUES ('${agentId}', 'default', '\\x00', 'c', now(), now() + interval '1 day', 'h', 'p', 'v')`,
    );
    try {
      await allowed(ingest, `UPDATE agents SET last_seen = now() WHERE agent_id = '${agentId}'`);
      // The copy signal it may write is written once: the owner's trigger binds the role too.
      await allowed(
        ingest,
        `UPDATE agents SET duplicate_signal = 'superseded_certificate', duplicate_signal_at = now() WHERE agent_id = '${agentId}'`,
      );
      const again = await ingest
        .query(
          `UPDATE agents SET duplicate_signal = 'interleaved_process' WHERE agent_id = '${agentId}'`,
        )
        .then(
          () => null,
          (e: unknown) => e as { code?: string },
        );
      expect(again?.code).toBe("P0001");
      await refused(
        ingest,
        `UPDATE agents SET revoked_at = now(), revocation_reason = 'r' WHERE agent_id = '${agentId}'`,
      );
      await refused(
        ingest,
        `UPDATE agents SET revocation_reason = 'r' WHERE agent_id = '${agentId}'`,
      );
      for (const [column, value] of [
        ["revoked_at", "now()"],
        ["revocation_reason", "'r'"],
        ["duplicate_signal", "'superseded_certificate'"],
      ] as const) {
        await refused(
          ingest,
          `INSERT INTO agents (agent_id, org_id, pubkey, cert_pem, enrolled_at, expires_at, ${column})
           VALUES (gen_random_uuid(), 'default', '\\x00', 'c', now(), now() + interval '1 day', ${value})`,
        );
      }
    } finally {
      await as("postgres").query(`DELETE FROM ingest.agents WHERE agent_id = '${agentId}'`);
    }
  });

  test("cg_ingest: INSERT into ca, and neither UPDATE nor DELETE on it", async () => {
    const ingest = as("cg_ingest", "ingest");
    await allowed(ingest, "INSERT INTO ca (id, cert_pem, private_key) VALUES (1, 'x', '\\x00')");
    await refused(ingest, "UPDATE ca SET cert_pem = 'y'");
    await refused(ingest, "DELETE FROM ca");
    await as("postgres").query("DELETE FROM ingest.ca");
  });

  test.each([["ingest"], ["api"], ["ai"], ["public"]])(
    "no runtime role creates anything, or alters anything, in %s",
    async (schema) => {
      const table = {
        ingest: "ingest.agents",
        api: "api.users",
        ai: "ai.texts",
        public: "public.deploy_004_probe",
      }[schema as Schema | "public"];
      for (const role of RUNTIME) {
        const pool = as(role, SCHEMA_OF[role]);
        await refused(pool, `CREATE TABLE ${schema}.deploy_004_t (x int)`);
        await refused(
          pool,
          `CREATE FUNCTION ${schema}.deploy_004_f() RETURNS int LANGUAGE sql AS 'SELECT 1'`,
        );
        await refused(pool, `CREATE VIEW ${schema}.deploy_004_v AS SELECT 1 AS x`);
        await refused(pool, `CREATE POLICY deploy_004_p ON ${table} USING (true)`);
        await refused(pool, `ALTER TABLE ${table} ADD COLUMN deploy_004_c int`);
      }
    },
  );

  // sealed_ac_007 (SPEC-028 §Operational §6; SPEC-023 Amendment 2026-12-05 (SPEC-028), item 2):
  // each runtime role converts its key once, from a value pgcrypto wrote (0xc3) to a sealed one
  // (0x01), and the owner's trigger refuses every other change of the row.
  test("sealed_ac_007: cg_ingest converts ca's key once to a sealed value, and changes nothing else", async () => {
    const ingest = as("cg_ingest", "ingest");
    const legacy = "INSERT INTO ca (id, cert_pem, private_key) VALUES (1, 'x', '\\xc30d04070302')";
    try {
      await allowed(ingest, legacy);
      await allowed(ingest, "UPDATE ca SET private_key = '\\x01aa' WHERE id = 1");
      await refusedWith(ingest, "UPDATE ca SET private_key = '\\x01bb' WHERE id = 1", "P0001");
      await refused(ingest, "UPDATE ca SET cert_pem = 'y'");
      await refused(ingest, "DELETE FROM ca");
      // The trigger holds the owner to the same one conversion: no other column with it; and
      // a legacy value converts to a sealed one alone.
      await as("postgres").query("DELETE FROM ingest.ca");
      await allowed(ingest, legacy);
      await refusedWith(
        as("cg_ingest_owner", "ingest"),
        "UPDATE ca SET private_key = '\\x01aa', cert_pem = 'z' WHERE id = 1",
        "P0001",
      );
      await refusedWith(ingest, "UPDATE ca SET private_key = '\\xc3aa' WHERE id = 1", "P0001");
    } finally {
      await as("postgres").query("DELETE FROM ingest.ca");
    }
  });

  test("sealed_ac_007: cg_api converts forensic_key's key once to a sealed value, and changes nothing else", async () => {
    const api = as("cg_api", "api");
    const legacy =
      "INSERT INTO forensic_key (id, private_key, public_key) VALUES (1, '\\xc30d04070302', '\\x00')";
    try {
      await allowed(api, legacy);
      await allowed(api, "UPDATE forensic_key SET private_key = '\\x01aa' WHERE id = 1");
      await refusedWith(
        api,
        "UPDATE forensic_key SET private_key = '\\x01bb' WHERE id = 1",
        "P0001",
      );
      await refused(api, "UPDATE forensic_key SET public_key = '\\x01'");
      await refused(api, "DELETE FROM forensic_key");
      // The trigger holds the owner to the same one conversion: no other column with it.
      await as("postgres").query("DELETE FROM api.forensic_key");
      await allowed(api, legacy);
      await refusedWith(
        as("cg_api_owner", "api"),
        "UPDATE forensic_key SET private_key = '\\x01aa', public_key = '\\x02' WHERE id = 1",
        "P0001",
      );
    } finally {
      await as("postgres").query("DELETE FROM api.forensic_key");
    }
  });

  test("cg_api: no SELECT on ca", async () => {
    await refused(as("cg_api", "api"), "SELECT 1 FROM ingest.ca");
  });

  test("cg_api: SELECT on alerts, incidents and playbook_executions, and no write", async () => {
    const api = as("cg_api", "api");
    for (const t of ["alerts", "incidents", "playbook_executions"]) {
      await allowed(api, `SELECT 1 FROM ingest.${t}`);
      await refused(api, `INSERT INTO ingest.${t} DEFAULT VALUES`);
      await refused(api, `UPDATE ingest.${t} SET org_id = org_id`);
      await refused(api, `DELETE FROM ingest.${t}`);
    }
  });

  // SPEC-026 deploy_ac_004's rows for migration 0011_dashboard_rights: the api's column
  // grants on ingest's tables, its read of the triage history, and ingest's own UPDATE on
  // incidents narrowed to the columns grouping writes.

  /** An agent, an alert and an incident of their own, written as the superuser. */
  async function seedIngestRows(): Promise<{
    agentId: string;
    alertId: string;
    incidentId: string;
  }> {
    const agentId = globalThis.crypto.randomUUID();
    const alertId = globalThis.crypto.randomUUID();
    const incidentId = globalThis.crypto.randomUUID();
    const owner = as("postgres");
    await owner.query(
      `INSERT INTO ingest.agents (agent_id, org_id, pubkey, cert_pem, expires_at)
       VALUES ($1, 'deploy-004', '\\x00', 'c', now() + interval '1 day')`,
      [agentId],
    );
    await owner.query(
      `INSERT INTO ingest.alerts
         (alert_id, org_id, agent_id, title, severity_id, cg_detection_source, rule_id,
          source_events, heuristic_score, final_score, cg_mitre, dedup_key, event_time)
       VALUES ($1, 'deploy-004', $2, 't', 4, 'rule', 'rule.x', ARRAY[$1]::uuid[], 0.9, 0.9,
               '{"tactics":["execution"],"techniques":["T1059.001"]}', $3, now())`,
      [alertId, agentId, `dedup::${alertId}`],
    );
    await owner.query(
      `INSERT INTO ingest.incidents
         (incident_id, org_id, agent_id, title, cg_mitre, alert_ids, severity_id, grouping_key,
          window_start)
       VALUES ($1, 'deploy-004', $2, 't', '{"tactics":["execution"],"techniques":["T1059.001"]}',
               ARRAY[$3]::uuid[], 4, $4, now())`,
      [incidentId, agentId, alertId, `deploy-004::${incidentId}`],
    );
    return { agentId, alertId, incidentId };
  }

  test("cg_api: on enrollment_tokens, INSERT of a new token's columns, SELECT but of its hash, UPDATE of withdrawn_at", async () => {
    const api = as("cg_api", "api");
    const tokenId = "01934abc-def0-7000-89ab-0000000a0d16";
    const hash = `\\x${"ab".repeat(32)}`;
    try {
      await allowed(
        api,
        `INSERT INTO ingest.enrollment_tokens (token_id, token_sha256, org_id, scope, expires_at, max_uses)
         VALUES ('${tokenId}', '${hash}', 'deploy-004', 'enroll', now() + interval '10 minutes', 1)`,
      );
      await refused(
        api,
        `INSERT INTO ingest.enrollment_tokens (token_id, token_sha256, org_id, expires_at, uses)
         VALUES (gen_random_uuid(), '\\x${"cd".repeat(32)}', 'deploy-004', now() + interval '1 minute', 0)`,
      );
      await allowed(
        api,
        `SELECT token_id, org_id, scope, state, issued_at, expires_at, consumed_at, max_uses, uses,
                withdrawn_at
           FROM ingest.enrollment_tokens WHERE token_id = '${tokenId}'`,
      );
      await refused(api, "SELECT token_sha256 FROM ingest.enrollment_tokens");
      await refused(api, "SELECT * FROM ingest.enrollment_tokens");
      await allowed(
        api,
        `UPDATE ingest.enrollment_tokens SET withdrawn_at = now() WHERE token_id = '${tokenId}'`,
      );
      await refused(api, "UPDATE ingest.enrollment_tokens SET max_uses = 2");
      await refused(api, "UPDATE ingest.enrollment_tokens SET uses = 1");
      await refused(api, "DELETE FROM ingest.enrollment_tokens");
    } finally {
      await as("postgres").query("DELETE FROM ingest.enrollment_tokens WHERE token_id = $1", [
        tokenId,
      ]);
    }
  });

  test("cg_api: on agents, SELECT of the inventory's columns, not the key or certificates, UPDATE of the revocation alone", async () => {
    const api = as("cg_api", "api");
    const { agentId, alertId, incidentId } = await seedIngestRows();
    try {
      await allowed(
        api,
        `SELECT agent_id, org_id, enrolled_at, expires_at, last_seen, enrolled_by_token_id, hostname,
                platform, agent_version, revoked_at, revocation_reason, duplicate_signal,
                duplicate_signal_at
           FROM ingest.agents WHERE agent_id = '${agentId}'`,
      );
      // The response channel's six (SPEC-037 §Data contracts §4), read and never written.
      await allowed(
        api,
        `SELECT command_key_id, command_sequence, isolation, isolation_since, command_state_at,
                command_signature_refused_at
           FROM ingest.agents WHERE agent_id = '${agentId}'`,
      );
      for (const set of [
        "command_key_id = 'x'",
        "command_sequence = 0",
        "isolation = 'none'",
        "isolation_since = now()",
        "command_state_at = now()",
        "command_signature_refused_at = NULL",
      ]) {
        await refused(api, `UPDATE ingest.agents SET ${set}`);
      }
      for (const column of [
        "pubkey",
        "cert_pem",
        "pending_cert_pem",
        "process_started_at",
        "previous_process_started_at",
      ]) {
        await refused(api, `SELECT ${column} FROM ingest.agents`);
      }
      await refused(
        api,
        `UPDATE ingest.agents SET last_seen = now() WHERE agent_id = '${agentId}'`,
      );
      await refused(api, "UPDATE ingest.agents SET cert_pem = 'x'");
      await allowed(
        api,
        `UPDATE ingest.agents SET revoked_at = now(), revocation_reason = 'deploy-004'
          WHERE agent_id = '${agentId}'`,
      );
      await refused(
        api,
        `INSERT INTO ingest.agents (agent_id, org_id, pubkey, cert_pem, expires_at)
         VALUES (gen_random_uuid(), 'deploy-004', '\\x00', 'c', now())`,
      );
      await refused(api, "DELETE FROM ingest.agents");
    } finally {
      const owner = as("postgres");
      await owner.query("DELETE FROM ingest.incidents WHERE incident_id = $1", [incidentId]);
      await owner.query("DELETE FROM ingest.alerts WHERE alert_id = $1", [alertId]);
      await owner.query("DELETE FROM ingest.agents WHERE agent_id = $1", [agentId]);
    }
  });

  test("cg_api: on incidents and alerts, UPDATE of the triage columns alone; each change in the history as cg_api", async () => {
    const api = as("cg_api", "api");
    const { agentId, alertId, incidentId } = await seedIngestRows();
    try {
      await allowed(
        api,
        `UPDATE ingest.incidents SET status = 'acknowledged', assigned_to = 'u-deploy-004',
                updated_at = now()
          WHERE incident_id = '${incidentId}'`,
      );
      for (const set of [
        "alert_ids = alert_ids",
        "cg_mitre = cg_mitre",
        "severity_id = 1",
        "title = 'x'",
        "activity_id = 2",
      ]) {
        await refused(api, `UPDATE ingest.incidents SET ${set}`);
      }
      await allowed(
        api,
        `UPDATE ingest.alerts SET status = 'acknowledged', updated_at = now()
          WHERE alert_id = '${alertId}'`,
      );
      for (const set of ["source_events = source_events", "final_score = 0", "cg_mitre = NULL"]) {
        await refused(api, `UPDATE ingest.alerts SET ${set}`);
      }
      const history = await as("postgres").query<{
        object_kind: string;
        field: string;
        new_value: string;
        changed_by_role: string;
      }>(
        `SELECT object_kind, field, new_value, changed_by_role FROM ingest.triage_history
          WHERE object_id = ANY($1::uuid[]) ORDER BY history_id`,
        [[incidentId, alertId]],
      );
      expect(history.rows).toEqual([
        {
          object_kind: "incident",
          field: "status",
          new_value: "acknowledged",
          changed_by_role: "cg_api",
        },
        {
          object_kind: "incident",
          field: "assigned_to",
          new_value: "u-deploy-004",
          changed_by_role: "cg_api",
        },
        {
          object_kind: "alert",
          field: "status",
          new_value: "acknowledged",
          changed_by_role: "cg_api",
        },
      ]);
    } finally {
      const owner = as("postgres");
      await owner.query("DELETE FROM ingest.incidents WHERE incident_id = $1", [incidentId]);
      await owner.query("DELETE FROM ingest.alerts WHERE alert_id = $1", [alertId]);
      await owner.query("DELETE FROM ingest.agents WHERE agent_id = $1", [agentId]);
    }
  });

  test("cg_api: SELECT on triage_history, and no INSERT, UPDATE or DELETE; cg_ingest: no right on it", async () => {
    const api = as("cg_api", "api");
    await allowed(api, "SELECT * FROM ingest.triage_history");
    const insert = `INSERT INTO ingest.triage_history
        (org_id, object_kind, object_id, field, old_value, new_value, changed_at, changed_by_role)
      VALUES ('deploy-004', 'incident', gen_random_uuid(), 'status', 'open', 'resolved', now(), 'x')`;
    await refused(api, insert);
    await refused(api, "UPDATE ingest.triage_history SET new_value = 'open'");
    await refused(api, "DELETE FROM ingest.triage_history");
    const ingest = as("cg_ingest", "ingest");
    await refused(ingest, "SELECT 1 FROM ingest.triage_history");
    await refused(ingest, insert);
  });

  test("cg_ingest: on incidents, UPDATE of grouping's columns, not of the status or the assignee", async () => {
    const ingest = as("cg_ingest", "ingest");
    const { agentId, alertId, incidentId } = await seedIngestRows();
    try {
      await allowed(
        ingest,
        `UPDATE incidents SET alert_ids = alert_ids, severity_id = 5, cg_mitre = cg_mitre,
                updated_at = now()
          WHERE incident_id = '${incidentId}'`,
      );
      await refused(
        ingest,
        `UPDATE incidents SET status = 'resolved' WHERE incident_id = '${incidentId}'`,
      );
      await refused(ingest, "UPDATE incidents SET assigned_to = 'x'");
    } finally {
      const owner = as("postgres");
      await owner.query("DELETE FROM ingest.incidents WHERE incident_id = $1", [incidentId]);
      await owner.query("DELETE FROM ingest.alerts WHERE alert_id = $1", [alertId]);
      await owner.query("DELETE FROM ingest.agents WHERE agent_id = $1", [agentId]);
    }
  });

  // SPEC-031 deploy_ac_004's rows (§Data contracts §1): the api inserts and updates the rule states
  // and the suppressions by column, and reads the catalog and the history; ingest's triggers set
  // the times and write the history, as cg_api's; nothing else.
  test("cg_api: on the detection controls, SPEC-031's rights alone; a suppression's history row as cg_api", async () => {
    const api = as("cg_api", "api");
    const owner = as("postgres");
    const rule = "rule.deploy_004_controls";
    const org = `deploy-004-controls-${globalThis.crypto.randomUUID().slice(0, 8)}`;
    await owner.query(
      `INSERT INTO ingest.detection_rules
         (rule_id, title, level, category, severity_id, class_uid, cg_mitre, loaded)
       VALUES ($1, 't', 'high', 'process_creation', 4, 1007, '{"tactics":[],"techniques":[]}', true)
       ON CONFLICT (rule_id) DO NOTHING`,
      [rule],
    );
    const id = globalThis.crypto.randomUUID();
    for (const t of [
      "detection_rules",
      "rule_states",
      "alert_suppressions",
      "detection_control_history",
    ]) {
      await allowed(api, `SELECT * FROM ingest.${t}`);
    }
    await allowed(
      api,
      `INSERT INTO ingest.alert_suppressions
         (suppression_id, org_id, rule_id, agent_id, image, parent_image, src_ip, dst_ip,
          user_name, reason, created_by, expires_at)
       VALUES ('${id}', '${org}', '${rule}', NULL, 'C:/a.exe', NULL, '10.0.0.0/8', NULL, NULL,
               'r', gen_random_uuid(), now() + interval '1 day')`,
    );
    const history = await owner.query(
      "SELECT field, changed_by_role FROM ingest.detection_control_history WHERE object_id = $1",
      [id],
    );
    expect(history.rows).toEqual([{ field: "created", changed_by_role: "cg_api" }]);
    await allowed(
      api,
      `UPDATE ingest.alert_suppressions SET expires_at = now() + interval '2 days'
        WHERE suppression_id = '${id}'`,
    );
    // Its creation time and revocation are the database's, never the api's to send.
    await refused(
      api,
      `INSERT INTO ingest.alert_suppressions
         (suppression_id, org_id, rule_id, reason, created_by, created_at, expires_at)
       VALUES (gen_random_uuid(), '${org}', '${rule}', 'r', gen_random_uuid(), now(),
               now() + interval '1 day')`,
    );
    for (const set of [
      "image = 'C:/b.exe'",
      "reason = 'x'",
      `rule_id = '${rule}'`,
      "created_at = now()",
      "org_id = 'x'",
    ]) {
      await refused(api, `UPDATE ingest.alert_suppressions SET ${set}`);
    }
    await allowed(
      api,
      `INSERT INTO ingest.rule_states (org_id, rule_id, enabled, reason, changed_by)
       VALUES ('${org}', '${rule}', false, 'r', gen_random_uuid())`,
    );
    await allowed(
      api,
      `UPDATE ingest.rule_states SET enabled = true, reason = 'back', changed_by = gen_random_uuid()
        WHERE org_id = '${org}' AND rule_id = '${rule}'`,
    );
    await refused(api, "UPDATE ingest.rule_states SET org_id = 'x'");
    await refused(api, "UPDATE ingest.rule_states SET changed_at = now()");
    await refused(
      api,
      `INSERT INTO ingest.detection_rules
         (rule_id, title, level, category, severity_id, class_uid, cg_mitre, loaded)
       VALUES ('rule.deploy_004_x', 't', 'high', 'process_creation', 4, 1007, '{}', true)`,
    );
    await refused(api, "UPDATE ingest.detection_rules SET loaded = false");
    await refused(
      api,
      `INSERT INTO ingest.detection_control_history
         (org_id, object_kind, object_id, field, changed_at, changed_by_role)
       VALUES ('${org}', 'rule', '${rule}', 'enabled', now(), 'x')`,
    );
    await refused(api, "UPDATE ingest.detection_control_history SET new_value = 'x'");
    await refused(api, `UPDATE ingest.alerts SET suppression_id = '${id}'`);
    await refused(api, `UPDATE ingest.alerts SET match_fields = '{}'`);
    for (const t of [
      "detection_rules",
      "rule_states",
      "alert_suppressions",
      "detection_control_history",
    ]) {
      await refused(api, `DELETE FROM ingest.${t}`);
    }
    await allowed(
      api,
      `UPDATE ingest.alert_suppressions SET revoked_at = now(), revoked_by = gen_random_uuid()
        WHERE suppression_id = '${id}'`,
    );
    const all = await owner.query(
      `SELECT field, changed_by_role FROM ingest.detection_control_history
        WHERE org_id = $1 ORDER BY history_id`,
      [org],
    );
    expect(all.rows).toEqual([
      { field: "created", changed_by_role: "cg_api" },
      { field: "expires_at", changed_by_role: "cg_api" },
      { field: "enabled", changed_by_role: "cg_api" },
      { field: "enabled", changed_by_role: "cg_api" },
      { field: "revoked_at", changed_by_role: "cg_api" },
    ]);
  });

  test("cg_ingest: on the detection controls, the catalog written, the states and the suppressions read alone", async () => {
    const ingest = as("cg_ingest", "ingest");
    await allowed(
      ingest,
      `INSERT INTO detection_rules
         (rule_id, title, level, category, severity_id, class_uid, cg_mitre, loaded)
       VALUES ('rule.deploy_004_ingest', 't', 'high', 'process_creation', 4, 1007,
               '{"tactics":[],"techniques":[]}', true)
       ON CONFLICT (rule_id) DO UPDATE SET loaded = true, last_loaded_at = now()`,
    );
    await allowed(
      ingest,
      "UPDATE detection_rules SET loaded = false WHERE rule_id = 'rule.deploy_004_ingest'",
    );
    await allowed(ingest, "SELECT * FROM rule_states");
    await allowed(ingest, "SELECT * FROM alert_suppressions");
    await refused(
      ingest,
      `INSERT INTO rule_states (org_id, rule_id, enabled, reason, changed_by)
       VALUES ('deploy-004', 'rule.deploy_004_ingest', false, 'r', gen_random_uuid())`,
    );
    await refused(ingest, "UPDATE rule_states SET enabled = true");
    await refused(
      ingest,
      `INSERT INTO alert_suppressions (suppression_id, org_id, rule_id, reason, created_by, expires_at)
       VALUES (gen_random_uuid(), 'deploy-004', 'rule.deploy_004_ingest', 'r', gen_random_uuid(),
               now() + interval '1 day')`,
    );
    await refused(ingest, "UPDATE alert_suppressions SET revoked_at = now()");
    await refused(ingest, "SELECT 1 FROM detection_control_history");
    for (const t of ["detection_rules", "rule_states", "alert_suppressions"]) {
      await refused(ingest, `DELETE FROM ${t}`);
    }
  });

  // SPEC-037 deploy_ac_004's rows (§Data contracts §4): the api inserts an order's columns and
  // reads the orders; ingest reads them and writes the first send and the report; ingest's triggers
  // set the times and the role, and hold both roles to one report. And §6's: the command key is
  // the api's alone, made once and never changed.

  test("command_key: cg_api's SELECT and INSERT and no other right, and no other role's any", async () => {
    const api = as("cg_api", "api");
    const insert = (publicKey: string) =>
      `INSERT INTO api.command_key (id, private_key, public_key) VALUES (1, '\\x01aa', '\\x${publicKey}')`;
    try {
      await allowed(api, insert("07".repeat(32)));
      await allowed(api, "SELECT private_key, public_key FROM command_key");
      for (const set of [
        "private_key = '\\x01bb'",
        "public_key = '\\x00'",
        "created_at = now()",
        "id = 1",
      ]) {
        await refused(api, `UPDATE command_key SET ${set}`);
      }
      await refused(api, "DELETE FROM command_key");
      await refused(api, "TRUNCATE command_key");
      // One row, and a public key of 32 bytes, for the owner too.
      const owner = as("cg_api_owner", "api");
      await refusedWith(owner, insert("07".repeat(32)), "23505");
      await refusedWith(
        owner,
        `INSERT INTO command_key (id, private_key, public_key) VALUES (2, '\\x01', '\\x${"07".repeat(32)}')`,
        "23514",
      );
      await as("postgres").query("DELETE FROM api.command_key");
      await refusedWith(owner, insert("07".repeat(31)), "23514");
    } finally {
      await as("postgres").query("DELETE FROM api.command_key");
    }
    for (const role of ["cg_ingest", "cg_ingest_owner"] as const) {
      const pool = as(role, "ingest");
      await refused(pool, "SELECT 1 FROM api.command_key");
      await refused(pool, "SELECT public_key FROM api.command_key");
      await refused(pool, insert("07".repeat(32)));
      await refused(pool, "UPDATE api.command_key SET public_key = '\\x00'");
      await refused(pool, "DELETE FROM api.command_key");
    }
    const rights = await as("postgres").query<{ g: string; p: string }>(
      `SELECT grantee AS g, privilege_type AS p FROM information_schema.table_privileges
        WHERE table_schema = 'api' AND table_name = 'command_key' AND grantee <> 'cg_api_owner'
        ORDER BY 1, 2`,
    );
    expect(rights.rows).toEqual([
      { g: "cg_api", p: "INSERT" },
      { g: "cg_api", p: "SELECT" },
    ]);
  });

  /** The columns of `agents` that ingest alone writes of a silence (migration 0016). */
  const SILENCE_COLUMNS = [
    "host_kind",
    "leaving",
    "last_silence_since",
    "last_silence_until",
    "last_silence_leaving",
    "last_silence_ended",
    "last_silence_taken",
    "summary_silent_since",
    "summary_announced_since",
    "summary_unheard_since",
  ];

  /** An agent of its own, written as the superuser. */
  async function seedOrderAgent(): Promise<string> {
    const agentId = globalThis.crypto.randomUUID();
    await as("postgres").query(
      `INSERT INTO ingest.agents (agent_id, org_id, pubkey, cert_pem, expires_at)
       VALUES ($1, 'deploy-004', '\\x00', 'c', now() + interval '1 day')`,
      [agentId],
    );
    return agentId;
  }

  /** The insert of an `isolate` as the api writes it, issued now; `extra` adds columns to it. */
  function orderInsert(agentId: string, commandId: string, extra: Record<string, string> = {}) {
    const iso = (expression: string) =>
      `to_char((${expression}) AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')`;
    const issued = "date_trunc('milliseconds', now())";
    const expires = `${issued} + interval '15 minutes'`;
    const columns: Record<string, string> = {
      command_id: `'${commandId}'`,
      org_id: "'deploy-004'",
      agent_id: `'${agentId}'`,
      sequence: "1",
      action: "'isolate'",
      event_id: "NULL",
      command: `jsonb_build_object('command_id', '${commandId}', 'org_id', 'deploy-004', 'agent_id',
                 '${agentId}', 'sequence', 1, 'action', 'isolate', 'issued_at', ${iso(issued)},
                 'expires_at', ${iso(expires)})`,
      reason: "'r'",
      ordered_by: "gen_random_uuid()",
      issued_at: issued,
      expires_at: expires,
      ...extra,
    };
    return `INSERT INTO ingest.response_orders (${Object.keys(columns).join(", ")})
            VALUES (${Object.values(columns).join(", ")})`;
  }

  test("cg_api: on response_orders, INSERT of an order's columns and SELECT; no report, no other write", async () => {
    const api = as("cg_api", "api");
    const agentId = await seedOrderAgent();
    const id = globalThis.crypto.randomUUID();
    for (const [column, value] of [
      ["created_at", "now()"],
      ["created_by_role", "'x'"],
      ["first_sent_at", "now()"],
      ["outcome", "'done'"],
      ["outcome_detail", "'no_address'"],
      ["outcome_step", "'time'"],
      ["outcome_at", "now()"],
      ["recorded_at", "now()"],
    ] as const) {
      await refused(api, orderInsert(agentId, id, { [column]: value }));
    }
    await allowed(api, orderInsert(agentId, id));
    const row = await as("postgres").query<{ created_by_role: string; recent: boolean }>(
      `SELECT created_by_role, created_at > now() - interval '1 minute' AS recent
         FROM ingest.response_orders WHERE command_id = $1`,
      [id],
    );
    expect(row.rows).toEqual([{ created_by_role: "cg_api", recent: true }]);
    await allowed(api, "SELECT * FROM ingest.response_orders");
    for (const set of [
      "first_sent_at = now()",
      "outcome = 'done', outcome_at = now()",
      "recorded_at = now()",
      "command = '{}'",
      "expires_at = now()",
      "reason = 'x'",
    ]) {
      await refused(api, `UPDATE ingest.response_orders SET ${set}`);
    }
    await refused(api, "DELETE FROM ingest.response_orders");
    await refused(api, "TRUNCATE ingest.response_orders");
  });

  test("cg_ingest: on response_orders, SELECT and UPDATE of the first send and one report; no INSERT, no other write", async () => {
    const ingest = as("cg_ingest", "ingest");
    const agentId = await seedOrderAgent();
    const id = globalThis.crypto.randomUUID();
    await refused(ingest, orderInsert(agentId, id));
    await as("postgres").query(orderInsert(agentId, id));
    const where = `WHERE command_id = '${id}'`;
    await allowed(ingest, "SELECT * FROM response_orders");
    for (const set of [
      "command = '{}'",
      "sequence = 2",
      "action = 'release'",
      "event_id = gen_random_uuid()",
      "org_id = 'x'",
      "agent_id = gen_random_uuid()",
      "reason = 'x'",
      "ordered_by = gen_random_uuid()",
      "issued_at = now()",
      "expires_at = now()",
      "created_at = now()",
      "created_by_role = 'x'",
      "recorded_at = now()",
    ]) {
      await refused(ingest, `UPDATE response_orders SET ${set}`);
    }
    await allowed(ingest, `UPDATE response_orders SET first_sent_at = now() ${where}`);
    await allowed(
      ingest,
      `UPDATE response_orders SET outcome = 'failed', outcome_detail = 'no_address',
              outcome_step = NULL, outcome_at = now() ${where}`,
    );
    await refusedWith(
      ingest,
      `UPDATE response_orders SET outcome = 'done', outcome_detail = NULL ${where}`,
      "P0001",
    );
    await refused(ingest, "DELETE FROM response_orders");
    await refused(ingest, "TRUNCATE response_orders");
  });

  test("cg_ingest: on agents, UPDATE of the response channel's six columns, none at the insert", async () => {
    const ingest = as("cg_ingest", "ingest");
    const agentId = await seedOrderAgent();
    await allowed(
      ingest,
      `UPDATE agents SET command_key_id = 'sha256:x', command_sequence = 3, isolation = 'isolated',
              isolation_since = now(), command_state_at = now(), command_signature_refused_at = now()
        WHERE agent_id = '${agentId}'`,
    );
    await refused(
      ingest,
      `INSERT INTO agents (agent_id, org_id, pubkey, cert_pem, enrolled_at, expires_at, isolation)
       VALUES (gen_random_uuid(), 'default', '\\x00', 'c', now(), now() + interval '1 day', 'none')`,
    );
  });

  // SPEC-036 deploy_ac_004's rows (ADR-0022's second Amendment 2026-12-25): the api marks a computer
  // as always on and reads the four columns that list names, and the silences; ingest writes its own
  // columns, never the mark, the silences and the summaries, and deletes nothing.
  test("cg_api: on agents, UPDATE of the always-on mark alone of the silences' columns, SELECT of four of them", async () => {
    const api = as("cg_api", "api");
    const agentId = await seedOrderAgent();
    await allowed(
      api,
      "SELECT always_on, host_kind, leaving, last_silence_ended FROM ingest.agents",
    );
    for (const column of [
      "last_silence_since",
      "last_silence_until",
      "last_silence_leaving",
      "last_silence_taken",
      "summary_silent_since",
      "summary_announced_since",
      "summary_unheard_since",
    ]) {
      await refused(api, `SELECT ${column} FROM ingest.agents`);
    }
    for (const value of ["true", "false", "NULL"]) {
      await allowed(
        api,
        `UPDATE ingest.agents SET always_on = ${value} WHERE agent_id = '${agentId}'`,
      );
    }
    for (const column of SILENCE_COLUMNS) {
      await refused(api, `UPDATE ingest.agents SET ${column} = NULL`);
    }
  });

  test("cg_ingest: on agents, UPDATE of its own columns of the silences, and never the always-on mark", async () => {
    const ingest = as("cg_ingest", "ingest");
    const agentId = await seedOrderAgent();
    await allowed(
      ingest,
      `UPDATE agents SET ${SILENCE_COLUMNS.map((c) => `${c} = NULL`).join(", ")}
        WHERE agent_id = '${agentId}'`,
    );
    await refused(ingest, "UPDATE agents SET always_on = false");
    await refused(
      ingest,
      `INSERT INTO agents (agent_id, org_id, pubkey, cert_pem, enrolled_at, expires_at, always_on)
       VALUES (gen_random_uuid(), 'default', '\\x00', 'c', now(), now() + interval '1 day', true)`,
    );
  });

  // SPEC-042 §Data contracts §1 and §7: what an agent enrolled as is written at its enrollment alone,
  // and the api reads it for the agents' pages.
  test("agents.enrolled_platform: cg_ingest's INSERT and SELECT, cg_api's SELECT, nobody's UPDATE, and the AI does not read it", async () => {
    const ingest = as("cg_ingest", "ingest");
    const api = as("cg_api", "api");
    const agentId = globalThis.crypto.randomUUID();
    await allowed(
      ingest,
      `INSERT INTO agents (agent_id, org_id, pubkey, cert_pem, enrolled_at, expires_at, enrolled_platform)
       VALUES ('${agentId}', 'deploy-004', '\\x00', 'c', now(), now() + interval '1 day', 'linux')`,
    );
    await allowed(ingest, "SELECT enrolled_platform FROM agents");
    await refused(ingest, "UPDATE agents SET enrolled_platform = 'windows'");
    await refused(api, "UPDATE ingest.agents SET enrolled_platform = 'windows'");
    await refused(
      api,
      `INSERT INTO ingest.agents (agent_id, org_id, pubkey, cert_pem, expires_at, enrolled_platform)
       VALUES (gen_random_uuid(), 'deploy-004', '\\x00', 'c', now(), 'linux')`,
    );
    await allowed(api, "SELECT enrolled_platform FROM ingest.agents");
    await refused(as("cg_ai", "ai"), "SELECT enrolled_platform FROM ingest.agents");
  });

  // SPEC-039 §Operational §9: ingest's record of the AI's notices it sent.
  test("ai_notice_sends: cg_ingest's SELECT, INSERT and UPDATE of what became of a notice; nobody else's, and no DELETE", async () => {
    const ingest = as("cg_ingest", "ingest");
    await allowed(ingest, "INSERT INTO ai_notice_sends (notice_id) VALUES (4004)");
    try {
      await allowed(ingest, "UPDATE ai_notice_sends SET last_error = 'X' WHERE notice_id = 4004");
      await allowed(ingest, "UPDATE ai_notice_sends SET sent_at = now() WHERE notice_id = 4004");
      await allowed(ingest, "SELECT * FROM ai_notice_sends");
      await refused(ingest, "UPDATE ai_notice_sends SET first_tried_at = now()");
      await refused(ingest, "UPDATE ai_notice_sends SET notice_id = 1");
      await refused(ingest, "DELETE FROM ai_notice_sends");
      for (const other of [as("cg_api", "api"), as("cg_ai", "ai")]) {
        await refused(other, "SELECT 1 FROM ingest.ai_notice_sends");
        await refused(other, "INSERT INTO ingest.ai_notice_sends (notice_id) VALUES (1)");
      }
    } finally {
      await as("postgres").query("DELETE FROM ingest.ai_notice_sends WHERE notice_id = 4004");
    }
  });

  test("agent_silences: cg_api's SELECT, cg_ingest's SELECT, INSERT and UPDATE of what it learns later; silence_summaries: cg_ingest's alone; no DELETE", async () => {
    const api = as("cg_api", "api");
    const ingest = as("cg_ingest", "ingest");
    const agentId = await seedOrderAgent();
    const silence = (schema: string) =>
      `INSERT INTO ${schema}agent_silences (agent_id, silent_since, org_id)
       VALUES ('${agentId}', now() - interval '20 minutes', 'deploy-004')`;
    const summary = (schema: string) =>
      `INSERT INTO ${schema}silence_summaries (org_id, day) VALUES ('deploy-004', '2026-12-26')`;
    await refused(api, silence("ingest."));
    await refused(api, summary("ingest."));
    await allowed(ingest, silence(""));
    await allowed(ingest, summary(""));
    await allowed(
      ingest,
      "UPDATE agent_silences SET resumed_at = now(), ended = 'unknown' WHERE org_id = 'deploy-004'",
    );
    await allowed(
      ingest,
      "UPDATE silence_summaries SET outcome = 'sent', outcome_at = now() WHERE org_id = 'deploy-004'",
    );
    await refused(ingest, "UPDATE agent_silences SET silent_since = now()");
    await refused(ingest, "UPDATE agent_silences SET org_id = 'other'");
    await refused(ingest, "UPDATE silence_summaries SET claimed_at = now()");
    await allowed(ingest, "SELECT * FROM agent_silences, silence_summaries");
    await allowed(api, "SELECT * FROM ingest.agent_silences");
    await refused(api, "SELECT 1 FROM ingest.silence_summaries");
    await refused(api, "UPDATE ingest.agent_silences SET ended = 'unknown'");
    await refused(api, "UPDATE ingest.silence_summaries SET outcome = 'sent'");
    for (const table of ["agent_silences", "silence_summaries"]) {
      for (const [pool, name] of [
        [api, `ingest.${table}`],
        [ingest, table],
      ] as const) {
        await refused(pool, `DELETE FROM ${name}`);
        await refused(pool, `TRUNCATE ${name}`);
      }
    }
  });

  test("the silences' two functions: owned by cg_ingest_owner, executed by cg_ingest and by no other role", async () => {
    const functions = await as("postgres").query<{ proname: string; owner: string; who: string[] }>(
      `SELECT p.proname, pg_get_userbyid(p.proowner) AS owner,
              ARRAY(SELECT r.rolname::text FROM pg_roles r
                     WHERE has_function_privilege(r.oid, p.oid, 'EXECUTE') AND NOT r.rolsuper
                       AND r.rolname LIKE 'cg!_%' ESCAPE '!' ORDER BY 1) AS who
         FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'ingest' AND p.prosecdef AND p.proname LIKE 'agent!_silences!_%' ESCAPE '!'
        ORDER BY 1`,
    );
    expect(functions.rows).toEqual(
      ["agent_silences_expire", "agent_silences_resolve"].map((proname) => ({
        proname,
        owner: "cg_ingest_owner",
        who: ["cg_ingest", "cg_ingest_owner"],
      })),
    );
    // Closed to PUBLIC, not only to these roles.
    const open = await as("postgres").query(
      `SELECT 1 FROM pg_proc p, aclexplode(p.proacl) a
        WHERE p.proname LIKE 'agent!_silences!_%' ESCAPE '!' AND a.grantee = 0`,
    );
    expect(open.rows).toEqual([]);
    const { agentId, alertId, incidentId } = await seedIngestRows();
    const calls = (schema: string) => [
      `SELECT ${schema}agent_silences_resolve('${incidentId}')`,
      `SELECT ${schema}agent_silences_expire()`,
    ];
    try {
      for (const call of calls("ingest.")) await refused(as("cg_api", "api"), call);
      for (const call of calls("")) await allowed(as("cg_ingest", "ingest"), call);
      // Another incident is not its to close, whoever asks.
      const row = await as("postgres").query(
        "SELECT status FROM ingest.incidents WHERE incident_id = $1",
        [incidentId],
      );
      expect(row.rows).toEqual([{ status: "open" }]);
    } finally {
      const owner = as("postgres");
      await owner.query("DELETE FROM ingest.incidents WHERE incident_id = $1", [incidentId]);
      await owner.query("DELETE FROM ingest.alerts WHERE alert_id = $1", [alertId]);
      await owner.query("DELETE FROM ingest.agents WHERE agent_id = $1", [agentId]);
    }
  });

  // SPEC-026 deploy_ac_004's rows: `SELECT` on audit_log, for the audit view, besides its INSERT.
  test("cg_api: INSERT into audit_log and forensic_key; neither UPDATE nor DELETE; SELECT on audit_log", async () => {
    const api = as("cg_api", "api");
    await allowed(api, "INSERT INTO audit_log (action, outcome) VALUES ('deploy.004', 'ok')");
    await allowed(
      api,
      "INSERT INTO forensic_key (id, private_key, public_key) VALUES (1, '\\x00', '\\x00')",
    );
    // Constants, so that the UPDATE needs its own right and not SELECT's too.
    await refused(api, "UPDATE audit_log SET action = 'x'");
    await refused(api, "UPDATE forensic_key SET created_at = now()");
    for (const t of ["audit_log", "forensic_key"]) await refused(api, `DELETE FROM ${t}`);
    await allowed(api, "SELECT id, occurred_at, user_id, action, detail FROM audit_log");
    await as("postgres").query("DELETE FROM api.forensic_key; DELETE FROM api.audit_log");
  });

  // SPEC-026 deploy_ac_004's rows: on invitations, SELECT, the INSERT of the columns the api
  // writes and the UPDATE of the secret and the end; no DELETE, and issued_at the database's.
  test("cg_api: on invitations, SELECT, INSERT and UPDATE of its columns, and no DELETE", async () => {
    const api = as("cg_api", "api");
    const userId = "01934abc-def0-7000-89ab-0000000a0d14";
    const invitationId = "01934abc-def0-7000-89ab-0000000a0d15";
    await as("postgres").query(
      `INSERT INTO api.users (user_id, org_id, email, password_hash, totp_secret, totp_enrolled, role)
       VALUES ($1, 'default', 'invited@deploy004.test', NULL, NULL, false, 'viewer')`,
      [userId],
    );
    try {
      await allowed(
        api,
        `INSERT INTO invitations (invitation_id, user_id, org_id, purpose, token_sha256, expires_at)
         VALUES ('${invitationId}', '${userId}', 'default', 'invite', '\\x01', now() + interval '72 hours')`,
      );
      await allowed(api, "SELECT invitation_id, issued_at, pending_totp_secret FROM invitations");
      await allowed(
        api,
        `UPDATE invitations SET pending_totp_secret = '\\x02' WHERE invitation_id = '${invitationId}'`,
      );
      await allowed(
        api,
        `UPDATE invitations SET withdrawn_at = now(), pending_totp_secret = NULL WHERE invitation_id = '${invitationId}'`,
      );
      await allowed(
        api,
        `UPDATE invitations SET completed_at = NULL WHERE invitation_id = '${invitationId}'`,
      );
      await refused(
        api,
        `INSERT INTO invitations (invitation_id, user_id, org_id, purpose, token_sha256, issued_at, expires_at)
         VALUES (gen_random_uuid(), '${userId}', 'default', 'invite', '\\x03', now(), now() + interval '1 hour')`,
      );
      for (const set of [
        "token_sha256 = '\\x04'",
        "expires_at = now()",
        "issued_at = now()",
        "user_id = user_id",
        "purpose = 'reset'",
      ]) {
        await refused(api, `UPDATE invitations SET ${set}`);
      }
      await refused(api, "DELETE FROM invitations");
    } finally {
      await as("postgres").query("DELETE FROM api.invitations");
      await as("postgres").query("DELETE FROM api.users WHERE user_id = $1", [userId]);
    }
  });

  // The api's latest migrations run again over their own schema, cg_api present, change none of
  // its rights.
  test("0008_dashboard to 0010_command_key run again as cg_api_owner leave cg_api's rights as they were", async () => {
    const rights = async () =>
      (
        await as("postgres").query<{ t: string; c: string | null; p: string }>(
          `SELECT table_name AS t, NULL AS c, privilege_type AS p FROM information_schema.table_privileges
            WHERE grantee = 'cg_api' AND table_schema = 'api'
           UNION ALL
           SELECT table_name, column_name, privilege_type FROM information_schema.column_privileges
            WHERE grantee = 'cg_api' AND table_schema = 'api'
           ORDER BY 1, 2, 3`,
        )
      ).rows;
    const before = await rights();
    expect(before).toContainEqual({ t: "invitations", c: "withdrawn_at", p: "UPDATE" });
    expect(before).toContainEqual({ t: "forensic_key", c: "private_key", p: "UPDATE" });
    expect(before).toContainEqual({ t: "command_key", c: null, p: "INSERT" });
    // The ledger's last rows, so that the run has them pending in their order.
    const removed = await as("postgres").query(
      "DELETE FROM api.api_kysely_migration WHERE name IN ('0008_dashboard', '0009_sealed_forensic_key', '0010_command_key')",
    );
    expect(removed.rowCount).toBe(3);
    await runMigrations({ API_PG_URL: url("cg_api_owner", "api") });
    expect(await rights()).toEqual(before);
  });

  // Ingest's latest migrations run again over its own schema, the roles present, change none of
  // the runtime roles' rights on ingest's tables (SPEC-031 §Data contracts §1, SPEC-037 §Data
  // contracts §4, SPEC-036 Amendment 2026-12-25 §3, SPEC-042 §Data contracts §1 and §7), its
  // functions' included, nor its indexes (SPEC-033 §Data contracts §2).
  test("0013_detection_controls to 0020_enrolled_platform_read run again as cg_ingest_owner leave the runtime roles' rights and the indexes as they were", async () => {
    const rights = async () =>
      (
        await as("postgres").query<{ g: string; t: string; c: string | null; p: string }>(
          `SELECT grantee AS g, table_name AS t, NULL AS c, privilege_type AS p
             FROM information_schema.table_privileges
            WHERE grantee IN ('cg_ai', 'cg_api', 'cg_ingest', 'cg_incident_reader')
              AND table_schema = 'ingest'
           UNION ALL
           SELECT grantee, table_name, column_name, privilege_type
             FROM information_schema.column_privileges
            WHERE grantee IN ('cg_ai', 'cg_api', 'cg_ingest', 'cg_incident_reader')
              AND table_schema = 'ingest'
           UNION ALL
           SELECT grantee, routine_name, NULL, privilege_type
             FROM information_schema.routine_privileges
            WHERE grantee IN ('PUBLIC', 'cg_api', 'cg_ingest', 'cg_incident_reader')
              AND routine_schema = 'ingest' AND routine_name LIKE 'agent!_silences!_%' ESCAPE '!'
           ORDER BY 1, 2, 3, 4`,
        )
      ).rows;
    const before = await rights();
    expect(before).toContainEqual({
      g: "cg_api",
      t: "alert_suppressions",
      c: "revoked_at",
      p: "UPDATE",
    });
    expect(before).toContainEqual({ g: "cg_ingest", t: "detection_rules", c: null, p: "INSERT" });
    expect(before.filter((r) => r.g === "cg_ai")).toEqual(
      ["agent_id", "hostname"].map((c) => ({ g: "cg_ai", t: "agents", c, p: "SELECT" })),
    );
    // SPEC-037's, whole: the table's grants and the columns', for the three roles.
    const orders = before.filter((r) => r.t === "response_orders" && r.p !== "SELECT");
    expect(orders).toEqual([
      ...[
        "action",
        "agent_id",
        "command",
        "command_id",
        "event_id",
        "expires_at",
        "issued_at",
        "ordered_by",
        "org_id",
        "reason",
        "sequence",
      ].map((c) => ({ g: "cg_api", t: "response_orders", c, p: "INSERT" })),
      ...["first_sent_at", "outcome", "outcome_at", "outcome_detail", "outcome_step"].map((c) => ({
        g: "cg_ingest",
        t: "response_orders",
        c,
        p: "UPDATE",
      })),
    ]);
    expect(before.filter((r) => r.t === "response_orders" && r.c === null)).toEqual([
      { g: "cg_incident_reader", t: "response_orders", c: null, p: "SELECT" },
      { g: "cg_ingest", t: "response_orders", c: null, p: "SELECT" },
    ]);
    // SPEC-036's, whole: the two tables', the two functions', and the mark, the api's alone.
    expect(
      before.filter((r) => r.c === null && /^(agent_silences|silence_summaries)/.test(r.t)),
    ).toEqual([
      { g: "cg_incident_reader", t: "agent_silences", c: null, p: "SELECT" },
      ...["INSERT", "SELECT"].map((p) => ({
        g: "cg_ingest",
        t: "agent_silences",
        c: null,
        p,
      })),
      { g: "cg_ingest", t: "agent_silences_expire", c: null, p: "EXECUTE" },
      { g: "cg_ingest", t: "agent_silences_resolve", c: null, p: "EXECUTE" },
      ...["INSERT", "SELECT"].map((p) => ({
        g: "cg_ingest",
        t: "silence_summaries",
        c: null,
        p,
      })),
    ]);
    expect(
      before
        .filter(
          (r) =>
            r.c !== null && r.p === "UPDATE" && /^(agent_silences|silence_summaries)$/.test(r.t),
        )
        .map((r) => `${r.g} ${r.p} ${r.t}.${r.c}`),
    ).toEqual([
      ...["after_alert", "alert_id", "ended", "incident_id", "resumed_at"].map(
        (c) => `cg_ingest UPDATE agent_silences.${c}`,
      ),
      "cg_ingest UPDATE silence_summaries.outcome",
      "cg_ingest UPDATE silence_summaries.outcome_at",
    ]);
    expect(before.filter((r) => r.c === "always_on" && r.p === "UPDATE")).toEqual([
      { g: "cg_api", t: "agents", c: "always_on", p: "UPDATE" },
    ]);
    // SPEC-039 §Operational §9's: ingest's alone, which never moves when the tries began.
    expect(
      before
        .filter((r) => r.t === "ai_notice_sends" && (r.c === null || r.p === "UPDATE"))
        .map((r) => `${r.g} ${r.p} ${r.c ?? "table"}`),
    ).toEqual([
      "cg_ingest UPDATE given_up_at",
      "cg_ingest UPDATE last_error",
      "cg_ingest UPDATE last_tried_at",
      "cg_ingest UPDATE sent_at",
      "cg_ingest INSERT table",
      "cg_ingest SELECT table",
    ]);
    // SPEC-042's two rights: ingest's, at the enrollment, and the api's, which reads it.
    expect(before.filter((r) => r.c === "enrolled_platform").map((r) => `${r.g} ${r.p}`)).toEqual([
      "cg_api SELECT",
      "cg_ingest INSERT",
      "cg_ingest SELECT",
    ]);
    const indexes = async () =>
      (
        await as("postgres").query<{ indexname: string; indexdef: string }>(
          "SELECT indexname, indexdef FROM pg_indexes WHERE schemaname = 'ingest' ORDER BY 1",
        )
      ).rows;
    const indexesBefore = await indexes();
    expect(indexesBefore.map((i) => i.indexname)).toEqual(
      expect.arrayContaining([
        "agent_silences_incident",
        "agent_silences_open",
        "alerts_agent_event",
        "alerts_org_created",
        "incidents_org_created",
        "playbook_executions_org_started",
        "response_orders_org_created",
        "response_orders_pending",
      ]),
    );
    // The ledger's last rows, so that the run has them pending in their order.
    const removed = await as("postgres").query(
      "DELETE FROM ingest.kysely_migration WHERE name IN ('0013_detection_controls', '0014_overview_indexes', '0015_response_channel', '0016_agent_silences', '0017_ai_reader_rights', '0018_ai_notice_sends', '0019_agent_platform', '0020_enrolled_platform_read')",
    );
    expect(removed.rowCount).toBe(8);
    const ingest = (await import(pathToFileURL(INGEST_MIGRATE).href)) as {
      runPgMigrations(config: { INGEST_PG_URL: string }): Promise<boolean>;
    };
    expect(await ingest.runPgMigrations({ INGEST_PG_URL: url("cg_ingest_owner", "ingest") })).toBe(
      true,
    );
    expect(await rights()).toEqual(before);
    expect(await indexes()).toEqual(indexesBefore);
  });

  test("each runtime role: no temporary table, and its migration ledger neither read nor written", async () => {
    await refused(as("cg_ingest", "ingest"), "CREATE TEMPORARY TABLE deploy_004_tmp (x int)");
    await refused(as("cg_api", "api"), "CREATE TEMPORARY TABLE deploy_004_tmp (x int)");
    await refused(as("cg_ai", "ai"), "CREATE TEMPORARY TABLE deploy_004_tmp (x int)");
    const ledgers: [(typeof RUNTIME)[number], string, string][] = [
      ["cg_ingest", "ingest", "kysely_migration"],
      ["cg_ingest", "ingest", "kysely_migration_lock"],
      ["cg_api", "api", "api_kysely_migration"],
      ["cg_api", "api", "api_kysely_migration_lock"],
      ["cg_ai", "ai", "ai_kysely_migration"],
      ["cg_ai", "ai", "ai_kysely_migration_lock"],
    ];
    for (const [role, schema, t] of ledgers) {
      const pool = as(role, schema as Schema);
      await refused(pool, `SELECT 1 FROM ${schema}.${t}`);
      await refused(pool, `INSERT INTO ${schema}.${t} DEFAULT VALUES`);
      // Kysely's ledger: the migrations' names, and the lock row's flag.
      const column = t.endsWith("_lock") ? "is_locked = 0" : "name = 'x'";
      await refused(pool, `UPDATE ${schema}.${t} SET ${column}`);
      await refused(pool, `DELETE FROM ${schema}.${t}`);
    }
  });
});

// SPEC-039 §Data contracts §3: every right of the AI's roles, and of the others in its schema.
describe("triage_ac_004 — the schema ai", () => {
  const TABLES = [
    "acts",
    "copies",
    "copy_requests",
    "cursors",
    "daily_checks",
    "event_marks",
    "functions",
    "installation",
    "maps",
    "notices",
    "prices",
    "switches",
    "texts",
    "usage",
  ];
  /** What the reader writes. The rest are the api's rows, and the one-shot's. */
  const WRITTEN = TABLES.filter(
    (t) => !["switches", "prices", "copy_requests", "installation"].includes(t),
  );
  /** The tables cg_api reads whole. */
  const API_READS = TABLES.filter((t) => !["acts", "cursors", "maps", "texts"].includes(t));
  const API_INSERTS = ["copy_requests", "prices", "switches"];

  /** Each right as `grantee: PRIVILEGE object`, `column` in brackets: those of cg_ai anywhere in
   *  the database, and everybody's in the schema `ai` but its owner's. */
  async function rights(): Promise<string[]> {
    const r = await superuser().query<{ line: string }>(
      `WITH acl AS (
         SELECT relowner AS owner, n.nspname AS s, n.nspname || '.' || relname AS o, relacl AS a
           FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         UNION ALL
         SELECT relowner, n.nspname, n.nspname || '.' || relname || '(' || attname || ')', attacl
           FROM pg_attribute t JOIN pg_class c ON c.oid = t.attrelid
           JOIN pg_namespace n ON n.oid = c.relnamespace
         UNION ALL
         SELECT nspowner, nspname, 'schema ' || nspname, nspacl FROM pg_namespace
         UNION ALL
         SELECT datdba, '', 'database ' || datname, datacl FROM pg_database
         UNION ALL
         SELECT proowner, n.nspname, p.oid::regprocedure::text, coalesce(proacl, acldefault('f', proowner))
           FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
         UNION ALL
         SELECT defaclrole, coalesce(n.nspname, ''), 'default ' || defaclobjtype::text, defaclacl
           FROM pg_default_acl d LEFT JOIN pg_namespace n ON n.oid = d.defaclnamespace
       )
       SELECT coalesce(r.rolname, 'PUBLIC') || ': ' || g.privilege_type || ' ' || o
              || CASE WHEN g.is_grantable THEN ' (and grants it)' ELSE '' END AS line
         FROM acl, aclexplode(a) g LEFT JOIN pg_roles r ON r.oid = g.grantee
        WHERE g.grantee <> owner AND (s = 'ai' OR r.rolname = 'cg_ai')`,
    );
    return r.rows.map((row) => row.line).sort();
  }

  test("every right of SPEC-039 §Data contracts §3 is there, and no other", async () => {
    const columns = await superuser().query<{ attname: string }>(
      `SELECT attname FROM pg_attribute
        WHERE attrelid = 'ai.texts'::regclass AND attnum > 0 AND NOT attisdropped`,
    );
    const shown = columns.rows.map((c) => c.attname).filter((c) => !["text", "act"].includes(c));
    expect(shown).toHaveLength(columns.rows.length - 2);
    expect(await rights()).toEqual(
      [
        "cg_ai: CONNECT database cyberguard",
        "cg_ai: USAGE schema ai",
        "cg_ai: USAGE schema ingest",
        "cg_ai: SELECT ingest.agents(agent_id)",
        "cg_ai: SELECT ingest.agents(hostname)",
        ...TABLES.map((t) => `cg_ai: SELECT ai.${t}`),
        ...WRITTEN.flatMap((t) => [`cg_ai: INSERT ai.${t}`, `cg_ai: UPDATE ai.${t}`]),
        "cg_api: USAGE schema ai",
        ...API_READS.map((t) => `cg_api: SELECT ai.${t}`),
        ...shown.map((c) => `cg_api: SELECT ai.texts(${c})`),
        "cg_api: SELECT ai.cursors(org_id)",
        "cg_api: SELECT ai.cursors(ended_switch)",
        ...API_INSERTS.map((t) => `cg_api: INSERT ai.${t}`),
        "cg_ingest: USAGE schema ai",
        "cg_ingest: SELECT ai.notices",
        "cg_ingest: EXECUTE ai.delete_expired()",
      ].sort(),
    );
    // Nor by a role it is a member of, nor by one that holds it.
    const members = await superuser().query(
      `SELECT 1 FROM pg_auth_members
        WHERE roleid IN ('cg_ai'::regrole, 'cg_ai_owner'::regrole)
           OR member IN ('cg_ai'::regrole, 'cg_ai_owner'::regrole)`,
    );
    expect(members.rows).toEqual([]);
  });

  test("the tables are the ones of §2, and cg_ai_owner owns the schema and all in it", async () => {
    const tables = await superuser().query<{ tablename: string }>(
      `SELECT tablename FROM pg_tables
        WHERE schemaname = 'ai' AND tablename NOT LIKE '%kysely%' ORDER BY tablename`,
    );
    expect(tables.rows.map((t) => t.tablename)).toEqual(TABLES);
    const others = await superuser().query(
      `SELECT relname FROM pg_class WHERE relnamespace = 'ai'::regnamespace AND relowner <> 'cg_ai_owner'::regrole
       UNION ALL
       SELECT proname FROM pg_proc WHERE pronamespace = 'ai'::regnamespace AND proowner <> 'cg_ai_owner'::regrole
       UNION ALL
       SELECT nspname FROM pg_namespace WHERE nspname = 'ai' AND nspowner <> 'cg_ai_owner'::regrole`,
    );
    expect(others.rows).toEqual([]);
  });

  test("cg_ai: no write of a switch, a price, a request or the installation, no DELETE, and nothing of ingest's or the api's but an agent's id and host name", async () => {
    const ai = as("cg_ai", "ai");
    await refused(
      ai,
      `INSERT INTO switches (org_id, function, turned_on, user_id)
       VALUES ('default', 'triage', false, gen_random_uuid())`,
    );
    for (const t of ["switches", "prices", "copy_requests", "installation"]) {
      await allowed(ai, `SELECT 1 FROM ${t}`);
      await refused(ai, `INSERT INTO ${t} DEFAULT VALUES`);
    }
    await refused(ai, "UPDATE switches SET turned_on = true");
    await refused(ai, "UPDATE installation SET key_removed_at = NULL");
    for (const t of TABLES) await refused(ai, `DELETE FROM ${t}`);
    for (const t of TABLES) await refused(ai, `TRUNCATE ${t}`);
    await refused(ai, "SELECT delete_expired()");

    await allowed(ai, "SELECT agent_id, hostname FROM ingest.agents");
    await refused(ai, "SELECT org_id FROM ingest.agents");
    await refused(ai, "SELECT agent_id FROM ingest.agents WHERE org_id = 'default'");
    await refused(ai, "UPDATE ingest.agents SET hostname = 'x'");
    await refused(ai, "SELECT 1 FROM ingest.alerts");
    const others = await superuser().query<{ t: string }>(
      `SELECT format('%I.%I', schemaname, tablename) AS t FROM pg_tables
        WHERE schemaname = 'api' OR (schemaname = 'ingest' AND tablename <> 'agents')`,
    );
    expect(others.rows.length).toBeGreaterThan(20);
    for (const { t } of others.rows) await refused(ai, `SELECT 1 FROM ${t}`);
  });

  test("cg_api: no map, no text and no act's key; a switch, a price and a request written once; no UPDATE and no DELETE", async () => {
    const api = as("cg_api", "ai");
    for (const t of ["maps", "acts"]) await refused(api, `SELECT 1 FROM ai.${t}`);
    // Of the cursors, the switch that a change has ended, and nothing of what was read.
    await allowed(api, "SELECT org_id, ended_switch FROM ai.cursors");
    for (const c of ["switch_id", "active", "arrived_at", "event_id", "updated_at", "*"]) {
      await refused(api, `SELECT ${c} FROM ai.cursors`);
    }
    for (const c of ["text", "act", "*"]) await refused(api, `SELECT ${c} FROM ai.texts`);
    await refused(api, "SELECT text_id FROM ai.texts WHERE text LIKE '%x%'");
    await allowed(api, "SELECT text_id, state, reason, rating, kept_until FROM ai.texts");
    for (const t of TABLES) {
      await refused(api, `DELETE FROM ai.${t}`);
      const column = await superuser().query<{ attname: string }>(
        `SELECT attname FROM pg_attribute
          WHERE attrelid = 'ai.${t}'::regclass AND attnum > 0 AND attidentity = '' LIMIT 1`,
      );
      await refused(api, `UPDATE ai.${t} SET ${column.rows[0]?.attname} = NULL`);
      if (!API_INSERTS.includes(t)) await refused(api, `INSERT INTO ai.${t} DEFAULT VALUES`);
    }
    await refused(api, "SELECT ai.delete_expired()");
    try {
      await allowed(
        api,
        `INSERT INTO ai.switches (org_id, function, turned_on, user_id)
         VALUES ('triage-004', 'triage', false, gen_random_uuid())`,
      );
      await allowed(
        api,
        `INSERT INTO ai.prices (org_id, function, input_per_million, output_per_million, currency, user_id)
         VALUES ('triage-004', 'triage', 0.04, 0.04, 'USD', gen_random_uuid())`,
      );
      // It reads back the id the database gave the request.
      await allowed(
        api,
        `INSERT INTO ai.copy_requests (org_id, user_id, agent_id, event_id)
         VALUES ('triage-004', gen_random_uuid(), gen_random_uuid(), gen_random_uuid())
         RETURNING request_id`,
      );
    } finally {
      await superuser().query(
        `DELETE FROM ai.switches WHERE org_id = 'triage-004';
         DELETE FROM ai.prices WHERE org_id = 'triage-004';
         DELETE FROM ai.copy_requests WHERE org_id = 'triage-004'`,
      );
    }
  });

  test("cg_ingest: delete_expired() runs; it reads the notices and no other table, and writes none", async () => {
    const ingest = as("cg_ingest", "ingest");
    await allowed(ingest, "SELECT * FROM ai.delete_expired()");
    await allowed(ingest, "SELECT 1 FROM ai.notices");
    for (const t of TABLES) {
      if (t !== "notices") await refused(ingest, `SELECT 1 FROM ai.${t}`);
      await refused(ingest, `INSERT INTO ai.${t} DEFAULT VALUES`);
      await refused(ingest, `DELETE FROM ai.${t}`);
    }
    await refused(ingest, "UPDATE ai.notices SET withdrawn_at = now()");
  });

  test("the one-shot as cg_ai is refused", async () => {
    await expect(migrateAi("cg_ai")).rejects.toThrow(/42501/);
  });

  // SPEC-039 §Operational §12: backup.sh dumps the whole database, and restore.sh restores it over
  // the roles and the schemas of a new stack's initialisation.
  test("a dump of the database takes the schema ai with it, and its restore has every right and row", async () => {
    await superuser().query(
      `INSERT INTO ai.copy_requests (org_id, user_id, agent_id, event_id)
       VALUES ('triage-004-dump', gen_random_uuid(), gen_random_uuid(), gen_random_uuid())`,
    );
    const inside = async (c: StartedTestContainer, ...command: string[]) => {
      const r = await c.exec(command);
      expect(r.exitCode, r.output).toBe(0);
      return r.stdout.trim();
    };
    const psql = (c: StartedTestContainer, sql: string) =>
      inside(c, "psql", "-U", "postgres", "-d", "cyberguard", "-Atc", sql);
    // Whole numbers of what the schema holds, and each right in it, as the catalog writes it.
    const held = `SELECT c.relname, c.relkind, c.relowner::regrole, c.relacl FROM pg_class c
                   WHERE relnamespace = 'ai'::regnamespace
                  UNION ALL SELECT proname, 'f', proowner::regrole, proacl FROM pg_proc WHERE pronamespace = 'ai'::regnamespace
                  UNION ALL SELECT nspname, 's', nspowner::regrole, nspacl FROM pg_namespace WHERE nspname = 'ai'
                  ORDER BY 1, 2`;
    const requests = "SELECT count(*) FROM ai.copy_requests WHERE org_id = 'triage-004-dump'";
    await inside(
      container,
      ...["pg_dump", "-U", "postgres", "-d", "cyberguard", "--format=custom", "-f", "/tmp/dump"],
    );
    const dump = Buffer.from(await inside(container, "base64", "-w", "0", "/tmp/dump"), "base64");
    // Copied before its start: a copy into a running container hangs on some Docker hosts.
    const restored = await startBundlePostgres([{ content: dump, target: "/dump/cyberguard" }]);
    try {
      await inside(
        restored,
        ...["pg_restore", "-U", "postgres", "-d", "cyberguard"],
        ...["--clean", "--if-exists", "--exit-on-error", "/dump/cyberguard"],
      );
      expect(await psql(restored, requests)).toBe("1");
      expect(await psql(restored, held)).toBe(await psql(container, held));
      expect(
        await psql(
          restored,
          "SELECT has_column_privilege('cg_ai', 'ingest.agents', 'hostname', 'SELECT')",
        ),
      ).toBe("t");
    } finally {
      await restored.stop();
      await superuser().query("DELETE FROM ai.copy_requests WHERE org_id = 'triage-004-dump'");
    }
  }, 180_000);

  // An installation from before the AI, whose ingest migrations ran without the role: the runbook
  // gives the two rights by hand. That these are the runbook's is `upgrade.test.mjs`'s to say.
  test("the two grants the runbook gives by hand are ingest's migration's", async () => {
    const before = await rights();
    await superuser().query(
      `REVOKE SELECT (agent_id, hostname) ON ingest.agents FROM cg_ai;
       REVOKE USAGE ON SCHEMA ingest FROM cg_ai`,
    );
    expect(await rights()).toHaveLength(before.length - 3);
    await superuser().query("GRANT USAGE ON SCHEMA ingest TO cg_ai");
    await superuser().query("GRANT SELECT (agent_id, hostname) ON ingest.agents TO cg_ai");
    expect(await rights()).toEqual(before);
  });
});

describe("deploy_ac_005 — Postgres logging", () => {
  test("a statement logged at log_statement = all is logged without its parameters", async () => {
    const marker = `deploy-005-marker-${globalThis.crypto.randomUUID()}`;
    const client = new pg.Client({ connectionString: url("postgres") });
    await client.connect();
    try {
      await client.query("SET log_statement = 'all'");
      await client.query("SELECT $1::text AS deploy_005", [marker]);
    } finally {
      await client.end();
    }
    const logs = await new Promise<string>((resolve, reject) => {
      container
        .logs()
        .then((stream) => {
          let text = "";
          stream.on("data", (d: Buffer | string) => {
            text += d.toString();
          });
          setTimeout(() => {
            stream.destroy();
            resolve(text);
          }, 1500);
        })
        .catch(reject);
    });
    expect(logs).toContain("SELECT $1::text AS deploy_005");
    expect(logs).not.toContain(marker);
  });
});

describe("the api's code runs as cg_api", () => {
  let app: FastifyInstance;
  let close: () => Promise<void>;
  let runtime: Config;
  /** The suite's own stores but this Postgres, as the superuser, for the fixtures. */
  let fixtures: Config;

  beforeAll(async () => {
    runtime = { ...suite, API_PG_URL: url("cg_api", "api"), API_RUN_MIGRATIONS: false };
    fixtures = { ...suite, API_PG_URL: url("postgres", "api") };
    // The two signing keys' first load: INSERT and SELECT on forensic_key and command_key.
    const services = await buildServices(runtime);
    app = buildApp(services);
    await app.ready();
    close = async () => {
      await app.close();
      await services.close();
    };
  });
  afterAll(async () => {
    await close?.();
  });

  test("the bootstrap command writes a user and its audit row", async () => {
    const created = await createUserFromCli(runtime, {
      email: "boot@deploy004.test",
      password: "Valid-passw0rd-004",
      role: "admin",
    });
    const rows = await as("postgres").query<{ n: string }>(
      "SELECT count(*) AS n FROM api.audit_log WHERE action = 'user.create' AND target_id = $1",
      [created.userId],
    );
    expect(Number(rows.rows[0]?.n)).toBe(1);
  });

  test("a sign-in reads the user, records it and opens a session", async () => {
    await insertUserDirect(fixtures, {
      email: "login@deploy004.test",
      role: "analyst",
      totpEnrolled: true,
    });
    const res = await app.inject({
      method: "POST",
      url: "/v1/auth/login",
      remoteAddress: "198.18.4.1",
      payload: {
        email: "login@deploy004.test",
        password: DEFAULT_PASSWORD,
        totp_code: currentTotp(),
      },
    });
    expect(res.statusCode, res.body).toBe(200);
  });

  test("the read routes and the forensic export read ingest's tables", async () => {
    const org = "deploy-004";
    const agentId = globalThis.crypto.randomUUID();
    const alertId = globalThis.crypto.randomUUID();
    const incidentId = globalThis.crypto.randomUUID();
    const eventId = globalThis.crypto.randomUUID();
    await ensureAgent(fixtures, agentId, org);
    await insertCgesEvent(suite, {
      agentId,
      eventId,
      orgId: org,
      time: "2026-10-23 09:00:00.000000000",
    });
    await insertAlertRow(fixtures, { alertId, agentId, orgId: org, sourceEvents: [eventId] });
    await insertIncidentRow(fixtures, { incidentId, agentId, orgId: org, alertIds: [alertId] });
    await seedSession(runtime, {
      token: "tok-deploy-004",
      userId: globalThis.crypto.randomUUID(),
      role: "analyst",
      orgId: org,
    });
    const cookies = { cgsess: "tok-deploy-004" };
    const list = await app.inject({ method: "GET", url: "/v1/incidents", cookies });
    expect(list.statusCode, list.body).toBe(200);
    const detail = await app.inject({ method: "GET", url: `/v1/incidents/${incidentId}`, cookies });
    expect(detail.statusCode, detail.body).toBe(200);
    const exported = await app.inject({
      method: "GET",
      url: `/v1/incidents/${incidentId}/forensic-export`,
      cookies,
    });
    expect(exported.statusCode, exported.body).toBe(200);
  });

  // SPEC-026 §Operational §6: the triage writes lock their row FOR UPDATE and the assignee FOR
  // SHARE, update the triage columns and append the audit row as cg_api; the history's read
  // reads it through cg_incident_reader.
  test("the triage routes change an incident and an alert, and read the history, as cg_api", async () => {
    const org = "deploy-004-triage";
    const agentId = globalThis.crypto.randomUUID();
    const alertId = globalThis.crypto.randomUUID();
    const incidentId = globalThis.crypto.randomUUID();
    await ensureAgent(fixtures, agentId, org);
    await insertAlertRow(fixtures, { alertId, agentId, orgId: org });
    await insertIncidentRow(fixtures, { incidentId, agentId, orgId: org, alertIds: [alertId] });
    const admin = await insertUserDirect(fixtures, {
      email: "triage@deploy004.test",
      role: "admin",
      orgId: org,
    });
    await seedSession(runtime, {
      token: "tok-deploy-004-triage",
      userId: admin,
      role: "admin",
      orgId: org,
    });
    const as = {
      cookies: { cgsess: "tok-deploy-004-triage" },
      headers: { "x-csrf-token": "csrf-tok-deploy-004-triage" },
    };
    const revision = async () =>
      (await app.inject({ method: "GET", url: `/v1/incidents/${incidentId}`, ...as })).json() as {
        revision: string;
        alerts: { revision: string }[];
      };
    const status = await app.inject({
      method: "POST",
      url: `/v1/incidents/${incidentId}/status`,
      payload: { status: "acknowledged", revision: (await revision()).revision },
      ...as,
    });
    expect(status.statusCode, status.body).toBe(200);
    const assigned = await app.inject({
      method: "POST",
      url: `/v1/incidents/${incidentId}/assignee`,
      payload: { user_id: admin, revision: (await revision()).revision },
      ...as,
    });
    expect(assigned.statusCode, assigned.body).toBe(200);
    expect((assigned.json() as { assignee_email: string }).assignee_email).toBe(
      "triage@deploy004.test",
    );
    const alert = await app.inject({
      method: "POST",
      url: `/v1/alerts/${alertId}/status`,
      payload: { status: "acknowledged", revision: (await revision()).alerts[0]?.revision },
      ...as,
    });
    expect(alert.statusCode, alert.body).toBe(200);
    const history = await app.inject({
      method: "GET",
      url: `/v1/triage-history?object_id=${incidentId}`,
      ...as,
    });
    expect(history.statusCode, history.body).toBe(200);
    const items = (history.json() as { items: { field: string; changed_by_role: string }[] }).items;
    expect(items.map((i) => [i.field, i.changed_by_role])).toEqual([
      ["assigned_to", "cg_api"],
      ["status", "cg_api"],
    ]);
  });

  // SPEC-031: the detection controls' routes, each change and read as cg_api.
  test("the detection controls' routes create, change and revoke a suppression, disable a rule and read the history, as cg_api", async () => {
    const org = "deploy-004-controls-routes";
    const rule = "rule.deploy_004_routes";
    const owner = new pg.Pool({ connectionString: fixtures.API_PG_URL });
    try {
      await owner.query(
        `INSERT INTO ingest.detection_rules
           (rule_id, title, level, category, severity_id, class_uid, cg_mitre, loaded)
         VALUES ($1, 't', 'high', 'process_creation', 4, 1007, '{"tactics":[],"techniques":[]}', true)
         ON CONFLICT (rule_id) DO NOTHING`,
        [rule],
      );
    } finally {
      await owner.end();
    }
    const admin = await insertUserDirect(fixtures, {
      email: "controls@deploy004.test",
      role: "admin",
      orgId: org,
    });
    await seedSession(runtime, {
      token: "tok-deploy-004-controls",
      userId: admin,
      role: "admin",
      orgId: org,
    });
    const as = {
      cookies: { cgsess: "tok-deploy-004-controls" },
      headers: { "x-csrf-token": "csrf-tok-deploy-004-controls" },
    };
    const created = await app.inject({
      method: "POST",
      url: "/v1/suppressions",
      payload: { rule_id: rule, conditions: { image: "C:/x.exe" }, days: 10, reason: "r" },
      ...as,
    });
    expect(created.statusCode, created.body).toBe(201);
    const id = (created.json() as { suppression_id: string }).suppression_id;
    const expiry = await app.inject({
      method: "POST",
      url: `/v1/suppressions/${id}/expiry`,
      payload: { days: 5 },
      ...as,
    });
    expect(expiry.statusCode, expiry.body).toBe(200);
    const revoked = await app.inject({
      method: "POST",
      url: `/v1/suppressions/${id}/revoke`,
      payload: {},
      ...as,
    });
    expect(revoked.statusCode, revoked.body).toBe(204);
    const disabled = await app.inject({
      method: "POST",
      url: `/v1/rules/${rule}/state`,
      payload: { enabled: false, reason: "not here" },
      ...as,
    });
    expect(disabled.statusCode, disabled.body).toBe(200);
    for (const url of ["/v1/rules", `/v1/rules/${rule}`, "/v1/suppressions", "/v1/alerts"]) {
      const res = await app.inject({ method: "GET", url, ...as });
      expect(res.statusCode, `${url}: ${res.body}`).toBe(200);
    }
    const history = await app.inject({ method: "GET", url: "/v1/detection-history", ...as });
    expect(history.statusCode, history.body).toBe(200);
    const items = (history.json() as { items: { field: string; changed_by_role: string }[] }).items;
    expect(items.map((i) => [i.field, i.changed_by_role])).toEqual([
      ["enabled", "cg_api"],
      ["revoked_at", "cg_api"],
      ["expires_at", "cg_api"],
      ["created", "cg_api"],
    ]);
  });

  test("the audit view reads the org's audit log and writes its audit.read, as cg_api", async () => {
    const org = "deploy-004-audit";
    const admin = await insertUserDirect(fixtures, {
      email: "audit@deploy004.test",
      role: "admin",
      orgId: org,
    });
    await seedSession(runtime, {
      token: "tok-deploy-004-audit",
      userId: admin,
      role: "admin",
      orgId: org,
    });
    const as = { cookies: { cgsess: "tok-deploy-004-audit" } };
    const first = await app.inject({ method: "GET", url: "/v1/audit-log", ...as });
    expect(first.statusCode, first.body).toBe(200);
    const items = (first.json() as { items: { action: string; user_email: string | null }[] })
      .items;
    expect(items[0]).toMatchObject({ action: "audit.read", user_email: "audit@deploy004.test" });
  });

  test("the agents' routes read the inventory and the silences, mark and revoke, as cg_api", async () => {
    const org = "deploy-004-fleet";
    const agentId = globalThis.crypto.randomUUID();
    await ensureAgent(fixtures, agentId, org);
    const admin = await insertUserDirect(fixtures, {
      email: "fleet@deploy004.test",
      role: "admin",
      orgId: org,
    });
    await seedSession(runtime, {
      token: "tok-deploy-004-fleet",
      userId: admin,
      role: "admin",
      orgId: org,
    });
    const as = {
      cookies: { cgsess: "tok-deploy-004-fleet" },
      headers: { "x-csrf-token": "csrf-tok-deploy-004-fleet" },
    };
    const agents = await app.inject({ method: "GET", url: "/v1/agents", ...as });
    expect(agents.statusCode, agents.body).toBe(200);
    expect(
      (agents.json() as { items: { agent_id: string }[] }).items.map((a) => a.agent_id),
    ).toEqual([agentId]);
    // SPEC-036 Amendment 2026-12-25 §5: the mark, the silences and an incident's agents.
    const marked = await app.inject({
      method: "POST",
      url: `/v1/agents/${agentId}/always-on`,
      payload: { always_on: true },
      ...as,
    });
    expect(marked.statusCode, marked.body).toBe(204);
    const owner = superuser();
    const raised = await seedRaised(owner, { orgId: org, agentId });
    await seedSilence(owner, { orgId: org, agentId, since: "2026-12-24T08:00:00.000Z", raised });
    const one = await app.inject({ method: "GET", url: `/v1/agents/${agentId}`, ...as });
    expect(one.statusCode, one.body).toBe(200);
    expect(one.json()).toMatchObject({
      presence: "never",
      always_on: true,
      silences: [{ silent_since: "2026-12-24T08:00:00.000Z", incident_id: raised.incidentId }],
    });
    const away = await app.inject({
      method: "GET",
      url: `/v1/incidents/${raised.incidentId}/silences`,
      ...as,
    });
    expect(away.statusCode, away.body).toBe(200);
    expect(away.json()).toMatchObject({ total: 1, away: 1, silences: [{ agent_id: agentId }] });
    const revoked = await app.inject({
      method: "POST",
      url: `/v1/agents/${agentId}/revoke`,
      payload: { reason: "deploy_ac_004" },
      ...as,
    });
    expect(revoked.statusCode, revoked.body).toBe(204);
    const again = await app.inject({
      method: "POST",
      url: `/v1/agents/${agentId}/revoke`,
      payload: { reason: "deploy_ac_004" },
      ...as,
    });
    expect(again.statusCode, again.body).toBe(409);
  });

  // SPEC-037: the command key's first load, the orders' inserts with their audit rows, and the
  // reads through cg_incident_reader, all as cg_api.
  test("the response's routes order an isolation and a kill, and read them, as cg_api", async () => {
    const org = "deploy-004-response";
    const owner = as("postgres");
    const key = await owner.query<{ public_key: Buffer }>("SELECT public_key FROM api.command_key");
    expect(key.rows).toHaveLength(1);
    const keyId = await fingerprintOf(key.rows[0]?.public_key as Buffer);
    const analyst = await signedIn(fixtures, org);
    const agentId = await seedAgent(owner, { orgId: org, keyId });
    const isolated = await submit(runtime, app, analyst, "isolate", { agent_ids: [agentId] });
    expect(isolated.statusCode, isolated.body).toBe(200);
    const eventId = await seedLaunch(suite, { orgId: org, agentId });
    const killed = await submit(runtime, app, analyst, "kill", { event_id: eventId });
    expect(killed.statusCode, killed.body).toBe(201);
    const made = [
      killed.json() as OrderObject,
      (isolated.json() as Submission).items[0]?.order as OrderObject,
    ];
    const list = await request(app, analyst, "GET", "/v1/response/orders");
    expect(list.statusCode, list.body).toBe(200);
    expect((list.json() as { items: OrderObject[] }).items).toEqual(made);
    for (const order of made) {
      const one = await request(app, analyst, "GET", `/v1/response/orders/${order.command_id}`);
      expect(one.json()).toEqual(order);
    }
    const agent = await request(app, analyst, "GET", `/v1/agents/${agentId}`);
    expect(agent.json()).toMatchObject({ response: { status: "ready", isolation: "none" } });
    const roles = await owner.query<{ created_by_role: string }>(
      "SELECT DISTINCT created_by_role FROM ingest.response_orders WHERE org_id = $1",
      [org],
    );
    expect(roles.rows).toEqual([{ created_by_role: "cg_api" }]);
  });

  test("the AI's routes read, write and record with the api's rights in the schema ai, as cg_api", async () => {
    const org = "deploy-004-ai";
    const owner = superuser();
    await seedFunction(owner);
    const admin = await signedIn(fixtures, org, "admin");
    const agentId = await seedAgent(owner, { orgId: org });
    const t = await seedText(owner, { orgId: org, agentId, rating: "high" });
    await seedMark(owner, { orgId: org, agentId });
    const on = await request(app, admin, "POST", "/v1/ai/triage/switch", {
      on: true,
      ...RECIPIENT,
      form_version: 1,
      time_zone: "UTC",
      totp_code: await freshCode(runtime, admin.userId),
    });
    expect(on.statusCode, on.body).toBe(200);
    const price = await request(app, admin, "POST", "/v1/ai/triage/price", {
      input_per_million: "0.04",
      output_per_million: "0",
      currency: "EUR",
      notice_amount: null,
    });
    expect(price.statusCode, price.body).toBe(200);
    const status = await request(app, admin, "GET", "/v1/ai");
    expect(status.statusCode, status.body).toBe(200);
    expect(status.json()).toMatchObject({ on: true, not_rated: { cut: 1 } });
    const pair = `${agentId}.${t.eventId}`;
    const marks = await request(app, admin, "GET", `/v1/ai/marks?pairs=${pair}`);
    expect(marks.statusCode, marks.body).toBe(200);
    const asked = await request(app, admin, "POST", "/v1/ai/copies", {
      agent_id: agentId,
      event_id: t.eventId,
    });
    expect(asked.statusCode, asked.body).toBe(202);
    const requestId = (asked.json() as { request_id: string }).request_id;
    await seedCopy(owner, {
      requestId,
      orgId: org,
      from: { agentId, eventId: t.eventId, computer: "PC-1", time: "2026-12-20T10:00:00.000Z" },
    });
    const copy = await request(app, admin, "GET", `/v1/ai/copies/${requestId}`);
    expect(copy.statusCode, copy.body).toBe(200);
    const counts = await request(app, admin, "GET", `/v1/agents/${agentId}/ai`);
    expect(counts.statusCode, counts.body).toBe(200);
    const off = await request(app, admin, "POST", "/v1/ai/triage/switch", { on: false });
    expect(off.statusCode, off.body).toBe(200);
  });

  test("the token routes issue, list and withdraw, as cg_api", async () => {
    const org = "deploy-004-tokens";
    const admin = await insertUserDirect(fixtures, {
      email: "tokens@deploy004.test",
      role: "admin",
      orgId: org,
    });
    await seedSession(runtime, {
      token: "tok-deploy-004-tokens",
      userId: admin,
      role: "admin",
      orgId: org,
    });
    const as = {
      cookies: { cgsess: "tok-deploy-004-tokens" },
      headers: { "x-csrf-token": "csrf-tok-deploy-004-tokens" },
    };
    const issued = await app.inject({
      method: "POST",
      url: "/v1/enrollment-tokens",
      payload: { uses: 3, hours: 2 },
      ...as,
    });
    expect(issued.statusCode, issued.body).toBe(201);
    const tokenId = (issued.json() as { token_id: string }).token_id;
    const listed = await app.inject({ method: "GET", url: "/v1/enrollment-tokens", ...as });
    expect(listed.statusCode, listed.body).toBe(200);
    expect(
      (listed.json() as { items: { token_id: string }[] }).items.map((t) => t.token_id),
    ).toEqual([tokenId]);
    const withdrawn = await app.inject({
      method: "POST",
      url: `/v1/enrollment-tokens/${tokenId}/withdraw`,
      payload: {},
      ...as,
    });
    expect(withdrawn.statusCode, withdrawn.body).toBe(204);
  });
});
