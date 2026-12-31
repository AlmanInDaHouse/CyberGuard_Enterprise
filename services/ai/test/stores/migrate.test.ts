import { spawn } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Kysely, PostgresDialect } from "kysely";
import pg from "pg";
import { afterEach, describe, expect, inject, test } from "vitest";
import { loadMigrateConfig } from "../../src/db/config.js";
import { MIGRATION_LOCK_KEY, migrateFatalLine, runMigrations } from "../../src/db/migrate.js";
import { type Database, PASSWORDS, RETENTION, freshDatabase } from "./helpers/backends.js";
import { DAY, insertMark, insertText } from "./helpers/rows.js";

// The one-shot `ai-migrate` (SPEC-039 §Data contracts §2 and §5, §Operational §12), run as
// `cg_ai_owner` on a database as the bundle's initialisation leaves it.

const PACKAGE_DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const MIGRATIONS = [
  "0001_schema",
  "0002_retention",
  "0003_runtime_grants",
  "0004_ended_switch",
  "0005_other_platform",
];

let db: Database | undefined;
afterEach(async () => {
  await db?.drop();
  db = undefined;
});

async function empty(): Promise<Database> {
  db = await freshDatabase(inject("stores"), { migrated: false });
  return db;
}

const run = (on: Database, waitMs = 20_000, days: Partial<typeof RETENTION> = {}) =>
  runMigrations({ ...RETENTION, ...days, AI_PG_URL: on.url("cg_ai_owner") }, { waitMs });

const failureOf = (p: Promise<unknown>): Promise<string> =>
  p.then(
    () => "it did not fail",
    (e: unknown) => migrateFatalLine(e),
  );

/** The names the ledger has, or null when there is no ledger. */
async function applied(on: Database): Promise<string[] | null> {
  const there = await on
    .as("postgres")
    .query("SELECT to_regclass('ai.ai_kysely_migration') IS NOT NULL AS there");
  if (!there.rows[0]?.there) return null;
  const r = await on
    .as("postgres")
    .query<{ name: string }>("SELECT name FROM ai.ai_kysely_migration ORDER BY name");
  return r.rows.map((row) => row.name);
}

/** What the schema is: its tables' columns, constraints, indexes, triggers, functions and rights. */
async function shape(on: Database): Promise<unknown> {
  const r = await on.as("postgres").query(`
    SELECT 'column' AS kind, attrelid::regclass::text || '.' || attname AS name,
           format_type(atttypid, atttypmod) || coalesce(attacl::text, '') AS what
      FROM pg_attribute JOIN pg_class c ON c.oid = attrelid
     WHERE c.relnamespace = 'ai'::regnamespace AND c.relkind = 'r' AND attnum > 0
    UNION ALL SELECT 'table', relname, relacl::text FROM pg_class
     WHERE relnamespace = 'ai'::regnamespace
    UNION ALL SELECT 'constraint', conname, pg_get_constraintdef(oid) FROM pg_constraint
     WHERE connamespace = 'ai'::regnamespace
    UNION ALL SELECT 'index', indexname, indexdef FROM pg_indexes WHERE schemaname = 'ai'
    UNION ALL SELECT 'trigger', tgname, pg_get_triggerdef(t.oid) FROM pg_trigger t
      JOIN pg_class c ON c.oid = tgrelid
     WHERE c.relnamespace = 'ai'::regnamespace AND NOT tgisinternal
    UNION ALL SELECT 'function', proname, pg_get_functiondef(oid) || coalesce(proacl::text, '')
      FROM pg_proc WHERE pronamespace = 'ai'::regnamespace
     ORDER BY 1, 2, 3`);
  return r.rows;
}

/** Waits until a session of the database waits for the migration's lock. */
async function waiting(client: pg.Client): Promise<boolean> {
  for (let i = 0; i < 300; i++) {
    const r = await client.query<{ n: number }>(
      `SELECT count(*)::int AS n FROM pg_locks
        WHERE locktype = 'advisory' AND NOT granted AND objid = $1
          AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`,
      [MIGRATION_LOCK_KEY],
    );
    if ((r.rows[0]?.n ?? 0) > 0) return true;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  return false;
}

/** The command, as the one-shot's container runs it. */
function command(env: Record<string, string>): Promise<{ code: number | null; stderr: string }> {
  const clean = Object.fromEntries(
    Object.entries(process.env).filter(([k]) => !k.startsWith("AI_")),
  );
  const child = spawn(process.execPath, ["--import", "tsx", "src/db/migrate.ts"], {
    cwd: PACKAGE_DIR,
    env: { ...clean, ...env },
  });
  let stderr = "";
  child.stderr.setEncoding("utf8").on("data", (d: string) => {
    stderr += d;
  });
  return new Promise((resolve) => child.on("exit", (code) => resolve({ code, stderr })));
}

describe("the migrations", () => {
  test("they run on what the bundle's initialisation leaves, in the schema ai alone, and the periods are written", async () => {
    const on = await empty();
    await run(on, 20_000, { AI_RETENTION_NETWORK_DAYS: 90 });
    expect(await applied(on)).toEqual(MIGRATIONS);
    const r = await on
      .as("postgres")
      .query("SELECT process_days, network_days, logon_days, key_removed_at FROM ai.installation");
    expect(r.rows).toEqual([
      { process_days: 365, network_days: 90, logon_days: 365, key_removed_at: null },
    ]);
    const others = await on.as("postgres").query<{ n: number }>(
      `SELECT count(*)::int AS n FROM pg_class WHERE pg_get_userbyid(relowner) = 'cg_ai_owner'
          AND relnamespace <> 'ai'::regnamespace AND relnamespace <> 'pg_toast'::regnamespace`,
    );
    expect(others.rows[0]?.n).toBe(0);
  });

  test("a second run changes nothing, nor does each migration run again over its own schema; the rows stay", async () => {
    const on = await empty();
    await run(on);
    await insertText(on.as("cg_ai"), { org: "a", rating: "high", ageHours: 40 * DAY });
    const before = await shape(on);
    await run(on);
    expect(await shape(on)).toEqual(before);
    await on.as("postgres").query("DELETE FROM ai.ai_kysely_migration");
    await run(on);
    expect(await applied(on)).toEqual(MIGRATIONS);
    expect(await shape(on)).toEqual(before);
    const r = await on
      .as("postgres")
      .query("SELECT org_id FROM ai.texts JOIN ai.maps USING (text_id, org_id)");
    expect(r.rows).toEqual([{ org_id: "a" }]);
  });

  test("0004_ended_switch, back and forth: its down takes the column and the api's right away, its up gives them back, and each can run twice", async () => {
    const on = await empty();
    await run(on);
    // A column that was taken away leaves its place, with no name of its own.
    const named = async () =>
      ((await shape(on)) as { name: string }[]).filter(({ name }) => !name.includes("pg.dropped"));
    const whole = await named();
    const ofTheCursors = async () =>
      (
        await on.as("postgres").query<{ what: string }>(
          `SELECT 'column ' || column_name AS what FROM information_schema.columns
            WHERE table_schema = 'ai' AND table_name = 'cursors' AND column_name = 'ended_switch'
           UNION ALL
           SELECT grantee || ' reads ' || column_name FROM information_schema.column_privileges
            WHERE grantee = 'cg_api' AND table_schema = 'ai' AND table_name = 'cursors'
           ORDER BY 1`,
        )
      ).rows.map((row) => row.what);
    expect(await ofTheCursors()).toEqual([
      "cg_api reads ended_switch",
      "cg_api reads org_id",
      "column ended_switch",
    ]);
    const { up, down } = await import("../../src/db/migrations/0004_ended_switch.js");
    const pool = on.as("cg_ai_owner");
    const owner = new Kysely<unknown>({ dialect: new PostgresDialect({ pool }) });
    for (let i = 0; i < 2; i += 1) await down(owner);
    expect(await ofTheCursors()).toEqual([]);
    for (let i = 0; i < 2; i += 1) await up(owner);
    expect(await named()).toEqual(whole);
  });

  test("0005_other_platform, back and forth: its down takes the reason and its marks away, its up gives it back, the other marks stay, and each can run twice", async () => {
    const on = await empty();
    await run(on);
    const whole = await shape(on);
    const ai = on.as("cg_ai");
    const reasons = async () =>
      (
        await ai.query<{ reason: string }>("SELECT reason FROM event_marks ORDER BY reason")
      ).rows.map((row) => row.reason);
    await insertMark(ai, { org: "a", reason: "cut" });
    await insertMark(ai, { org: "a", reason: "other_platform" });
    const { up, down } = await import("../../src/db/migrations/0005_other_platform.js");
    const pool = on.as("cg_ai_owner");
    const owner = new Kysely<unknown>({ dialect: new PostgresDialect({ pool }) });
    for (let i = 0; i < 2; i += 1) await down(owner);
    expect(await reasons()).toEqual(["cut"]);
    await expect(insertMark(ai, { org: "a", reason: "other_platform" })).rejects.toMatchObject({
      constraint: "event_marks_reason",
    });
    for (let i = 0; i < 2; i += 1) await up(owner);
    await insertMark(ai, { org: "a", reason: "other_platform" });
    expect(await reasons()).toEqual(["cut", "other_platform"]);
    expect(await shape(on)).toEqual(whole);
  });

  test("the command waits for the lock another session holds, then migrates and exits 0", async () => {
    const on = await empty();
    const holder = new pg.Client({ connectionString: on.url("postgres") });
    holder.on("error", () => {});
    await holder.connect();
    try {
      await holder.query("SELECT pg_advisory_lock($1)", [MIGRATION_LOCK_KEY]);
      const ended = command({ AI_PG_URL: on.url("cg_ai_owner"), AI_RETENTION_LOGON_DAYS: "8" });
      expect(await waiting(holder)).toBe(true);
      expect(await applied(on)).toBeNull();
      await holder.query("SELECT pg_advisory_unlock($1)", [MIGRATION_LOCK_KEY]);
      expect(await ended).toEqual({ code: 0, stderr: "" });
    } finally {
      await holder.end();
    }
    const r = await on.as("postgres").query("SELECT logon_days FROM ai.installation");
    expect(r.rows).toEqual([{ logon_days: 8 }]);
  });

  test("a lock still held when the wait runs out fails the run with one line, and leaves no migration", async () => {
    const on = await empty();
    const holder = new pg.Client({ connectionString: on.url("postgres") });
    holder.on("error", () => {});
    await holder.connect();
    try {
      await holder.query("SELECT pg_advisory_lock($1)", [MIGRATION_LOCK_KEY]);
      expect(await failureOf(run(on, 1000))).toBe(
        "cg-ai migrate: fatal: the migration lock is held by another session: waited 1 s",
      );
      expect(await applied(on)).toBeNull();
      await holder.query("SELECT pg_advisory_unlock($1)", [MIGRATION_LOCK_KEY]);
      await run(on);
      // A reader's transaction in flight holds the table whose ends the new periods change.
      await holder.query("BEGIN");
      await holder.query("LOCK TABLE ai.texts IN ROW EXCLUSIVE MODE");
      expect(await failureOf(run(on, 1000, { AI_RETENTION_LOGON_DAYS: 9 }))).toBe(
        "cg-ai migrate: fatal: a lock is held by another session: waited 1 s at most",
      );
      await holder.query("ROLLBACK");
    } finally {
      await holder.end();
    }
    const r = await on.as("postgres").query("SELECT logon_days FROM ai.installation");
    expect(r.rows).toEqual([{ logon_days: 365 }]);
  });
});

describe("what the command refuses", () => {
  const REFUSED = "the upgrade's step that creates the AI's accounts was not run";

  test("triage_ac_019 (the step left out): an account that PostgreSQL does not know ends the command with a line that says so, and no password", async () => {
    const on = await empty();
    const url = on.url("cg_ai_owner").replace("cg_ai_owner:", "cg_no_such_owner:");
    const r = await command({ AI_PG_URL: url });
    expect(r).toEqual({
      code: 1,
      stderr: `cg-ai migrate: fatal: PostgreSQL refused the account of AI_PG_URL (28P01): ${REFUSED}\n`,
    });
    expect(r.stderr).not.toContain(PASSWORDS.cg_ai_owner);
  });

  test("triage_ac_019 (the step cut short): an account with no schema, or with no right to connect, ends it with the same line", async () => {
    const on = await empty();
    await on.as("postgres").query("DROP SCHEMA ai");
    expect(await failureOf(run(on))).toBe(
      `cg-ai migrate: fatal: PostgreSQL refused the account of AI_PG_URL (42501): ${REFUSED}`,
    );
    await on.as("postgres").query(`REVOKE CONNECT ON DATABASE ${on.name} FROM cg_ai_owner`);
    expect(await failureOf(run(on))).toBe(
      `cg-ai migrate: fatal: PostgreSQL refused the account of AI_PG_URL (42501): ${REFUSED}`,
    );
  });

  test("the variables: the periods as ingest bounds them, 365 days when unset; a refusal names the variable and not its value", () => {
    const url = "postgres://u:s3cr3t-039@127.0.0.1:1/db";
    expect(loadMigrateConfig({ AI_PG_URL: url, AI_RETENTION_PROCESS_DAYS: "7" })).toEqual({
      AI_PG_URL: url,
      AI_RETENTION_PROCESS_DAYS: 7,
      AI_RETENTION_NETWORK_DAYS: 365,
      AI_RETENTION_LOGON_DAYS: 365,
    });
    const refusals: [NodeJS.ProcessEnv, string][] = [
      [{}, "AI_PG_URL: is required"],
      [{ AI_PG_URL: "s3cr3t-039" }, "AI_PG_URL: must be a URL"],
      ...["6", "3651", "1e2", "-7", " 30", ""].map((value): [NodeJS.ProcessEnv, string] => [
        { AI_PG_URL: url, AI_RETENTION_NETWORK_DAYS: value },
        "AI_RETENTION_NETWORK_DAYS: must be an integer from 7 to 3650",
      ]),
    ];
    for (const [env, line] of refusals) {
      let message = "";
      try {
        loadMigrateConfig(env);
      } catch (e) {
        message = migrateFatalLine(e);
      }
      expect(message).toBe(`cg-ai migrate: fatal: invalid configuration: ${line}`);
    }
  });
});
