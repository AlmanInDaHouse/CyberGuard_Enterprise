import { promises as fs } from "node:fs";
import * as path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Kysely, type Migration, type MigrationProvider, Migrator, PostgresDialect } from "kysely";
import pg from "pg";
import { isMain } from "../is-main.js";
import { type MigrateConfig, loadMigrateConfig } from "./config.js";
import { clearRemoval, deleteAllExpired, writeInstallation } from "./installation.js";

/**
 * The one-shot `ai-migrate` (SPEC-039 §Data contracts §2 and §5, §Operational §12): the migrations
 * of the schema `ai`, then the operator's periods and the deletion of what is past its end, before
 * any service reads the schema. A copy of the api's (`services/api/src/db/migrate.ts`), with a lock
 * key and a ledger of its own, so that the three services' histories never meet in the one server.
 * Nothing but this command runs the migrations, so a run always waits for the lock.
 */
export const MIGRATION_LOCK_KEY = 9_927_039;
const MIGRATION_TABLE = "ai_kysely_migration";
const MIGRATION_LOCK_TABLE = "ai_kysely_migration_lock";
export const AI_SCHEMA = "ai";

/** How long each lock is waited for before the command fails, as the api's
 *  (SPEC-023 §Data contracts §4). */
export const MIGRATION_LOCK_WAIT_MS = 300_000;

export interface MigrateOptions {
  /** MIGRATION_LOCK_WAIT_MS unless given. */
  waitMs?: number;
}

/** Each file imported by a `file://` URL, which Windows needs. */
function folderMigrationProvider(migrationFolder: string): MigrationProvider {
  return {
    async getMigrations(): Promise<Record<string, Migration>> {
      const entries = (await fs.readdir(migrationFolder))
        .filter((f) => /\.(?:js|mjs|ts)$/.test(f) && !f.endsWith(".d.ts"))
        .sort();
      const migrations: Record<string, Migration> = {};
      for (const file of entries) {
        const name = file.replace(/\.(?:js|mjs|ts)$/, "");
        migrations[name] = (await import(
          pathToFileURL(path.join(migrationFolder, file)).href
        )) as Migration;
      }
      return migrations;
    },
  };
}

function codeOf(err: unknown): string | undefined {
  return (err as { code?: string } | null | undefined)?.code;
}

/** 55P03, lock_not_available: a lock_timeout ran out. */
const lockTimedOut = (err: unknown): boolean => codeOf(err) === "55P03";

/** PostgreSQL refused the account: its name or password (28P01, 28000), or a right that the
 *  bundle's initialisation or the upgrade's step gives it (42501). */
const accountRefused = (err: unknown): boolean =>
  ["28P01", "28000", "42501"].includes(codeOf(err) ?? "");

async function applyMigrations(pool: pg.Pool): Promise<void> {
  // Its connections go back to the pool, whose owner ends it.
  const db = new Kysely<unknown>({ dialect: new PostgresDialect({ pool }) });
  const migrator = new Migrator({
    db,
    provider: folderMigrationProvider(
      path.join(path.dirname(fileURLToPath(import.meta.url)), "migrations"),
    ),
    migrationTableName: MIGRATION_TABLE,
    migrationLockTableName: MIGRATION_LOCK_TABLE,
    migrationTableSchema: AI_SCHEMA,
  });
  // Kysely runs the pending ones in one transaction: a failure leaves none of them.
  const { error, results } = await migrator.migrateToLatest();
  const failed = (results ?? []).find((r) => r.status === "Error");
  if (!failed && !error) return;
  if (lockTimedOut(error) || accountRefused(error)) throw error;
  const reason = error instanceof Error ? error.message : String(error ?? "");
  throw new Error(
    `migration failed: ${failed?.migrationName ?? "(unknown)"}${reason ? `: ${reason}` : ""}`,
  );
}

export async function runMigrations(
  config: MigrateConfig,
  options: MigrateOptions = {},
): Promise<void> {
  const ms = Math.max(1, Math.trunc(options.waitMs ?? MIGRATION_LOCK_WAIT_MS));
  const seconds = Math.round(ms / 1000);
  const pool = new pg.Pool({
    connectionString: config.AI_PG_URL,
    // Before the pool hands a connection out: one on which they cannot be set fails the run
    // instead of waiting without bound. The search path is the schema alone, whatever the URL says.
    onConnect: async (client: pg.ClientBase) => {
      await client.query(`SET lock_timeout = ${ms}`);
      await client.query(`SET search_path TO ${AI_SCHEMA}`);
    },
  });
  // A lost connection fails the query that needs it, and is not an unheard error event.
  pool.on("connect", (client) => {
    client.on("error", () => {});
  });
  pool.on("error", () => {});
  try {
    const lock = await pool.connect();
    try {
      try {
        await lock.query("SELECT pg_advisory_lock($1)", [MIGRATION_LOCK_KEY]);
      } catch (err) {
        if (!lockTimedOut(err)) throw err;
        throw new Error(`the migration lock is held by another session: waited ${seconds} s`);
      }
      try {
        await applyMigrations(pool);
        await writeInstallation(lock, config);
        await deleteAllExpired(lock);
        if (config.AI_TRIAGE_HAS_KEY === true) await clearRemoval(lock, "late");
      } finally {
        await lock.query("SELECT pg_advisory_unlock($1)", [MIGRATION_LOCK_KEY]).catch(() => {});
      }
    } finally {
      lock.release();
    }
  } catch (err) {
    if (lockTimedOut(err)) {
      throw new Error(`a lock is held by another session: waited ${seconds} s at most`);
    }
    if (accountRefused(err)) {
      // triage_ac_019: an installation whose upgrade left out the step that creates the accounts.
      throw new Error(
        `PostgreSQL refused the account of AI_PG_URL (${codeOf(err)}): the upgrade's step that creates the AI's accounts was not run`,
      );
    }
    throw err;
  } finally {
    await pool.end();
  }
}

/** The command's one line for a failure: the error's message, without a class name's prefix. */
export function migrateFatalLine(e: unknown): string {
  const reason = e instanceof Error && e.message !== "" ? e.message : String(e);
  return `cg-ai migrate: fatal: ${reason.replace(/[\r\n]+/g, " ")}`;
}

// `node dist/db/migrate.js`, the one-shot's command.
if (isMain(import.meta.url)) {
  Promise.resolve()
    .then(() => runMigrations(loadMigrateConfig()))
    .then(() => process.exit(0))
    .catch((e: unknown) => {
      process.stderr.write(`${migrateFatalLine(e)}\n`);
      process.exit(1);
    });
}
