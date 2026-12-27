import { randomBytes, randomUUID } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import type pg from "pg";
import type { Config } from "../../src/config.js";
import type { RuntimePostgres } from "./runtime-postgres.js";

// SPEC-039 — the schema `ai` as `ai-migrate` makes it, on a Postgres started with the bundle's own
// initialisation, for the two things ingest does with it as `cg_ingest`: it calls the function that
// deletes, and it reads the notices. The rows are the superuser's, who stands for the reader.

const AI_MIGRATE = join(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "..",
  "..",
  "ai",
  "src",
  "db",
  "migrate.ts",
);

/** A start of `ai-migrate`: its migrations, the operator's periods and its own deletion. */
export async function migrateAi(stack: RuntimePostgres): Promise<void> {
  // Imported by its URL: the package of the AI is outside this one's sources.
  const ai = (await import(pathToFileURL(AI_MIGRATE).href)) as {
    runMigrations(config: Record<string, unknown>): Promise<void>;
  };
  await ai.runMigrations({
    AI_PG_URL: stack.urlOf("cg_ai_owner", "ai"),
    AI_RETENTION_PROCESS_DAYS: 365,
    AI_RETENTION_NETWORK_DAYS: 365,
    AI_RETENTION_LOGON_DAYS: 365,
  });
}

/** Ingest's configuration as its runtime role, with a certificate and a CA of its own. */
export function runtimeConfig(stack: RuntimePostgres, more: Partial<Config> = {}): Config {
  const dir = mkdtempSync(join(tmpdir(), "cg-ai-ingest-"));
  return {
    ...stack.runtime,
    INGEST_RUN_MIGRATIONS: false,
    INGEST_SERVER_CERT_PATH: join(dir, "server.pem"),
    INGEST_SERVER_KEY_PATH: join(dir, "server-key.pem"),
    INGEST_LOG_LEVEL: "info",
    ...more,
  };
}

/** The settings of a relay on the loopback. */
export const relayAt = (port: number): Partial<Config> => ({
  INGEST_SMTP_HOST: "127.0.0.1",
  INGEST_SMTP_PORT: port,
  INGEST_SMTP_USER: "u",
  INGEST_SMTP_PASS: "p",
  INGEST_SMTP_FROM: "soc-noreply@cyberguard.test",
  INGEST_NOTIFY_RECIPIENT: "soc-team@cyberguard.test",
});

const HOURS_30_DAYS = 30 * 24;
const HOURS_365_DAYS = 365 * 24;

/**
 * An act's text with its map and one mark, `ageHours` after it arrived: rated high, kept 365 days,
 * or low, kept 30. Returns the text's id.
 */
export async function keptText(
  pool: pg.Pool,
  { rating, ageHours }: { rating: "low" | "high"; ageHours: number },
): Promise<string> {
  const [agentId, eventId] = [randomUUID(), randomUUID()];
  const text = await pool.query<{ text_id: string }>(
    `INSERT INTO ai.texts (org_id, act, class_uid, agent_id, event_id, event_time, arrived_at, text,
       answered_by, answers, rating, probability, leading_question, answered_at, state, ended_at, kept_until)
     SELECT 'default', $1, 1007, $2, $3, at, at, 'a text', 'a-model', '{}', $4, 0.5, 'q', at, 'rated',
            at, at + make_interval(hours => $6)
       FROM (SELECT now() - make_interval(hours => $5) AS at) AS arrival
     RETURNING text_id`,
    [
      randomBytes(32),
      agentId,
      eventId,
      rating,
      ageHours,
      rating === "high" ? HOURS_365_DAYS : HOURS_30_DAYS,
    ],
  );
  const id = text.rows[0]?.text_id as string;
  await pool.query("INSERT INTO ai.maps (text_id, org_id, entries) VALUES ($1, 'default', '[]')", [
    id,
  ]);
  await pool.query(
    `INSERT INTO ai.event_marks (org_id, agent_id, event_id, class_uid, arrived_at, text_id)
     SELECT org_id, agent_id, event_id, class_uid, arrived_at, text_id FROM ai.texts
      WHERE text_id = $1`,
    [id],
  );
  return id;
}

/** A mark with no text, which says why. */
export async function keptMark(pool: pg.Pool, ageHours: number): Promise<void> {
  await pool.query(
    `INSERT INTO ai.event_marks (org_id, agent_id, event_id, class_uid, arrived_at, reason, kept_until)
     SELECT 'default', gen_random_uuid(), gen_random_uuid(), 1007, at, 'cut',
            at + make_interval(hours => $2)
       FROM (SELECT now() - make_interval(hours => $1) AS at) AS arrival`,
    [ageHours, HOURS_30_DAYS],
  );
}

export async function keptAct(pool: pg.Pool, ageHours: number): Promise<void> {
  await pool.query(
    `INSERT INTO ai.acts (org_id, act, agent_id, class_uid, last_seen)
     VALUES ('default', $1, gen_random_uuid(), 1007, now() - make_interval(hours => $2))`,
    [randomBytes(32), ageHours],
  );
}

/** The answer to a request made `ageSeconds` ago, kept for an hour. */
export async function keptCopy(pool: pg.Pool, ageSeconds: number): Promise<void> {
  await pool.query(
    `WITH asked AS (
       INSERT INTO ai.copy_requests (org_id, user_id, agent_id, event_id, created_at)
       VALUES ('default', gen_random_uuid(), gen_random_uuid(), gen_random_uuid(),
               now() - make_interval(secs => $1))
       RETURNING request_id, created_at)
     INSERT INTO ai.copies (request_id, org_id, reason, created_at, kept_until)
     SELECT request_id, 'default', 'no_text', created_at, created_at + interval '1 hour' FROM asked`,
    [ageSeconds],
  );
}

/** How many rows each table that §5 empties holds. */
export async function keptRows(pool: pg.Pool): Promise<Record<string, number>> {
  const r = await pool.query<Record<string, number>>(
    `SELECT (SELECT count(*) FROM ai.texts)::int AS texts, (SELECT count(*) FROM ai.maps)::int AS maps,
            (SELECT count(*) FROM ai.event_marks)::int AS marks,
            (SELECT count(*) FROM ai.acts)::int AS acts,
            (SELECT count(*) FROM ai.copies)::int AS copies`,
  );
  return r.rows[0] ?? {};
}

/** A notice as its writer leaves it, due from `sendFrom`; returns its id. */
export async function insertNotice(
  pool: pg.Pool,
  notice: { kind: string; numbers?: unknown; sendFrom: string; onceKey?: string },
): Promise<string> {
  const r = await pool.query<{ notice_id: string }>(
    `INSERT INTO ai.notices (kind, function, once_key, numbers, send_from)
     VALUES ($1, 'triage', $2, $3, $4) RETURNING notice_id::text`,
    [
      notice.kind,
      notice.onceKey ?? randomUUID(),
      JSON.stringify(notice.numbers ?? {}),
      notice.sendFrom,
    ],
  );
  return r.rows[0]?.notice_id as string;
}
