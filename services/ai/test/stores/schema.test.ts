import { randomUUID } from "node:crypto";
import type pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import { MIGRATION_LOCK_KEY } from "../../src/db/migrate.js";
import { type Database, freshDatabase } from "./helpers/backends.js";
import { insertMark, insertText } from "./helpers/rows.js";

// SPEC-039 §Data contracts §2: what the database itself refuses in the schema `ai`, whoever writes.

let db: Database;
let ai: pg.Pool;

beforeAll(async () => {
  db = await freshDatabase(inject("stores"));
  ai = db.as("cg_ai");
});
afterAll(async () => {
  await db?.drop();
});

/** The constraint that refuses `p`, or null when it is taken. */
const refusedBy = (p: Promise<unknown>): Promise<string | null | undefined> =>
  p.then(
    () => null,
    (e: { constraint?: string }) => e.constraint,
  );

/** SPEC-038 §Data contracts §2's five, which have no text. */
const NOT_SENT = ["cut", "unavailable", "too_long", "not_closed", "filter_failed"];
/** The reader's own, for an event that the filter is not asked about (SPEC-042 §Data contracts §6). */
const NOT_ASKED = "other_platform";
/** Those of a text that was made and got no rating. */
const NOT_RATED = [
  "refused_by_sender",
  "vendor_refused",
  "bad_answer",
  "waited_too_long",
  "no_room",
  "turned_off",
];

describe("the schema ai", () => {
  test("every table with rows of an org has its org_id: all but the functions, the daily checks and the installation", async () => {
    const r = await db.as("postgres").query<{ t: string; org: string | null }>(
      `SELECT c.relname AS t, CASE WHEN a.attname IS NULL THEN 'none'
                                   WHEN a.attnotnull THEN 'always' ELSE 'or none' END AS org
         FROM pg_class c LEFT JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'org_id'
        WHERE c.relnamespace = 'ai'::regnamespace AND c.relkind = 'r' AND c.relname NOT LIKE '%kysely%'
          AND (a.attname IS NULL OR NOT a.attnotnull)
        ORDER BY 1`,
    );
    expect(r.rows).toEqual([
      { t: "daily_checks", org: "none" },
      { t: "functions", org: "none" },
      { t: "installation", org: "none" },
      // A notice of the whole installation has no org.
      { t: "notices", org: "or none" },
    ]);
  });

  test("the reasons are the contract's and no other", async () => {
    for (const reason of [...NOT_SENT, NOT_ASKED, ...NOT_RATED]) {
      await insertMark(ai, { org: "a", reason });
    }
    for (const reason of NOT_RATED) await insertText(ai, { org: "a", reason });
    expect(await refusedBy(insertMark(ai, { org: "a", reason: "other" }))).toBe(
      "event_marks_reason",
    );
    for (const reason of [...NOT_SENT, NOT_ASKED, "other"]) {
      expect(await refusedBy(insertText(ai, { org: "a", reason }))).toBe("texts_reason");
    }
  });

  test("no text has a rating but one that was answered, and each that was not rated says why (F4)", async () => {
    const id = await insertText(ai, { org: "b" });
    const set = (what: string) =>
      refusedBy(ai.query(`UPDATE texts SET ${what} WHERE text_id = $1`, [id]));
    expect(await set("rating = 'low'")).toBe("texts_rated_is_whole");
    expect(await set("state = 'rated', ended_at = now()")).toBe("texts_rated_is_whole");
    expect(await set("state = 'rated', ended_at = now(), rating = 'low', probability = 0.1")).toBe(
      "texts_rated_is_whole",
    );
    expect(await set("state = 'not_rated', ended_at = now()")).toBe("texts_not_rated_says_why");
    expect(await set("state = 'not_rated', reason = 'no_room', ended_at = now()")).toBeNull();
  });

  test("a mark is keyed by the agent too: another agent's event of the same id has its own, and one agent's has one", async () => {
    const eventId = randomUUID();
    const agentId = randomUUID();
    await insertMark(ai, { org: "c", agentId, eventId });
    await insertMark(ai, { org: "c", eventId });
    await insertMark(ai, { org: "d", agentId, eventId });
    expect(await refusedBy(insertMark(ai, { org: "c", agentId, eventId }))).toBe(
      "event_marks_pkey",
    );
  });

  test("a mark that comes to have a text has its text's end, and one that loses it an end of its own", async () => {
    const eventId = randomUUID();
    await insertMark(ai, { org: "e", eventId, ageHours: 48 });
    const textId = await insertText(ai, { org: "e" });
    const end = async (set: string, values: unknown[]) => {
      const r = await ai.query<{ hours: number | null }>(
        `UPDATE event_marks SET ${set} WHERE org_id = 'e' AND event_id = $1
         RETURNING extract(epoch FROM kept_until - arrived_at)::float / 3600 AS hours`,
        [eventId, ...values],
      );
      return r.rows[0]?.hours;
    };
    expect(await end("text_id = $2, reason = NULL", [textId])).toBeNull();
    expect(await end("text_id = NULL, reason = 'cut'", [])).toBe(720);
  });

  test("a notice is said once for its key, for the whole installation too; a copy lasts an hour at most", async () => {
    const notice = (org: string | null, key: string) =>
      refusedBy(
        ai.query(
          "INSERT INTO notices (kind, org_id, function, once_key) VALUES ('key_refused', $1, 'triage', $2)",
          [org, key],
        ),
      );
    expect(await notice(null, "one")).toBeNull();
    expect(await notice(null, "one")).toBe("notices_once");
    expect(await notice("f", "one")).toBeNull();
    expect(await notice(null, "two")).toBeNull();

    const request = await db.as("cg_api").query<{ request_id: string }>(
      `INSERT INTO ai.copy_requests (org_id, user_id, agent_id, event_id)
       VALUES ('f', gen_random_uuid(), gen_random_uuid(), gen_random_uuid()) RETURNING request_id`,
    );
    const copy = (ends: string) =>
      refusedBy(
        ai.query(
          `INSERT INTO copies (request_id, org_id, reason, kept_until)
           VALUES ($1, 'f', 'no_text', now() + $2::interval)`,
          [request.rows[0]?.request_id, ends],
        ),
      );
    expect(await copy("61 minutes")).toBe("copies_kept_an_hour_at_most");
    expect(await copy("60 minutes")).toBeNull();
  });

  test("a copy says where its text went, with which model and when, or has no text", async () => {
    const copy = async (row: {
      address?: string;
      model?: string;
      sentAt?: string;
      text?: string;
    }) => {
      const request = await db.as("cg_api").query<{ request_id: string }>(
        `INSERT INTO ai.copy_requests (org_id, user_id, agent_id, event_id)
         VALUES ('g', gen_random_uuid(), gen_random_uuid(), gen_random_uuid()) RETURNING request_id`,
      );
      return refusedBy(
        ai.query(
          `INSERT INTO copies (request_id, org_id, text, named_text, agent_id, event_id, event_time,
                               address, model, sent_at)
           VALUES ($1, 'g', $2, $2, gen_random_uuid(), gen_random_uuid(), now(), $3, $4, $5)`,
          [
            request.rows[0]?.request_id,
            row.text ?? "a text",
            row.address ?? null,
            row.model ?? null,
            row.sentAt ?? null,
          ],
        ),
      );
    };
    const whole = { address: "https://vendor.invalid/v1", model: "a-model", sentAt: "2026-12-27" };
    expect(await copy(whole)).toBeNull();
    for (const lacks of ["address", "model", "sentAt"] as const)
      expect(await copy({ ...whole, [lacks]: undefined }), lacks).toBe("copies_text_or_reason");
  });

  test("the lock of ai-migrate is neither ingest's nor the api's", async () => {
    const keys = await Promise.all(
      ["ingest", "api"].map(async (service) => {
        const url = new URL(`../../../${service}/src/db/migrate.ts`, import.meta.url);
        return ((await import(url.href)) as { MIGRATION_LOCK_KEY: number }).MIGRATION_LOCK_KEY;
      }),
    );
    expect(new Set([...keys, MIGRATION_LOCK_KEY]).size).toBe(3);
  });
});
