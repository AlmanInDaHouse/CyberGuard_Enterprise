import type pg from "pg";
import { afterEach, beforeEach, describe, expect, inject, test } from "vitest";
import { runMigrations } from "../../src/db/migrate.js";
import { type Database, RETENTION, freshDatabase } from "./helpers/backends.js";
import {
  type ClassUid,
  DAY,
  type Rating,
  insertAct,
  insertCopy,
  insertMark,
  insertSwitch,
  insertText,
} from "./helpers/rows.js";

// SPEC-039 §Data contracts §5: what is kept, and for how long. The part of triage_ac_015 and of
// triage_ac_023 that is the function's and the one-shot's; their callers in a running stack are
// `deploy-ci`'s and ingest's.

let db: Database;
let ai: pg.Pool;
let api: pg.Pool;
let ingest: pg.Pool;
let superuser: pg.Pool;

beforeEach(async () => {
  db = await freshDatabase(inject("stores"));
  ai = db.as("cg_ai");
  api = db.as("cg_api");
  ingest = db.as("cg_ingest");
  superuser = db.as("postgres");
});
afterEach(async () => {
  await db?.drop();
});

interface Gone {
  texts: number;
  maps: number;
  marks: number;
  acts: number;
  copies: number;
}

/** One call, as ingest makes it. */
async function callAsIngest(): Promise<Gone> {
  const r = await ingest.query<Record<string, string>>("SELECT * FROM ai.delete_expired()");
  expect(r.rows).toHaveLength(1);
  const row = r.rows[0] ?? {};
  expect(Object.keys(row).sort()).toEqual([
    "acts_gone",
    "copies_gone",
    "maps_gone",
    "marks_gone",
    "texts_gone",
  ]);
  return {
    texts: Number(row.texts_gone),
    maps: Number(row.maps_gone),
    marks: Number(row.marks_gone),
    acts: Number(row.acts_gone),
    copies: Number(row.copies_gone),
  };
}

const oneShot = (days: Partial<typeof RETENTION> = {}) =>
  runMigrations({ ...RETENTION, ...days, AI_PG_URL: db.url("cg_ai_owner") }, { waitMs: 20_000 });

const NOTHING: Gone = { texts: 0, maps: 0, marks: 0, acts: 0, copies: 0 };

/** The orgs that have a row left, for each table: a test names the org of a row for its case. */
async function left(): Promise<Record<string, string[]>> {
  const out: Record<string, string[]> = {};
  for (const table of ["texts", "maps", "event_marks", "acts", "copies"]) {
    const r = await superuser.query<{ org_id: string }>(`SELECT DISTINCT org_id FROM ai.${table}`);
    out[table] = r.rows.map((row) => row.org_id).sort();
  }
  return out;
}

const RATED: [Rating, number][] = [
  ["high", 365],
  ["medium", 365],
  ["low", 30],
];

/** For each of §5's five rows, one row an hour before its end and one an hour past it; `days` is
 *  what each lasts. */
async function seedBothSides(
  classUid: ClassUid,
  days: { long: number; short: number; act: number },
) {
  for (const [side, by] of [
    ["before", -1],
    ["past", 1],
  ] as const) {
    for (const [rating, longest] of RATED) {
      const lasts = longest === 365 ? days.long : days.short;
      await insertText(ai, {
        org: `${rating}-${side}`,
        classUid,
        rating,
        ageHours: lasts * DAY + by,
      });
    }
    await insertText(ai, {
      org: `not-rated-${side}`,
      classUid,
      reason: "bad_answer",
      ageHours: days.short * DAY + by,
    });
    await insertText(ai, { org: `waiting-${side}`, classUid, ageHours: days.short * DAY + by });
    await insertMark(ai, { org: `mark-${side}`, classUid, ageHours: days.short * DAY + by });
    await insertAct(ai, { org: `act-${side}`, classUid, ageHours: days.act * DAY + by });
    await insertCopy(api, ai, { org: `copy-${side}`, ageMinutes: 60 + by });
  }
}

const TEXTS = ["high-before", "low-before", "medium-before", "not-rated-before", "waiting-before"];
const ONLY_BEFORE = {
  texts: TEXTS,
  maps: TEXTS,
  event_marks: [...TEXTS, "mark-before"].sort(),
  acts: ["act-before"],
  copies: ["copy-before"],
};

describe("triage_ac_015: what is past its end goes and nothing else", () => {
  test("triage_ac_015 (called by ingest): of each row of §5, the one before its end stays and the one past it goes, with its map; another call deletes nothing", async () => {
    await seedBothSides(1007, { long: 365, short: 30, act: 365 });
    expect(await callAsIngest()).toEqual({ texts: 5, maps: 5, marks: 6, acts: 1, copies: 1 });
    expect(await left()).toEqual(ONLY_BEFORE);
    for (let i = 0; i < 3; i++) expect(await callAsIngest()).toEqual(NOTHING);
    expect(await left()).toEqual(ONLY_BEFORE);
  });

  test("triage_ac_015 (called by the one-shot): the same", async () => {
    await seedBothSides(3002, { long: 365, short: 30, act: 365 });
    await oneShot();
    expect(await left()).toEqual(ONLY_BEFORE);
    await oneShot();
    expect(await left()).toEqual(ONLY_BEFORE);
  });

  test("triage_ac_015 (a class's own period): 7 days win over 30 and 365, for that class alone", async () => {
    await oneShot({ AI_RETENTION_NETWORK_DAYS: 7 });
    await seedBothSides(4001, { long: 7, short: 7, act: 7 });
    for (const rating of ["high", "low"] as const) {
      await insertText(ai, { org: `other-class-${rating}`, rating, ageHours: 8 * DAY });
    }
    await insertAct(ai, { org: "other-class", ageHours: 8 * DAY });
    expect(await callAsIngest()).toEqual({ texts: 5, maps: 5, marks: 6, acts: 1, copies: 1 });
    const others = ["other-class-high", "other-class-low"];
    expect(await left()).toEqual({
      texts: [...TEXTS, ...others].sort(),
      maps: [...TEXTS, ...others].sort(),
      event_marks: [...TEXTS, "mark-before", ...others].sort(),
      acts: ["act-before", "other-class"],
      copies: ["copy-before"],
    });
  });

  test("triage_ac_015 (a longer period): it gives no text a second year, nor an act", async () => {
    await oneShot({ AI_RETENTION_PROCESS_DAYS: 3650 });
    await seedBothSides(1007, { long: 365, short: 30, act: 365 });
    await callAsIngest();
    expect(await left()).toEqual(ONLY_BEFORE);
  });

  test("triage_ac_015 (as long as the audit log): switches, prices, requests, usage, notices and daily checks stay", async () => {
    await insertSwitch(api, { org: "kept" });
    await insertCopy(api, ai, { org: "kept", ageMinutes: 61 });
    await superuser.query(`
      INSERT INTO ai.prices (org_id, function, input_per_million, output_per_million, currency, user_id)
        VALUES ('kept', 'triage', 1, 1, 'EUR', gen_random_uuid());
      INSERT INTO ai.usage (org_id, function, day) VALUES ('kept', 'triage', current_date - 4000);
      INSERT INTO ai.notices (kind, org_id, function, once_key)
        VALUES ('amount_passed', 'kept', 'triage', 'a');
      INSERT INTO ai.daily_checks (function, address, model, day, answered_by, ratings, is_reference)
        VALUES ('triage', 'a', 'm', current_date - 4000, 'm', '{}', true);
      UPDATE ai.switches SET created_at = now() - interval '4000 days';
      UPDATE ai.prices SET created_at = now() - interval '4000 days';
      UPDATE ai.notices SET created_at = now() - interval '4000 days', send_from = created_at;
      UPDATE ai.copy_requests SET created_at = now() - interval '4000 days';
      UPDATE ai.installation SET key_removed_at = now() - interval '31 days'`);
    expect((await callAsIngest()).copies).toBe(1);
    for (const t of ["switches", "prices", "copy_requests", "usage", "notices", "daily_checks"]) {
      const r = await superuser.query<{ n: number }>(`SELECT count(*)::int AS n FROM ai.${t}`);
      expect([t, r.rows[0]?.n]).toEqual([t, 1]);
    }
  });
});

/** The hours from a row's arrival to its end, by org. */
async function hoursKept(): Promise<Record<string, number>> {
  const r = await superuser.query<{ k: string; h: number }>(`
    SELECT 'text ' || org_id AS k, extract(epoch FROM kept_until - arrived_at)::float / 3600 AS h
      FROM ai.texts
    UNION ALL
    SELECT 'mark ' || org_id, extract(epoch FROM kept_until - arrived_at)::float / 3600
      FROM ai.event_marks WHERE text_id IS NULL`);
  return Object.fromEntries(r.rows.map((row) => [row.k, row.h]));
}

describe("the end of a row, which the database writes", () => {
  test("triage_ac_015 (a rating moves the end): 30 days while it waits, a year once it is rated medium or high", async () => {
    const id = await insertText(ai, { org: "a", act: "x", ageHours: 40 });
    expect(await hoursKept()).toEqual({ "text a": 30 * DAY });
    await ai.query(
      `UPDATE texts SET state = 'rated', rating = 'high', probability = 0.9, leading_question = 'q',
              answered_by = 'm', answers = '{}', answered_at = now(), ended_at = now()
        WHERE text_id = $1`,
      [id],
    );
    expect(await hoursKept()).toEqual({ "text a": 365 * DAY });
    await ai.query("UPDATE texts SET rating = 'low' WHERE text_id = $1", [id]);
    expect(await hoursKept()).toEqual({ "text a": 30 * DAY });
  });

  test("triage_ac_015 (the reader's account cannot keep a row): what it writes as the end is not the end", async () => {
    await insertText(ai, { org: "a", rating: "low", ageHours: 31 * DAY });
    await insertMark(ai, { org: "b", ageHours: 31 * DAY });
    await ai.query("UPDATE texts SET kept_until = 'infinity'");
    await ai.query("UPDATE event_marks SET kept_until = 'infinity'");
    expect(await hoursKept()).toEqual({ "text a": 30 * DAY, "mark b": 30 * DAY });
    // Nor by an arrival still to come, from which the end would count.
    const ahead = { org: "c", ageHours: -2 * DAY };
    for (const insert of [insertText, insertMark, insertAct])
      await expect(insert(ai, ahead)).rejects.toMatchObject({ code: "23514" });
    expect(await callAsIngest()).toEqual({ texts: 1, maps: 1, marks: 2, acts: 0, copies: 0 });
  });

  test("triage_ac_015 (the reader's account cannot keep a row): a row that exists keeps its arrival and its class", async () => {
    // A logon is kept 7 days here, and a process a year. These rows are past the logon's end.
    await oneShot({ AI_RETENTION_LOGON_DAYS: 7 });
    const ageHours = 7 * DAY + 1;
    await insertText(ai, { org: "text", classUid: 3002, rating: "low", ageHours });
    await insertMark(ai, { org: "mark", classUid: 3002, ageHours });
    await insertCopy(api, ai, { org: "copy", ageMinutes: 61 });
    await insertAct(ai, { org: "act", classUid: 3002, ageHours });
    for (const statement of [
      "UPDATE texts SET arrived_at = now(), class_uid = 1007",
      "UPDATE event_marks SET arrived_at = now(), class_uid = 1007",
      "UPDATE copies SET created_at = now(), kept_until = now() + interval '1 hour'",
      "UPDATE acts SET class_uid = 1007",
      // The text's own mark, which loses its text once its arrival was written again.
      "UPDATE event_marks SET text_id = NULL, reason = 'cut' WHERE org_id = 'text'",
    ])
      await ai.query(statement);
    const made = await superuser.query<{ minutes: number }>(
      "SELECT round(extract(epoch FROM now() - created_at) / 60)::int AS minutes FROM ai.copies",
    );
    expect(made.rows).toEqual([{ minutes: 61 }]);
    expect(await callAsIngest()).toEqual({ texts: 1, maps: 1, marks: 2, acts: 1, copies: 1 });
    expect(await left()).toEqual({ texts: [], maps: [], event_marks: [], acts: [], copies: [] });
  });

  test("triage_ac_015 (no answer gives a row past its end): a start with a shorter period writes the ends again, and one with a longer gives them back", async () => {
    await insertText(ai, { org: "high", rating: "high", ageHours: 5 * DAY });
    await insertText(ai, { org: "low", rating: "low", ageHours: 5 * DAY });
    await insertText(ai, { org: "logon", classUid: 3002, rating: "high", ageHours: 10 * DAY });
    await insertText(ai, { org: "old", rating: "high", ageHours: 10 * DAY });
    await insertMark(ai, { org: "mark", ageHours: 5 * DAY });
    const before = await hoursKept();
    expect(before).toEqual({
      "text high": 365 * DAY,
      "text low": 30 * DAY,
      "text logon": 365 * DAY,
      "text old": 365 * DAY,
      "mark mark": 30 * DAY,
    });
    await oneShot({ AI_RETENTION_PROCESS_DAYS: 7 });
    expect(await hoursKept()).toEqual({
      "text high": 7 * DAY,
      "text low": 7 * DAY,
      "text logon": 365 * DAY,
      "mark mark": 7 * DAY,
    });
    await oneShot();
    const { "text old": _, ...rest } = before;
    expect(await hoursKept()).toEqual(rest);
  });

  test("triage_ac_015 (a reader that is writing): a row whose transaction began under the old periods has its end under the new", async () => {
    const reader = await ai.connect();
    try {
      await reader.query("BEGIN");
      await insertText(reader, { org: "a", rating: "high" });
      const start = oneShot({ AI_RETENTION_PROCESS_DAYS: 7 });
      let done = false;
      const ended = start.then(() => {
        done = true;
      });
      await waitForBlocked();
      expect(done).toBe(false);
      await reader.query("COMMIT");
      await ended;
    } finally {
      reader.release();
    }
    expect(await hoursKept()).toEqual({ "text a": 7 * DAY });
  });
});

/** Waits until a session of this database waits for another's lock. */
async function waitForBlocked(): Promise<void> {
  for (let i = 0; i < 200; i++) {
    const r = await superuser.query<{ n: number }>(
      `SELECT count(*)::int AS n FROM pg_stat_activity
        WHERE datname = current_database() AND cardinality(pg_blocking_pids(pid)) > 0`,
    );
    if ((r.rows[0]?.n ?? 0) > 0) return;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw new Error("no session waits for a lock");
}

describe("triage_ac_023: thirty days after the key was removed", () => {
  const removedDaysAgo = (days: number) =>
    superuser.query(
      "UPDATE ai.installation SET key_removed_at = now() - make_interval(days => $1)",
      [days],
    );

  async function seedKept(): Promise<void> {
    await insertText(ai, { org: "high", rating: "high", ageHours: 40 * DAY });
    await insertText(ai, { org: "low", rating: "low", ageHours: 29 * DAY });
    await insertText(ai, { org: "past", rating: "low", ageHours: 31 * DAY });
    await insertMark(ai, { org: "mark", ageHours: 1 });
    await insertAct(ai, { org: "act" });
    await insertCopy(api, ai, { org: "copy" });
    await insertSwitch(api, { org: "switch" });
    await ai.query(
      "INSERT INTO usage (org_id, function, day) VALUES ('u', 'triage', current_date)",
    );
  }

  test("triage_ac_023 (29 days): what was kept is there, and what had to go sooner has gone", async () => {
    await seedKept();
    await removedDaysAgo(29);
    expect(await callAsIngest()).toEqual({ texts: 1, maps: 1, marks: 1, acts: 0, copies: 0 });
    expect(await left()).toEqual({
      texts: ["high", "low"],
      maps: ["high", "low"],
      event_marks: ["high", "low", "mark"],
      acts: ["act"],
      copies: ["copy"],
    });
  });

  test("triage_ac_023 (31 days): one call leaves no text, map, mark, act or copy; switches and usage stay", async () => {
    await seedKept();
    await removedDaysAgo(31);
    expect(await callAsIngest()).toEqual({ texts: 3, maps: 3, marks: 4, acts: 1, copies: 1 });
    expect(await left()).toEqual({ texts: [], maps: [], event_marks: [], acts: [], copies: [] });
    const r = await superuser.query(
      "SELECT (SELECT count(*)::int FROM ai.switches) AS s, (SELECT count(*)::int FROM ai.usage) AS u",
    );
    expect(r.rows).toEqual([{ s: 1, u: 1 }]);
  });

  test("triage_ac_023 (the one-shot leaves the date alone): the date and what was kept are there after a start", async () => {
    await seedKept();
    await removedDaysAgo(29);
    const date = async () =>
      (await superuser.query("SELECT key_removed_at FROM ai.installation")).rows[0]?.key_removed_at;
    const before = await date();
    await oneShot({ AI_RETENTION_LOGON_DAYS: 9 });
    expect(await date()).toEqual(before);
    expect((await left()).texts).toEqual(["high", "low"]);
  });
});

describe("a call is bounded", () => {
  test("a common act: 250,000 marks go in more than one call, the map with the first and the text with the last", async () => {
    const id = await insertText(ai, { org: "a", rating: "low", ageHours: 31 * DAY });
    await insertText(ai, { org: "kept", rating: "low", ageHours: 29 * DAY });
    await ai.query(
      `INSERT INTO event_marks (org_id, agent_id, event_id, class_uid, arrived_at, text_id)
       SELECT 'a', '00000000-0000-4000-8000-000000000001', gen_random_uuid(), 1007, now(), $1
         FROM generate_series(1, 249999)`,
      [id],
    );
    await superuser.query("ANALYZE ai.event_marks, ai.texts");
    const calls: Gone[] = [];
    for (;;) {
      const start = Date.now();
      const gone = await callAsIngest();
      expect(Date.now() - start).toBeLessThan(10_000);
      if (gone.texts + gone.maps + gone.marks === 0) break;
      calls.push(gone);
      expect(gone.marks).toBeLessThanOrEqual(200_000);
      expect(calls.length).toBeLessThan(60);
    }
    expect(calls.length).toBeGreaterThan(1);
    expect(calls[0]).toMatchObject({ texts: 0, maps: 1 });
    expect(calls.at(-1)?.texts).toBe(1);
    expect(calls.reduce((n, c) => n + c.marks, 0)).toBe(250_000);
    expect(await left()).toMatchObject({ texts: ["kept"], maps: ["kept"], event_marks: ["kept"] });
  });

  test("triage_ac_015 (called by the one-shot, a restored server's): what one call does not finish, the same start does", async () => {
    await insertText(ai, { org: "kept", rating: "low", ageHours: 29 * DAY });
    const seed = () =>
      ai.query(
        `INSERT INTO texts (org_id, act, class_uid, agent_id, event_id, event_time, arrived_at, text, kept_until)
         SELECT 'past', sha256(gen_random_uuid()::text::bytea), 1007, gen_random_uuid(), gen_random_uuid(),
                at, at, 'the text of a test', at
           FROM generate_series(1, 10500), (SELECT now() - interval '744 hours' AS at) t`,
      );
    await seed();
    expect((await callAsIngest()).texts).toBe(10_000);
    await seed();
    await oneShot();
    expect(await left()).toMatchObject({ texts: ["kept"], maps: ["kept"] });
  });

  test("a row that another transaction holds is left for the next call, and the rest goes", async () => {
    const held = await insertText(ai, { org: "held", rating: "low", ageHours: 31 * DAY });
    await insertText(ai, { org: "free", rating: "low", ageHours: 31 * DAY });
    await insertMark(ai, { org: "held-mark", ageHours: 31 * DAY });
    const other = await superuser.connect();
    try {
      await other.query("BEGIN");
      await other.query("SELECT 1 FROM ai.texts WHERE text_id = $1 FOR UPDATE", [held]);
      await other.query("SELECT 1 FROM ai.event_marks WHERE org_id = 'held-mark' FOR UPDATE");
      const start = Date.now();
      expect(await callAsIngest()).toMatchObject({ texts: 1, maps: 1, marks: 1 });
      expect(Date.now() - start).toBeLessThan(2000);
      expect(await left()).toMatchObject({
        texts: ["held"],
        maps: ["held"],
        event_marks: ["held", "held-mark"],
      });
      await other.query("ROLLBACK");
    } finally {
      other.release();
    }
    expect(await callAsIngest()).toMatchObject({ texts: 1, maps: 1, marks: 2 });
  });

  test("a mark or a map that another transaction holds keeps its text, and the call does not wait", async () => {
    const one = await insertText(ai, { org: "one", rating: "low", ageHours: 31 * DAY });
    const two = await insertText(ai, { org: "two", rating: "low", ageHours: 31 * DAY });
    const other = await superuser.connect();
    try {
      await other.query("BEGIN");
      await other.query("SELECT 1 FROM ai.event_marks WHERE text_id = $1 FOR UPDATE", [one]);
      await other.query("SELECT 1 FROM ai.maps WHERE text_id = $1 FOR UPDATE", [two]);
      const start = Date.now();
      expect(await callAsIngest()).toMatchObject({ texts: 0, maps: 1, marks: 1 });
      expect(Date.now() - start).toBeLessThan(2000);
      await other.query("ROLLBACK");
    } finally {
      other.release();
    }
    expect(await callAsIngest()).toMatchObject({ texts: 2, maps: 1, marks: 1 });
  });

  test("a table that another session holds fails the call in about 2 seconds, with its code", async () => {
    await insertText(ai, { org: "a", rating: "low", ageHours: 31 * DAY });
    const other = await superuser.connect();
    try {
      await other.query("BEGIN");
      await other.query("LOCK TABLE ai.texts IN ACCESS EXCLUSIVE MODE");
      const start = Date.now();
      await expect(callAsIngest()).rejects.toMatchObject({ code: "55P03" });
      expect(Date.now() - start).toBeLessThan(10_000);
      await other.query("ROLLBACK");
    } finally {
      other.release();
    }
    expect(await callAsIngest()).toMatchObject({ texts: 1 });
  });
});

describe("one text of an act in use (§Data contracts §2)", () => {
  test("an org has one text of an act that waits or is in use; another org has its own", async () => {
    const first = await insertText(ai, { org: "a", act: "x", rating: "low", ageHours: 31 * DAY });
    await expect(insertText(ai, { org: "a", act: "x" })).rejects.toMatchObject({
      code: "23505",
      constraint: "texts_one_in_use",
    });
    await insertText(ai, { org: "b", act: "x" });
    await insertText(ai, { org: "a", act: "y" });
    // The act asked again once its rating is 30 days old.
    await ai.query("UPDATE texts SET in_use = false WHERE text_id = $1", [first]);
    await insertText(ai, { org: "a", act: "x" });
    // A text that waits is in use, whatever is written.
    await expect(insertText(ai, { org: "c", inUse: false })).rejects.toMatchObject({
      code: "23514",
    });
  });
});
