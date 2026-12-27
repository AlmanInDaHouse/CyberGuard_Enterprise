import type pg from "pg";
import { afterEach, beforeEach, describe, expect, inject, test } from "vitest";
import { loadMigrateConfig } from "../../src/db/config.js";
import { runMigrations } from "../../src/db/migrate.js";
import { type Database, RETENTION, freshDatabase } from "./helpers/backends.js";
import {
  DAY,
  insertAct,
  insertCopy,
  insertMark,
  insertSwitch,
  insertText,
} from "./helpers/rows.js";

// triage_ac_023 (the key removed), the part of the one-shot (SPEC-039 §Data contracts §5,
// §Operational §9). The emails are ingest's, the page the dashboard's.

let db: Database;
let ai: pg.Pool;
let superuser: pg.Pool;

beforeEach(async () => {
  db = await freshDatabase(inject("stores"));
  ai = db.as("cg_ai");
  superuser = db.as("postgres");
});
afterEach(async () => {
  await db?.drop();
});

/** A start of the stack, with a key in `.env` or without one, and other periods when it gives them. */
const start = (hasKey: boolean | undefined, periods: Partial<typeof RETENTION> = {}) =>
  runMigrations(
    { ...RETENTION, ...periods, AI_TRIAGE_HAS_KEY: hasKey, AI_PG_URL: db.url("cg_ai_owner") },
    { waitMs: 20_000 },
  );

const removedAt = async (): Promise<Date | null> =>
  (
    await superuser.query<{ key_removed_at: Date | null }>(
      "SELECT key_removed_at FROM installation",
    )
  ).rows[0]?.key_removed_at ?? null;

interface Notice {
  kind: string;
  org_id: string | null;
  function: string;
  numbers: { deletion_day: string };
  created_at: Date;
  send_from: Date;
  withdrawn: boolean;
}
const notices = async (): Promise<Notice[]> =>
  (
    await superuser.query<Notice>(
      `SELECT kind, org_id, function, numbers, created_at, send_from,
              withdrawn_at IS NOT NULL AS withdrawn
         FROM notices ORDER BY notice_id`,
    )
  ).rows;

/** Moves the date and its notices back, as if the start had been so many days ago. */
async function ago(days: number): Promise<void> {
  await superuser.query(
    "UPDATE installation SET key_removed_at = key_removed_at - make_interval(hours => 24 * $1::integer)",
    [days],
  );
  await superuser.query(
    `UPDATE notices SET created_at = created_at - make_interval(hours => 24 * $1::integer),
                        send_from = send_from - make_interval(hours => 24 * $1::integer)`,
    [days],
  );
}

/** What goes 30 days after a removal, but the copies, which go within their hour. */
const KEPT = ["texts", "maps", "event_marks", "acts"];
const orgsLeft = async (table: string): Promise<string[]> =>
  (
    await superuser.query<{ org_id: string }>(
      `SELECT DISTINCT org_id FROM ${table} ORDER BY org_id`,
    )
  ).rows.map((row) => row.org_id);

const HOUR_MS = 3_600_000;
const DAY_MS = 24 * HOUR_MS;

describe("triage_ac_023 (the key removed): the one-shot", () => {
  test("triage_ac_023: a start with no key writes the date and the two notices, and a second start moves neither", async () => {
    await insertText(ai, { org: "kept", rating: "high" });
    await start(false);
    const date = await removedAt();
    expect(Math.abs(Date.now() - (date?.getTime() ?? 0))).toBeLessThan(5 * 60_000);
    const written = await notices();
    const deletion = new Date((date?.getTime() ?? 0) + 30 * DAY_MS);
    const day = deletion.toISOString().slice(0, 10);
    expect(written).toEqual([
      {
        kind: "key_removed",
        org_id: null,
        function: "triage",
        numbers: { deletion_day: day },
        created_at: date,
        send_from: date,
        withdrawn: false,
      },
      {
        kind: "deletion_near",
        org_id: null,
        function: "triage",
        numbers: { deletion_day: day },
        created_at: date,
        send_from: new Date(deletion.getTime() - 7 * DAY_MS),
        withdrawn: false,
      },
    ]);
    await start(false);
    expect(await removedAt()).toEqual(date);
    expect(await notices()).toEqual(written);
  });

  test("triage_ac_023: with nothing kept, or with a key, a start writes none", async () => {
    await start(false);
    // What is past its end is not kept.
    await insertText(ai, { org: "ended", rating: "low", ageHours: 31 * DAY });
    await start(false);
    expect(await removedAt()).toBeNull();
    await insertText(ai, { org: "kept", rating: "high" });
    await start(true);
    expect(await removedAt()).toBeNull();
    expect(await notices()).toEqual([]);
  });

  /** Of connections, whose period the operator set at 7 days. */
  const WEEK = { AI_RETENTION_NETWORK_DAYS: 7 };
  test.each([
    ["an act", () => insertAct(ai, { org: "kept", ageHours: 364 * DAY }), {}],
    [
      "an act of a class kept 7 days",
      () => insertAct(ai, { org: "kept", classUid: 4001, ageHours: 6 * DAY }),
      WEEK,
    ],
    ["a mark with no text", () => insertMark(ai, { org: "kept", ageHours: 29 * DAY }), {}],
  ])(
    "triage_ac_023: with only %s left, a start with no key writes the date and the two notices, and 31 days later it is gone",
    async (_what, insert, periods) => {
      await insert();
      await start(false, periods);
      expect(await removedAt()).not.toBeNull();
      expect((await notices()).map((n) => n.kind)).toEqual(["key_removed", "deletion_near"]);
      expect(await Promise.all(KEPT.map(orgsLeft))).toContainEqual(["kept"]);
      await ago(31);
      await start(false, periods);
      for (const table of KEPT) expect(await orgsLeft(table), table).toEqual([]);
    },
  );

  test.each([
    ["an act past its end", () => insertAct(ai, { org: "ended", ageHours: 365 * DAY + 1 }), {}],
    [
      "an act past the 7 days of its class",
      () => insertAct(ai, { org: "ended", classUid: 4001, ageHours: 7 * DAY + 1 }),
      WEEK,
    ],
    [
      "an act a year old of a class kept for ten",
      () => insertAct(ai, { org: "ended", ageHours: 365 * DAY + 1 }),
      { AI_RETENTION_PROCESS_DAYS: 3650 },
    ],
    ["a mark past its end", () => insertMark(ai, { org: "ended", ageHours: 30 * DAY + 1 }), {}],
    ["a copy within its hour", () => insertCopy(db.as("cg_api"), ai, { org: "asked" }), {}],
  ])(
    "triage_ac_023: with only %s, a start with no key writes nothing",
    async (_what, insert, periods) => {
      await insert();
      await start(false, periods);
      expect(await removedAt()).toBeNull();
      expect(await notices()).toEqual([]);
    },
  );

  test("triage_ac_023: 29 days later what was kept is there, what has its own end is not, and a start with a key clears the date", async () => {
    await insertText(ai, { org: "high", rating: "high", ageHours: DAY });
    await start(false);
    await ago(29);
    // It had arrived 2 days before the removal. No row's arrival can be moved: it is written as old.
    await insertText(ai, { org: "low", rating: "low", ageHours: 31 * DAY });
    await start(false);
    for (const table of ["texts", "maps", "event_marks"]) {
      expect(await orgsLeft(table), table).toEqual(["high"]);
    }
    await start(true);
    expect(await removedAt()).toBeNull();
    for (const table of ["texts", "maps", "event_marks"]) {
      expect(await orgsLeft(table), table).toEqual(["high"]);
    }
  });

  test("triage_ac_023: 10 days later a start with a key withdraws the second notice too, and a later removal has two of its own", async () => {
    await insertText(ai, { org: "kept", rating: "high" });
    await start(false);
    await ago(10);
    await start(true);
    expect(await removedAt()).toBeNull();
    const second = (await notices()).find((n) => n.kind === "deletion_near");
    expect(second).toMatchObject({ withdrawn: true });
    expect(second?.send_from.getTime()).toBeGreaterThan(Date.now());
    // A start with a key again changes nothing.
    const before = await notices();
    await start(true);
    expect(await notices()).toEqual(before);

    await start(false);
    const after = await notices();
    expect(after.map((n) => [n.kind, n.withdrawn]).slice(2)).toEqual([
      ["key_removed", false],
      ["deletion_near", false],
    ]);
  });

  /** The deletion fails until what this gives is called. */
  const deletionFails = async (): Promise<() => Promise<unknown>> => {
    await superuser.query("ALTER FUNCTION ai.delete_expired() RENAME TO delete_expired_away");
    return () =>
      superuser.query("ALTER FUNCTION ai.delete_expired_away() RENAME TO delete_expired");
  };

  test("triage_ac_023: 29 days later a start with a key clears the date and withdraws both notices, though the deletion fails", async () => {
    await insertText(ai, { org: "kept", rating: "high" });
    await start(false);
    await ago(29);
    const works = await deletionFails();
    await expect(start(true)).rejects.toThrow("delete_expired");
    expect(await removedAt()).toBeNull();
    expect((await notices()).map((n) => n.withdrawn)).toEqual([true, true]);
    // So nothing goes on the thirtieth day.
    await works();
    await start(true);
    expect(await orgsLeft("texts")).toEqual(["kept"]);
  });

  test("triage_ac_023: 31 days later a start with a key waits for the deletion, and one that fails leaves the date", async () => {
    await insertText(ai, { org: "kept", rating: "high" });
    await start(false);
    await ago(31);
    const works = await deletionFails();
    await expect(start(true)).rejects.toThrow("delete_expired");
    expect(await removedAt()).not.toBeNull();
    expect((await notices()).map((n) => n.withdrawn)).toEqual([false, false]);
    await works();
    await start(true);
    expect(await removedAt()).toBeNull();
    for (const table of KEPT) expect(await orgsLeft(table), table).toEqual([]);
  });

  test("triage_ac_023: 31 days later a start with no key leaves nothing of what is kept, and the switches and the usage stay", async () => {
    await insertSwitch(db.as("cg_api"), { org: "kept" });
    await insertText(ai, { org: "kept", rating: "high" });
    await insertAct(ai, { org: "kept" });
    await ai.query(
      "INSERT INTO usage (org_id, function, day, texts) VALUES ('kept', 'triage', current_date, 1)",
    );
    await start(false);
    await ago(31);
    await start(false);
    for (const table of KEPT) expect(await orgsLeft(table), table).toEqual([]);
    for (const table of ["switches", "usage"]) {
      expect(await orgsLeft(table), table).toEqual(["kept"]);
    }
  });

  test("triage_ac_023: 31 days later a start with a key leaves nothing of what was kept too, clears the date and withdraws both notices", async () => {
    await insertSwitch(db.as("cg_api"), { org: "kept" });
    await insertText(ai, { org: "kept", rating: "high" });
    await insertMark(ai, { org: "kept" });
    await insertAct(ai, { org: "kept" });
    await start(false);
    await ago(31);
    await start(true);
    for (const table of KEPT) expect(await orgsLeft(table), table).toEqual([]);
    expect(await orgsLeft("switches")).toEqual(["kept"]);
    expect(await removedAt()).toBeNull();
    expect((await notices()).map((n) => [n.kind, n.withdrawn])).toEqual([
      ["key_removed", true],
      ["deletion_near", true],
    ]);
    // What is kept from then on stays.
    await insertText(ai, { org: "new", rating: "high" });
    await start(true);
    expect(await orgsLeft("texts")).toEqual(["new"]);
  });

  test("triage_ac_023: a start that nobody told whether there is a key leaves the date as it is", async () => {
    await insertText(ai, { org: "kept", rating: "high" });
    await start(undefined);
    expect(await removedAt()).toBeNull();
    await start(false);
    const date = await removedAt();
    await start(undefined);
    expect(await removedAt()).toEqual(date);
  });
});

describe("AI_TRIAGE_HAS_KEY, as the compose writes it", () => {
  const url = "postgres://cg_ai_owner@postgres:5432/cyberguard";
  test.each([
    ["true", true],
    ["", false],
    [undefined, undefined],
  ])("%j is %j", (value, told) => {
    const env = { AI_PG_URL: url, ...(value === undefined ? {} : { AI_TRIAGE_HAS_KEY: value }) };
    expect(loadMigrateConfig(env).AI_TRIAGE_HAS_KEY).toBe(told);
  });
  test("anything else is refused by name, and never quoted: it could be the key", () => {
    const load = () =>
      loadMigrateConfig({ AI_PG_URL: url, AI_TRIAGE_HAS_KEY: "a-key-of-the-tests" });
    expect(load).toThrow('AI_TRIAGE_HAS_KEY: must be "true" or empty');
    expect(load).not.toThrow(/a-key-of-the-tests/);
  });
});
