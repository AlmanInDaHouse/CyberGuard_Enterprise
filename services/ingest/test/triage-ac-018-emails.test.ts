import { type AddressInfo, type Socket, createServer } from "node:net";
import type pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, inject, test, vi } from "vitest";
import { createNoticeRound, startAiNotices } from "../src/ai/notices.js";
import { aiNoticeText } from "../src/notify/ai-notice.js";
import { startIngest } from "../src/server.js";
import { insertNotice, migrateAi, relayAt, runtimeConfig } from "./helpers/ai.js";
import { type RuntimePostgres, startRuntimePostgres } from "./helpers/runtime-postgres.js";
import {
  type DatabaseClock,
  type SentNotices,
  bothChannels,
  databaseClock,
  insertAgent,
} from "./helpers/silence.js";
import { seedOfficeSpawn } from "./helpers/soar.js";

// triage_ac_018, and what triage_ac_023 says of the two emails of a removed key: SPEC-039
// §Operational §9. The rounds run as ingest's runtime role on the bundle's Postgres with the schema
// `ai`, whose notices the superuser writes; the database's clock is the test's.

const NOON = "2027-01-12T12:00:00Z";

let stack: RuntimePostgres;
let clock: DatabaseClock;
/** As the runtime role. */
let runtime: pg.Pool;
let owner: pg.Pool;

beforeAll(async () => {
  stack = await startRuntimePostgres(inject("ingestConfig"));
  await migrateAi(stack);
  clock = await databaseClock(stack.superPool);
  runtime = clock.through(stack.runtime.INGEST_PG_URL);
  owner = stack.superPool;
}, 240_000);
beforeEach(async () => {
  await owner.query("DELETE FROM ai.notices; DELETE FROM ai_notice_sends");
  await clock.set(NOON);
});
afterAll(async () => {
  await runtime?.end();
  await stack?.stop();
});

const DELETION = { deletion_day: "2027-02-11" };
const SPENDING = { month: "2027-01", amount: "50.00", currency: "EUR" };

/** `minutes` after noon. */
const at = (minutes: number): string => new Date(Date.parse(NOON) + minutes * 60_000).toISOString();

/** The rounds of one process of ingest, a minute apart on the database's clock. */
function ingest(sent: SentNotices, pool = runtime) {
  if (sent.notify.email === undefined) throw new Error("no email");
  const round = createNoticeRound(pool, sent.notify, sent.notify.email);
  return async (minute: number): Promise<void> => {
    await clock.set(at(minute));
    await round(() => false);
  };
}

/** What became of each notice, by its id. */
async function sends(): Promise<Record<string, { last_error: string | null; ended: string }>> {
  const r = await owner.query<{ id: string; last_error: string | null; ended: string }>(
    `SELECT notice_id::text AS id, last_error,
            CASE WHEN sent_at IS NOT NULL THEN 'sent' WHEN given_up_at IS NOT NULL THEN 'given up'
                 ELSE 'open' END AS ended
       FROM ai_notice_sends ORDER BY notice_id`,
  );
  return Object.fromEntries(r.rows.map(({ id, ...rest }) => [id, rest]));
}

const KEEPING =
  "Putting the key back and starting the server again before that day keeps it. What reaches the end of its own period sooner is deleted at that end.";
const EMAILS: [kind: string, numbers: unknown, subject: string, text: string[]][] = [
  [
    "amount_passed",
    SPENDING,
    "[CyberGuard] AI triage: the month's spending passed the amount set",
    [
      "The AI triage's spending of the month has passed the amount that an admin set.",
      "",
      "Function: AI triage",
      "Time:     2027-01-12 12:03 UTC",
      "Month:    2027-01 (UTC)",
      "Amount:   50.00 EUR",
      "",
      "Nothing has stopped. The dashboard's page AI shows the spending.",
    ],
  ],
  [
    "key_refused",
    {},
    "[CyberGuard] AI triage: the key is refused, or the account has no credit",
    [
      "The vendor of the AI triage refuses its key, or the vendor's account has no credit.",
      "",
      "Function: AI triage",
      "Time:     2027-01-12 12:03 UTC",
      "",
      "The triage tries again each hour. New events wait for their mark for a day at most. Detection, the alerts and their notices go on.",
    ],
  ],
  [
    "model_changed",
    {},
    "[CyberGuard] AI triage: the model has changed",
    [
      "The daily check found that the model of the AI triage has changed: it answers with another name, or rates the check's invented events in another way.",
      "",
      "Function: AI triage",
      "Time:     2027-01-12 12:03 UTC",
      "",
      "The triage goes on. Its marks change no alert and close nothing. The dashboard's page AI says since when.",
    ],
  ],
  [
    "key_removed",
    DELETION,
    "[CyberGuard] AI triage: the key was removed",
    [
      "The server started with no key of the AI triage. What the triage kept will be deleted.",
      "",
      "Function: AI triage",
      "Time:     2027-01-12 12:03 UTC",
      "Deletion: 2027-02-11 (UTC)",
      "",
      KEEPING,
    ],
  ],
  [
    "deletion_near",
    DELETION,
    "[CyberGuard] AI triage: what was kept is about to be deleted",
    [
      "The key of the AI triage is still missing, and what the triage kept will be deleted.",
      "",
      "Function: AI triage",
      "Time:     2027-01-12 12:03 UTC",
      "Deletion: 2027-02-11 (UTC)",
      "",
      KEEPING,
    ],
  ],
];

describe("the five", () => {
  test.each(EMAILS)(
    "triage_ac_018 (%s): sent once, not before its time, and not again after a restart",
    async (kind, numbers, subject, text) => {
      const id = await insertNotice(owner, { kind, numbers, sendFrom: at(3) });
      const limits: number[] = [];
      const sent = bothChannels({ limits });
      const minute = ingest(sent);
      for (const n of [0, 1, 2]) await minute(n);
      expect(sent.emails).toEqual([]);
      expect(await sends()).toEqual({});
      await minute(3);
      // Ingest starts again before the next minute's read, and reads again and again.
      const later = ingest(sent);
      for (const n of [3, 4, 5, 2000]) await later(n);
      expect(sent.emails).toEqual([
        {
          from: "soc-noreply@cyberguard.test",
          to: "soc-team@cyberguard.test",
          subject,
          text: text.join("\n"),
        },
      ]);
      expect(limits).toEqual([15_000]);
      expect(await sends()).toEqual({ [id]: { last_error: null, ended: "sent" } });
      // By email alone, and a success writes no line.
      expect(sent.posts).toEqual([]);
      expect(sent.failures).toEqual([]);
    },
  );

  test("triage_ac_018 (five at once): each in its own email, the oldest first", async () => {
    for (const [i, [kind, numbers]] of EMAILS.entries()) {
      await insertNotice(owner, { kind, numbers, sendFrom: at(-i) });
    }
    const sent = bothChannels();
    await ingest(sent)(0);
    expect(sent.emails.map((m) => m.subject)).toEqual(EMAILS.map((e) => e[2]).reverse());
  });
});

describe("what an email may hold", () => {
  const row = (kind: string, numbers: unknown) => ({
    kind,
    function: "triage",
    at: "2027-01-12 12:00",
    numbers,
  });

  test.each<[string, ReturnType<typeof row>]>([
    ["a month that is a name", row("amount_passed", { ...SPENDING, month: "HOST-01" })],
    ["a month with a line after it", row("amount_passed", { ...SPENDING, month: "2027-01\nHOST" })],
    ["an amount with words", row("amount_passed", { ...SPENDING, amount: "50 by HOST-01" })],
    ["another currency", row("amount_passed", { ...SPENDING, currency: "HOST" })],
    ["no numbers", row("amount_passed", {})],
    ["a day that is none", row("key_removed", { deletion_day: "2027-02-31" })],
    ["a day with a name", row("deletion_near", { deletion_day: "2027-02-11 HOST-01" })],
    ["a kind of no email", row("HOST-01", {})],
    ["a function of no name", { ...row("key_refused", {}), function: "HOST-01" }],
    ["numbers that are none", row("deletion_near", null)],
  ])("triage_ac_018 (its text): %s gives no email", (_, notice) => {
    expect(aiNoticeText(notice)).toBeNull();
  });

  test("triage_ac_018 (its text): what else a notice holds is not said, and an amount may be a number", () => {
    const extra = { ...SPENDING, amount: 50, hostname: "HOST-01", said: "the vendor's words" };
    const text = aiNoticeText(row("amount_passed", extra))?.text;
    expect(text).toContain("Amount:   50 EUR");
    expect(text).not.toMatch(/HOST-01|vendor/);
  });

  test("triage_ac_018 (its text): one that cannot be read is never sent, is one line, and holds back no other", async () => {
    const numbers = { ...SPENDING, month: "HOST-01" };
    const bad = await insertNotice(owner, { kind: "amount_passed", numbers, sendFrom: at(-1) });
    const good = await insertNotice(owner, { kind: "key_refused", sendFrom: at(0) });
    const sent = bothChannels();
    const minute = ingest(sent);
    for (const n of [0, 1, 2]) await minute(n);
    expect(sent.emails.map((m) => m.subject)).toEqual([EMAILS[1]?.[2]]);
    expect(sent.failures).toEqual([{ notice_id: bad }]);
    expect(await sends()).toEqual({
      [bad]: { last_error: "unreadable", ended: "given up" },
      [good]: { last_error: null, ended: "sent" },
    });
  });
});

describe("the relay down", () => {
  const failing = (code: string) =>
    Object.assign(new Error("no route to soc-team@cyberguard.test"), { code });

  test("triage_ac_018 (the relay down): tried again each minute, one line for each cause, and sent once when it is back", async () => {
    const id = await insertNotice(owner, { kind: "key_refused", sendFrom: at(0) });
    let error: Error | null = failing("ECONNREFUSED");
    let tries = 0;
    const sent = bothChannels({
      onSend: async () => {
        tries += 1;
        if (error !== null) throw error;
      },
    });
    let minute = ingest(sent);
    for (const n of [0, 1, 2]) await minute(n);
    error = failing("ETIMEDOUT");
    await minute(3);
    // Ingest starts again: what it said of the same cause is not said again.
    minute = ingest(sent);
    await minute(4);
    expect(tries).toBe(5);
    expect(sent.failures).toEqual([
      { channel: "email", code: "ECONNREFUSED", notice_id: id },
      { channel: "email", code: "ETIMEDOUT", notice_id: id },
    ]);
    expect(await sends()).toEqual({ [id]: { last_error: "ETIMEDOUT", ended: "open" } });

    error = null;
    for (const n of [5, 6, 7]) await minute(n);
    expect(sent.emails).toHaveLength(1);
    expect(tries).toBe(6);
    expect(await sends()).toEqual({ [id]: { last_error: null, ended: "sent" } });
  });

  test("triage_ac_018 (the relay down): for a day from the first try, and no longer", async () => {
    const DAY = 24 * 60;
    const id = await insertNotice(owner, { kind: "key_refused", sendFrom: at(-600) });
    let tries = 0;
    const sent = bothChannels({
      onSend: async () => {
        tries += 1;
        throw failing("ECONNREFUSED");
      },
    });
    const minute = ingest(sent);
    for (const n of [0, 60, DAY - 1]) await minute(n);
    expect(tries).toBe(3);
    for (const n of [DAY, DAY + 1, DAY + 60]) await minute(n);
    expect(tries).toBe(3);
    expect(sent.failures).toEqual([
      { channel: "email", code: "ECONNREFUSED", notice_id: id },
      { channel: "email", code: "ECONNREFUSED", notice_id: id },
    ]);
    expect(await sends()).toEqual({ [id]: { last_error: "ECONNREFUSED", ended: "given up" } });
  });

  test("triage_ac_018 (the relay down): one that the relay refuses holds back no other", async () => {
    for (let i = 0; i < 12; i++) {
      await insertNotice(owner, { kind: "model_changed", sendFrom: at(-20 + i) });
    }
    const sent = bothChannels({
      onSend: async (message) => {
        if (message.subject.includes("model")) throw failing("EENVELOPE");
      },
    });
    const minute = ingest(sent);
    await minute(0);
    await insertNotice(owner, { kind: "key_refused", sendFrom: at(1) });
    await minute(1);
    expect(sent.emails.map((m) => m.subject)).toEqual([EMAILS[1]?.[2]]);
  });
});

describe("more than a round takes", () => {
  test("triage_ac_018 (the relay down): with more notices than a round tries, each has its turn", async () => {
    for (let i = 0; i < 12; i++) {
      await insertNotice(owner, { kind: "model_changed", sendFrom: at(-20 + i) });
    }
    const tries = new Map<string, number>();
    const sent = bothChannels({
      onSend: async (message) => {
        // Each has a time of its own.
        tries.set(message.text, (tries.get(message.text) ?? 0) + 1);
        throw Object.assign(new Error("down"), { code: "ECONNREFUSED" });
      },
    });
    const minute = ingest(sent);
    // The test's clock stands still in a round, and of those tried at one moment the oldest notice
    // goes first: the last two have their second turn in the fourth round.
    for (const n of [0, 1, 2, 3]) await minute(n);
    expect(tries.size).toBe(12);
    expect(Math.min(...tries.values())).toBe(2);
  });
});

describe("once", () => {
  /** The runtime pool, whose statement that records a send does as `fault` says. */
  function faulty(fault: () => boolean): pg.Pool {
    return {
      query: async (text: string, values?: unknown[]) => {
        if (text.includes("SET sent_at") && fault()) {
          throw Object.assign(new Error("lost"), { code: "57P01" });
        }
        return runtime.query(text, values);
      },
    } as unknown as pg.Pool;
  }

  test("triage_ac_018 (once): a send that could not be recorded is recorded later, and not sent twice", async () => {
    const id = await insertNotice(owner, { kind: "key_refused", sendFrom: at(0) });
    let broken = true;
    const sent = bothChannels();
    const minute = ingest(
      sent,
      faulty(() => broken),
    );
    await expect(minute(0)).rejects.toMatchObject({ code: "57P01" });
    await expect(minute(1)).rejects.toMatchObject({ code: "57P01" });
    broken = false;
    for (const n of [2, 3]) await minute(n);
    expect(sent.emails).toHaveLength(1);
    expect(await sends()).toEqual({ [id]: { last_error: null, ended: "sent" } });
  });

  test("triage_ac_018 (once): ingest that died between a send and its record sends it again, rather than never", async () => {
    const id = await insertNotice(owner, {
      kind: "deletion_near",
      numbers: DELETION,
      sendFrom: NOON,
    });
    const sent = bothChannels();
    await expect(
      ingest(
        sent,
        faulty(() => true),
      )(0),
    ).rejects.toMatchObject({ code: "57P01" });
    const next = ingest(sent);
    for (const n of [1, 2, 3]) await next(n);
    expect(sent.emails).toHaveLength(2);
    expect(await sends()).toEqual({ [id]: { last_error: null, ended: "sent" } });
  });

  test("triage_ac_018 (once): one a week past its time is not sent, as when a relay is configured later", async () => {
    const WEEK = 7 * 24 * 60;
    await insertNotice(owner, { kind: "key_refused", sendFrom: at(-WEEK) });
    await insertNotice(owner, { kind: "model_changed", sendFrom: at(1 - WEEK) });
    const sent = bothChannels();
    await ingest(sent)(0);
    expect(sent.emails.map((m) => m.subject)).toEqual([EMAILS[2]?.[2]]);
  });
});

describe("a removed key", () => {
  test("triage_ac_023 (its emails): one at the removal, the other 7 days before the deletion, once each", async () => {
    const DAY = 24 * 60;
    await insertNotice(owner, { kind: "key_removed", numbers: DELETION, sendFrom: at(0) });
    await insertNotice(owner, { kind: "deletion_near", numbers: DELETION, sendFrom: at(23 * DAY) });
    const sent = bothChannels();
    const minute = ingest(sent);
    for (const n of [0, 1, 10 * DAY, 23 * DAY - 1]) await minute(n);
    expect(sent.emails.map((m) => m.subject)).toEqual([EMAILS[3]?.[2]]);
    for (const n of [23 * DAY, 23 * DAY + 1, 30 * DAY]) await minute(n);
    expect(sent.emails.map((m) => m.subject)).toEqual([EMAILS[3]?.[2], EMAILS[4]?.[2]]);
  });

  test("triage_ac_023 (its emails): a notice withdrawn is never sent, also when it was tried or is due in the same round", async () => {
    const withdraw = (id: string) =>
      owner.query("UPDATE ai.notices SET withdrawn_at = now() WHERE notice_id = $1", [id]);
    const early = await insertNotice(owner, {
      kind: "deletion_near",
      numbers: DELETION,
      sendFrom: at(10),
    });
    const down = Object.assign(new Error("down"), { code: "ECONNREFUSED" });
    let refusing = true;
    let second = "";
    const sent = bothChannels({
      onSend: async (message) => {
        if (refusing) throw down;
        // While another is being sent.
        if (message.subject === EMAILS[1]?.[2]) await withdraw(second);
      },
    });
    const minute = ingest(sent);
    await minute(5);
    await withdraw(early);
    await minute(10);
    expect(sent.failures).toEqual([]);

    const tried = await insertNotice(owner, { kind: "model_changed", sendFrom: at(11) });
    await minute(11);
    expect(sent.failures).toHaveLength(1);
    await withdraw(tried);
    refusing = false;
    await insertNotice(owner, { kind: "key_refused", sendFrom: at(12) });
    second = await insertNotice(owner, { kind: "model_changed", sendFrom: at(13) });
    // The day of tries of the one that failed ends too, and nobody gave it up.
    for (const n of [13, 14, 2 * 24 * 60]) await minute(n);
    expect(sent.emails.map((m) => m.subject)).toEqual([EMAILS[1]?.[2]]);
    expect(sent.failures).toHaveLength(1);
  });
});

describe("beside detection", () => {
  const soon = { timeout: 20_000, interval: 50 };
  interface Line {
    msg: string;
    code?: string;
  }
  /** Ingest with one minute's round after another every 250 ms, on the real clock. */
  async function start(relay: Parameters<typeof relayAt>[0] | null) {
    const lines: Line[] = [];
    const server = await startIngest(
      runtimeConfig(stack, {
        ...(relay === null ? {} : relayAt(relay)),
        INGEST_DETECT_INTERVAL_MS: 500,
      }),
      {
        aiIntervalMs: 250,
        appLogStream: { write: (line) => lines.push(JSON.parse(line) as Line) },
      },
    );
    return { server, lines };
  }
  /** An event that a rule matches, of a computer of an org of its own. */
  async function matched(org: string): Promise<void> {
    const agentId = await insertAgent(owner, { ago: 1, orgId: org });
    await seedOfficeSpawn(stack.runtime, org, agentId);
  }
  const alerts = async (org: string) =>
    (await owner.query("SELECT 1 FROM alerts WHERE org_id = $1", [org])).rows.length;

  test("triage_ac_018 (detection): with a relay that never answers, an event has its alert while the emails wait", async () => {
    // It takes a connection and says nothing: a send ends at the greeting's limit, 5 s.
    const sockets = new Set<Socket>();
    const mute = createServer((socket) => sockets.add(socket));
    await new Promise<void>((resolve) => mute.listen({ host: "127.0.0.1", port: 0 }, resolve));
    const org = `ai-emails-${Date.now()}`;
    const now = new Date().toISOString();
    for (let i = 0; i < 3; i++) {
      await insertNotice(owner, { kind: "key_refused", sendFrom: now });
    }
    const { server, lines } = await start((mute.address() as AddressInfo).port);
    try {
      await vi.waitFor(() => expect(sockets.size).toBe(1), soon);
      // The first email is waiting from here on.
      await matched(org);
      await vi.waitFor(async () => expect(await alerts(org)).toBe(1), soon);
      // The round takes 15 s, three sends of 5: detection did not wait for it.
      const failed = Object.values(await sends()).filter((s) => s.last_error !== null);
      expect(failed.length).toBeLessThan(3);
      // It is tried again, and nothing of it fails ingest.
      await vi.waitFor(async () => {
        expect(Object.values(await sends()).filter((s) => s.last_error !== null).length).toBe(3);
      }, soon);
      expect(Object.values(await sends()).every((s) => s.ended === "open")).toBe(true);
      expect(lines.filter((l) => l.msg.startsWith("ai_"))).toEqual([]);
    } finally {
      for (const socket of sockets) socket.destroy();
      await server.close();
      mute.close();
    }
  });

  test("triage_ac_018 (no relay): none is sent, nothing is tried and nothing fails", async () => {
    await insertNotice(owner, { kind: "key_refused", sendFrom: new Date().toISOString() });
    const org = `ai-no-relay-${Date.now()}`;
    await matched(org);
    const { server, lines } = await start(null);
    try {
      await vi.waitFor(async () => expect(await alerts(org)).toBe(1), soon);
      await new Promise((resolve) => setTimeout(resolve, 1000));
    } finally {
      await server.close();
    }
    expect(await sends()).toEqual({});
    expect(lines.filter((l) => l.msg.startsWith("ai_"))).toEqual([]);
  });

  test("triage_ac_018 (no relay): a webhook alone gets no notice", async () => {
    await insertNotice(owner, { kind: "key_refused", sendFrom: NOON });
    const { notify, posts } = bothChannels();
    const { email: _, ...webhookAlone } = notify;
    const task = startAiNotices(runtime, webhookAlone, { info: () => {}, error: () => {} }, 50);
    await new Promise((resolve) => setTimeout(resolve, 300));
    await task.stop();
    expect(posts).toEqual([]);
    expect(await sends()).toEqual({});
  });
});
