import type pg from "pg";
import { afterEach, beforeEach, describe, expect, inject, it } from "vitest";
import type { RateReply } from "../../src/link/index.js";
import { createPool, inTransaction } from "../../src/reader/pool.js";
import { endNoRoom, endOverdue } from "../../src/reader/waiting.js";
import { AskKit, CONFIG, answer, word } from "./asking-kit.js";
import { pgUrl } from "./helpers/backends.js";
import { HOUR, RECIPIENT, SECOND, newOrg } from "./reader-kit.js";

// What the two halves of the reader write in the same rows: who waits for whom, and what a write
// becomes whose word is lost or late (SPEC-039 §Operational §2, §5 and §6).

let ask: AskKit;
let org: string;
beforeEach(async () => {
  ask = await AskKit.start(inject("stores"));
  org = newOrg();
  await ask.kit.switch(org, ask.kit.clock - 3 * HOUR);
  await ask.look();
});
afterEach(async () => {
  await ask?.stop();
});

/** What `work` gives, or `waits` when it has not ended in 2 seconds. */
const orWaits = async <T>(work: Promise<T>): Promise<T | "waits"> => {
  let timer: NodeJS.Timeout | undefined;
  const late = new Promise<"waits">((resolve) => {
    timer = setTimeout(() => resolve("waits"), 2 * SECOND);
  });
  try {
    return await Promise.race([work, late]);
  } finally {
    clearTimeout(timer);
  }
};

/** Holds a text's row as a transaction that is writing it does, until `work` has ended. */
const holding = async <T>(textId: string, work: () => Promise<T>): Promise<T> => {
  const holder = await ask.kit.super.connect();
  try {
    await holder.query("BEGIN");
    await holder.query("SELECT 1 FROM ai.texts WHERE text_id = $1 FOR NO KEY UPDATE", [textId]);
    return await work();
  } finally {
    await holder.query("ROLLBACK");
    holder.release();
  }
};

const reasons = async (of = org) =>
  Object.fromEntries(
    Object.entries(await ask.texts(of)).map(([text, row]) => [text, row.reason ?? row.state]),
  );

describe("triage_ac_011 (no two transactions of the reader wait for each other)", () => {
  // A transaction that turns an org off holds that org's texts, and a batch of another org ends texts of
  // every org: each could hold what the other wants.
  it("triage_ac_011 (what ends texts of every org): a row that another transaction holds is left for the next look", async () => {
    const at = ask.kit.clock - 25 * HOUR;
    const held = await ask.wait(org, "held", { arrived: at });
    await ask.wait(org, "old", { arrived: at });
    await ask.wait(org, "new");
    expect(await holding(held, () => orWaits(endOverdue(ask.pool, ask.now())))).toBe(1);
    expect(await reasons()).toEqual({ held: "waiting", old: "waited_too_long", new: "waiting" });
    expect(await endOverdue(ask.pool, ask.now())).toBe(1);

    const oldest = await ask.wait(org, "oldest", { arrived: ask.kit.clock - 2 * HOUR });
    await ask.wait(org, "older", { arrived: ask.kit.clock - HOUR });
    expect(await holding(oldest, () => orWaits(endNoRoom(ask.pool, ask.now(), 1)))).toBe(1);
    expect(await reasons()).toMatchObject({ oldest: "waiting", older: "no_room", new: "waiting" });
    expect(await endNoRoom(ask.pool, ask.now(), 1)).toBe(1);
    expect((await reasons()).oldest).toBe("no_room");
  });
});

describe("triage_ac_016 (one text is counted once)", () => {
  /** PostgreSQL commits the first transaction that `ofText` begins, and its word is lost. */
  const loseTheFirstCommit = () => {
    const { connect } = ask.pool;
    let lost = 0;
    ask.pool.connect = async function (this: pg.Pool, ...given: unknown[]) {
      // The pool's own queries give it a callback.
      if (given.length > 0) return Reflect.apply(connect, this, given);
      const client: pg.PoolClient = await Reflect.apply(connect, this, []);
      return new Proxy(client, {
        get(target, name) {
          if (name === "query") {
            return async (text: string, values?: unknown[]) => {
              const result = await target.query(text, values);
              if (text === "COMMIT" && lost === 0) {
                lost += 1;
                throw Object.assign(new Error("cut"), { code: "ECONNRESET" });
              }
              return result;
            };
          }
          const value = Reflect.get(target, name);
          return typeof value === "function" ? value.bind(target) : value;
        },
      });
    } as never;
    return {
      lost: () => lost,
      restore: () => {
        ask.pool.connect = connect;
      },
    };
  };

  it.each([
    ["an answer", answer(0.8), { rating: "high", reason: null }],
    ["a bad answer", word("bad_answer"), { rating: null, reason: "bad_answer" }],
    ["a refused text", word("vendor_refused"), { rating: null, reason: "vendor_refused" }],
  ] as [string, RateReply, object][])(
    "triage_ac_016 (%s whose commit is lost on its way back): it is written again and counted once",
    async (_, reply, row) => {
      await ask.wait(org, "text");
      ask.sender.reply = () => reply;
      const commits = loseTheFirstCommit();
      try {
        await ask.askAll();
      } finally {
        commits.restore();
      }
      expect(commits.lost()).toBe(1);
      expect(ask.sender.asked).toHaveLength(1);
      expect((await ask.texts(org)).text).toMatchObject(row);
      expect(await ask.usage(org)).toMatchObject([{ texts: 1 }]);
    },
  );

  it("triage_ac_016 (an answer that PostgreSQL takes hours later, on another day): it is of the day and the moment that it came", async () => {
    // A quarter to midnight, UTC, of a day that has passed.
    ask.kit.clock = Math.floor(ask.kit.clock / (24 * HOUR)) * 24 * HOUR - HOUR / 4;
    await ask.kit.switch(org, ask.kit.clock - HOUR);
    await ask.look();
    await ask.wait(org, "text");
    const came = ask.now();
    const { connect } = ask.pool;
    let away = 0;
    ask.sender.reply = () => {
      ask.pool.connect = function (this: pg.Pool, ...given: unknown[]) {
        const [done] = given as [((err: Error) => void)?];
        const error = new Error("away");
        // The look for a next text comes first, at the moment of the answer. The write is a
        // transaction, which awaits its connection, and from then on each try is an hour later.
        if (done === undefined || away > 0) {
          away += 1;
          ask.kit.clock += HOUR;
          if (away === 3) ask.pool.connect = connect;
        }
        return done === undefined ? Promise.reject(error) : done(error);
      } as never;
      return answer(0.8);
    };
    try {
      await ask.asking.fill().catch(() => {});
      await ask.asking.settled();
    } finally {
      ask.pool.connect = connect;
    }
    expect(ask.kit.clock).toBeGreaterThan(came.getTime() + HOUR);
    const { rows } = await ask.kit.super.query(
      "SELECT answered_at, ended_at FROM ai.texts WHERE org_id = $1",
      [org],
    );
    expect(rows).toEqual([{ answered_at: came, ended_at: came }]);
    expect(await ask.usage(org)).toMatchObject([
      { day: came.toISOString().slice(0, 10), texts: 1 },
    ]);
  });

  /** PostgreSQL does not take the next `times` counts, once `asked` texts have gone. */
  const awayForTheCount = (times: number, asked: number) => {
    const { query } = ask.pool;
    let left = times;
    ask.pool.query = function (this: pg.Pool, ...given: unknown[]) {
      const counts = /INSERT INTO ai\.usage/.test(String(given[0]));
      if (counts && left > 0 && ask.sender.asked.length >= asked) {
        left -= 1;
        return Promise.reject(Object.assign(new Error("away"), { code: "ECONNREFUSED" }));
      }
      return Reflect.apply(query, this, given);
    } as never;
  };

  it("triage_ac_016 (the day's check, with PostgreSQL away in its midst): its 12 texts are counted, each once", async () => {
    awayForTheCount(2, 3);
    const daily = ask.daily();
    await expect(daily.turn()).rejects.toThrow("away");
    await expect(daily.turn()).rejects.toThrow("away");
    expect(await daily.turn()).toBe("reference");
    expect(ask.sender.asked).toHaveLength(12);
    expect(await ask.usage(org)).toMatchObject([{ texts: 12, input: 12 * 700 }]);
  });

  it("triage_ac_016 (a bad answer to the day's check, with PostgreSQL away): it is counted, and its event is asked again in an hour and not at the next look", async () => {
    awayForTheCount(1, 1);
    ask.sender.reply = () => word("bad_answer");
    const daily = ask.daily();
    await expect(daily.turn()).rejects.toThrow("away");
    expect(await daily.turn()).toBe("waits");
    expect(ask.sender.asked).toHaveLength(1);
    expect(await ask.usage(org)).toMatchObject([{ texts: 1, estimated: 1 }]);
    ask.kit.clock += HOUR;
    expect(await daily.turn()).toBe("waits");
    expect(ask.sender.asked).toHaveLength(2);
  });
});

describe("triage_ac_005 (changed, said of a recipient that is no longer the one confirmed)", () => {
  it("triage_ac_005 (an admin confirmed another while the text was on its way): the function stays on for the new one", async () => {
    await ask.wait(org, "of before");
    let say: (reply: RateReply) => void = () => {};
    ask.sender.reply = () =>
      new Promise((resolve) => {
        say = resolve;
      });
    expect(await ask.asking.fill()).toBe(1);

    const other = { ...RECIPIENT, model: "other-model" };
    // The reader hears that the sender is another's, the page shows it, and an admin confirms it.
    ask.sender.config_ = { ...CONFIG, ...other };
    await ask.look();
    ask.kit.clock += SECOND;
    await ask.kit.switch(org, ask.kit.clock, { recipient: other });
    await ask.look();
    await ask.wait(org, "of after");
    say(word("changed"));
    await ask.asking.settled();

    expect((await ask.kit.cursor(org))?.active).toBe(true);
    expect(await reasons()).toEqual({ "of before": "turned_off", "of after": "waiting" });
    ask.sender.reply = () => answer(0.8);
    await ask.askAll();
    expect(ask.sender.asked.at(-1)).toMatchObject({ text: "of after", ...other });
  });
});

describe("triage_ac_015 (a reader that hangs)", () => {
  it("triage_ac_015 (inside a transaction): PostgreSQL ends it, and what it held is free for the deletion", async () => {
    const id = await ask.wait(org, "text");
    const pool = createPool(pgUrl(ask.kit.stores, "cg_ai", ask.kit.db.name), undefined, {
      idleInTransactionMs: 300,
    });
    try {
      const hung = inTransaction(pool, async (db) => {
        await db.query("SELECT 1 FROM ai.texts WHERE text_id = $1 FOR UPDATE", [id]);
        await new Promise((resolve) => setTimeout(resolve, 1500));
        await db.query("SELECT 1");
      });
      const lost = expect(hung).rejects.toThrow();
      await new Promise((resolve) => setTimeout(resolve, 100));
      const taken = ask.pool.query("UPDATE ai.texts SET sent_at = now() WHERE text_id = $1", [id]);
      expect(await orWaits(taken.then((r) => r.rowCount))).toBe(1);
      await lost;
      // The pool gives another connection.
      expect((await pool.query("SELECT 1 AS one")).rows).toEqual([{ one: 1 }]);
    } finally {
      await pool.end();
    }
    // The program's own has its limit.
    const own = createPool(pgUrl(ask.kit.stores, "cg_ai", ask.kit.db.name));
    try {
      const { rows } = await own.query("SHOW idle_in_transaction_session_timeout");
      expect(rows).toEqual([{ idle_in_transaction_session_timeout: "1min" }]);
    } finally {
      await own.end();
    }
  });
});
