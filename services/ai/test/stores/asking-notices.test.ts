import { afterEach, beforeEach, describe, expect, inject, it } from "vitest";
import { z } from "zod";
import { loadDailyEvents } from "../../src/reader/daily.js";
import { noticeAmounts } from "../../src/reader/spending.js";
import { AskKit, CONFIG, answer, word } from "./asking-kit.js";
import { DAY, HOUR, RECIPIENT, SECOND, newOrg } from "./reader-kit.js";

// The rows of `ai.notices` that the reader writes, in the one form that ingest's emails take
// (SPEC-039 §Operational §9): ingest sends none of another, so that no word of an event can reach an
// email. The two of a removed key are the one-shot's.

let ask: AskKit;
let org: string;
beforeEach(async () => {
  ask = await AskKit.start(inject("stores"));
  // The days go by, and no row may say that it comes from the future.
  ask.kit.clock -= 10 * DAY;
  org = newOrg();
  await ask.kit.switch(org, ask.kit.clock - HOUR);
  await ask.look();
});
afterEach(async () => {
  await ask?.stop();
});

interface Notice {
  kind: string;
  org_id: string | null;
  function: string;
  once_key: string;
  numbers: unknown;
  send_from: Date;
  withdrawn_at: Date | null;
}
const notices = async (): Promise<Notice[]> => {
  const { rows } = await ask.kit.super.query<Notice>(
    `SELECT kind, org_id, function, once_key, numbers, send_from, withdrawn_at
     FROM ai.notices ORDER BY notice_id`,
  );
  return rows;
};
const day = (at: number) => new Date(at).toISOString().slice(0, 10);

/** Ingest's own reading of `numbers`, by kind. */
const NUMBERS: Record<string, z.ZodType> = {
  amount_passed: z.strictObject({
    month: z.string().regex(/^\d{4}-(?:0[1-9]|1[0-2])$/),
    amount: z.string().regex(/^\d{1,10}\.\d{2}$/),
    currency: z.enum(["EUR", "USD"]),
  }),
  key_refused: z.strictObject({}),
  model_changed: z.strictObject({}),
};

/** The state's 5 seconds, `n` times. */
const looks = async (n: number) => {
  for (let i = 0; i < n; i += 1) {
    ask.kit.clock += 5 * SECOND;
    await ask.look();
  }
};

describe("triage_ac_018 (the reader's notices)", () => {
  it("triage_ac_018 (the three that the reader writes): each row has its kind's form and no other", async () => {
    // The month passes the amount.
    await ask.kit.super.query(
      `INSERT INTO ai.prices (org_id, function, input_per_million, output_per_million, currency,
                              notice_amount, user_id)
       VALUES ($1, 'triage', 1, 1, 'EUR', 50, gen_random_uuid())`,
      [org],
    );
    const today = day(ask.kit.clock);
    await ask.pool.query(
      `INSERT INTO ai.usage (org_id, function, day, texts, input_tokens)
       VALUES ($1, 'triage', $2, 1, 51000000)`,
      [org, today],
    );
    const passed = ask.now();
    expect(await noticeAmounts(ask.pool, passed)).toBe(1);

    // The key is refused, and the state's row is written some seconds later, and again.
    await ask.wait(org, "text");
    ask.sender.reply = () => word("key");
    const refused = ask.now();
    await ask.askAll();
    await looks(3);

    // The model answers with another name, a day after the reference.
    ask.sender.reply = () => answer(0.1);
    ask.kit.clock += 2 * HOUR;
    expect(await ask.daily().turn()).toBe("reference");
    ask.sender.reply = () => answer(0.1, { model: "another" });
    ask.kit.clock += DAY;
    const changed = ask.now();
    expect(await ask.daily().turn()).toBe("changed");

    const rows = await notices();
    const month = today.slice(0, 7);
    expect(rows).toEqual([
      {
        kind: "amount_passed",
        org_id: org,
        function: "triage",
        once_key: `${month}:50.00:EUR`,
        numbers: { month, amount: "50.00", currency: "EUR" },
        send_from: passed,
        withdrawn_at: null,
      },
      {
        kind: "key_refused",
        org_id: null,
        function: "triage",
        // The time that the refusal began, which the page says too.
        once_key: refused.toISOString(),
        numbers: {},
        send_from: refused,
        withdrawn_at: null,
      },
      {
        kind: "model_changed",
        org_id: null,
        function: "triage",
        once_key: day(changed.getTime()),
        numbers: {},
        send_from: changed,
        withdrawn_at: null,
      },
    ]);
    for (const { kind, numbers } of rows)
      expect(NUMBERS[kind]?.safeParse(numbers).success).toBe(true);
  });

  it("triage_ac_018 (a refused key): one notice until it works again, though the reader starts again and its sender is silent in between", async () => {
    await ask.wait(org, "text");
    ask.sender.reply = () => word("key");
    await ask.askAll();
    await looks(1);
    // The state's row says something else for a while, and nothing of the refusal is left in it.
    const { config_ } = ask.sender;
    ask.sender.config_ = null;
    await ask.restart();
    await looks(1);
    expect((await ask.functionRow()).state).toBe("no_sender");
    await ask.restart();
    ask.sender.config_ = config_;
    await looks(1);
    await ask.askAll();
    await looks(1);
    expect((await ask.functionRow()).state).toBe("key_refused");
    expect(await notices()).toHaveLength(1);

    // It works, and is then refused again: another.
    ask.sender.reply = () => answer(0.1);
    await ask.untilAsked();
    await looks(1);
    expect((await ask.functionRow()).state).toBe("working");
    await ask.wait(org, "another");
    ask.sender.reply = () => word("key");
    await ask.askAll();
    await looks(2);
    const rows = await notices();
    expect(rows.map((r) => r.kind)).toEqual(["key_refused", "key_refused"]);
    expect(new Set(rows.map((r) => r.once_key)).size).toBe(2);
  });

  const events = loadDailyEvents();
  /** The day's check, `after` that long, with `n` of its events rated high. */
  const check = async (n: number, after = DAY) => {
    ask.kit.clock += after;
    const first = new Set(events.slice(0, n).map((e) => e.text));
    ask.sender.reply = ({ text }) => answer(first.has(text) ? 0.9 : 0.1);
    return ask.daily().turn();
  };
  const nextDay = (n: number) => check(n);

  it("triage_ac_018 (a changed model): one notice for each reference, whichever day it is seen", async () => {
    expect(await check(6, 0)).toBe("reference");
    expect(await nextDay(9)).toBe("changed");
    const first = ask.now();
    expect(await nextDay(9)).toBe("changed");
    expect(await nextDay(2)).toBe("changed");
    expect((await notices()).map((n) => n.once_key)).toEqual([day(first.getTime())]);

    // An admin confirms again: the next run is the reference, and a change from it is another.
    await ask.kit.switch(org, ask.kit.clock + HOUR);
    expect(await nextDay(2)).toBe("changed");
    expect(await nextDay(2)).toBe("same");
    expect(await notices()).toHaveLength(1);
    expect(await nextDay(7)).toBe("changed");
    expect((await notices()).map((n) => n.once_key)).toEqual([
      day(first.getTime()),
      day(ask.kit.clock),
    ]);
  });

  describe("with two recipients", () => {
    const [one, other] = [RECIPIENT, { ...RECIPIENT, model: "other-model" }];
    const goTo = async (to: { address: string; model: string; data_version: number }) => {
      ask.kit.clock += SECOND;
      ask.sender.config_ = { ...CONFIG, ...to };
      await ask.kit.switch(org, ask.kit.clock, { recipient: to });
      ask.kit.clock += SECOND;
      await ask.look();
    };
    const keys = async () => (await notices()).map((n) => n.once_key);
    beforeEach(async () => {
      // Six in the morning, UTC, so that an hour later is the same day.
      ask.kit.clock = (Math.floor(ask.kit.clock / DAY) + 1) * DAY + 6 * HOUR;
      expect(await check(6, 0)).toBe("reference");
      await goTo(other);
      expect(await nextDay(6)).toBe("reference");
    });

    it("triage_ac_018 (a changed model, after a notice of another recipient's): it is told", async () => {
      expect(await nextDay(9)).toBe("changed");
      const others = day(ask.kit.clock);
      expect(await keys()).toEqual([others]);
      // The admin goes back to the first, whose model has changed since its own reference.
      await goTo(one);
      expect(await nextDay(9)).toBe("changed");
      expect(await keys()).toEqual([others, day(ask.kit.clock)]);
      expect(await nextDay(9)).toBe("same");
      // And to the other: its change was told, and its reference is the same.
      await goTo(other);
      expect(await nextDay(9)).toBe("changed");
      expect(await keys()).toHaveLength(2);
    });

    it("triage_ac_018 (a changed model, on the day of another recipient's notice): it is told too", async () => {
      await goTo(one);
      expect(await nextDay(9)).toBe("changed");
      const today = day(ask.kit.clock);
      await goTo(other);
      expect(await check(9, HOUR)).toBe("changed");
      expect(day(ask.kit.clock)).toBe(today);
      expect(await keys()).toEqual([today, `${today} 2`]);
      // That run is the reference now, so no later one would have told it.
      expect(await nextDay(9)).toBe("same");
      expect(await keys()).toHaveLength(2);
    });
  });
});
