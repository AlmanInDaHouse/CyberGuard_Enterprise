import { afterEach, beforeEach, describe, expect, inject, it } from "vitest";
import { AskKit, CONFIG, PASSING, answer, word } from "./asking-kit.js";
import { DAY, HOUR, RECIPIENT, SECOND, newOrg } from "./reader-kit.js";

// SPEC-039 §Operational §5, row by row: the state, the wait and the count, and that none gives `low`.

let ask: AskKit;
let org: string;
beforeEach(async () => {
  ask = await AskKit.start(inject("stores"));
  // The waits move the clock on, and no row may say that it comes from the future.
  ask.kit.clock -= DAY;
  org = newOrg();
  await ask.kit.switch(org, ask.kit.clock - HOUR);
  await ask.restart();
});
afterEach(async () => {
  await ask?.stop();
});

const state = async () => {
  await ask.state.write();
  return (await ask.functionRow()).state;
};
const neverLow = async () => {
  const { rows } = await ask.kit.super.query("SELECT 1 FROM ai.texts WHERE rating = 'low'");
  expect(rows).toHaveLength(0);
};

describe("triage_ac_011 (failures)", () => {
  it("triage_ac_011 (no answer in time): the texts wait, 5 seconds and then twice as long, and are rated after it ends", async () => {
    for (let i = 0; i < 10; i += 1) await ask.wait(org, `text ${i}`);
    ask.sender.reply = () => word("unavailable");
    await ask.askAll();
    expect(await state()).toBe("vendor_silent");
    expect(await ask.untilAsked()).toBe(5 * SECOND);
    expect(await ask.untilAsked()).toBe(10 * SECOND);
    expect(await ask.untilAsked()).toBe(20 * SECOND);
    for (const text of Object.values(await ask.texts(org))) expect(text.state).toBe("waiting");
    // A text that got no answer does not count in the spending.
    expect(await ask.usage(org)).toEqual([]);
    await neverLow();
    ask.sender.reply = () => answer(0.8);
    expect(await ask.untilAsked()).toBe(40 * SECOND);
    await ask.askAll();
    expect(await state()).toBe("working");
    for (const text of Object.values(await ask.texts(org))) expect(text.rating).toBe("high");
    expect(await ask.notices("key_refused")).toEqual([]);
  });

  it("triage_ac_011 (the key is refused): one text each hour, and one notice until it works again", async () => {
    for (let i = 0; i < 10; i += 1) await ask.wait(org, `text ${i}`);
    ask.sender.reply = () => word("key");
    await ask.askAll();
    const first = ask.sender.asked.length;
    const since = ask.kit.clock;
    expect(await state()).toBe("key_refused");
    for (let i = 1; i <= 2; i += 1) {
      expect(await ask.untilAsked()).toBe(HOUR);
      expect(ask.sender.asked).toHaveLength(first + i);
      expect(await state()).toBe("key_refused");
    }
    expect(((await ask.functionRow()).state_since as Date).getTime()).toBe(since);
    // A reader that starts again says it no second time, and tries one text.
    await ask.restart();
    await ask.askAll();
    expect(ask.sender.asked).toHaveLength(first + 3);
    expect(await state()).toBe("key_refused");
    expect(await ask.notices("key_refused")).toEqual([{ org_id: null, numbers: {} }]);
    await neverLow();

    ask.sender.reply = ({ text }) => (text === "text 0" ? word("key") : answer(0.5));
    await ask.untilAsked();
    await ask.state.write();
    await ask.askAll();
    // It worked and then was refused again: another notice.
    expect(await state()).toBe("key_refused");
    expect(await ask.notices("key_refused")).toHaveLength(2);
  });

  it("triage_ac_011 (the address or the model does not exist): one text each hour, and no notice", async () => {
    await ask.wait(org, "one");
    await ask.wait(org, "two");
    ask.sender.reply = () => word("not_found");
    await ask.askAll();
    expect(await state()).toBe("not_found");
    expect(await ask.untilAsked()).toBe(HOUR);
    expect(await state()).toBe("not_found");
    const { rows } = await ask.kit.super.query("SELECT 1 FROM ai.notices");
    expect(rows).toHaveLength(0);
    ask.sender.reply = () => answer(0.8);
    await ask.untilAsked();
    await ask.askAll();
    for (const text of Object.values(await ask.texts(org))) expect(text.rating).toBe("high");
  });

  it.each([
    ["the vendor refuses texts", ["vendor_refused"]],
    ["the vendor answers badly, as a web page does", ["bad_answer"]],
    ["the two in any mixture", ["vendor_refused", "bad_answer", "bad_answer"]],
  ] as const)(
    "triage_ac_011 (%s): each reads its reason, and 20 in a row stop the asking",
    async (_, words) => {
      for (let i = 0; i < 40; i += 1) await ask.wait(org, `text ${i}`);
      const said = new Map<string, string>();
      ask.sender.reply = ({ text }) => {
        const name = words[said.size % words.length] ?? "bad_answer";
        said.set(text, name);
        return word(name);
      };
      await ask.askAll();
      const texts = Object.values(await ask.texts(org)).filter((t) => t.state === "not_rated");
      // The 20 and those in flight with the last of them.
      expect(texts.length).toBeGreaterThanOrEqual(20);
      expect(texts.length).toBeLessThan(28);
      for (const text of texts) {
        expect(text).toMatchObject({ reason: said.get(text.text), rating: null, in_use: true });
        expect(text.sent_at).not.toBeNull();
      }
      expect(await state()).toBe("not_found");
      expect(await ask.untilAsked()).toBe(HOUR);
      expect(ask.sender.asked).toHaveLength(texts.length + 1);
      // One that the vendor refused counts with no tokens, and one that it answered badly with an estimate.
      const bad = [...said.values()].filter((name) => name === "bad_answer").length;
      // The hour that passed can end the day, and the spending is by day.
      const days = await ask.usage(org);
      const sum = (of: string) => days.reduce((n, day) => n + Number(day[of]), 0);
      expect(sum("texts")).toBe(texts.length + 1);
      expect(sum("output")).toBe(0);
      expect(sum("estimated")).toBe(bad);
      expect(sum("input") > 0).toBe(bad > 0);
      await neverLow();
      // What waited is rated once it ends.
      ask.sender.reply = () => answer(0.8);
      await ask.untilAsked();
      await ask.askAll();
      expect(await state()).toBe("working");
      const rated = Object.values(await ask.texts(org)).filter((t) => t.rating === "high");
      expect(rated).toHaveLength(40 - texts.length - 1);
    },
  );

  it.each([
    ["bad_answer", "bad_answer", 1],
    ["refused", "refused_by_sender", 0],
  ] as const)(
    "triage_ac_011 (%s): the text ends with its reason, and the next goes at once",
    async (said, reason, counted) => {
      await ask.wait(org, "a good one", { arrived: ask.kit.clock - 2 * SECOND });
      await ask.wait(org, "a bad one");
      ask.sender.reply = ({ text }) => (text === "a bad one" ? word(said) : answer(0.8));
      await ask.askAll();
      const texts = await ask.texts(org);
      expect(texts["a bad one"]).toMatchObject({ state: "not_rated", reason, in_use: true });
      // What the sender refused never left.
      expect(texts["a bad one"]?.sent_at === null).toBe(said === "refused");
      expect(texts["a good one"]?.rating).toBe("high");
      expect(await state()).toBe("working");
      expect((await ask.usage(org))[0]).toMatchObject({ texts: 1 + counted, estimated: counted });
      await neverLow();
    },
  );

  it("triage_ac_011 (an answer to other questions): bad_answer", async () => {
    await ask.wait(org, "text");
    ask.sender.reply = () => ({ model: "m", answers: { one: 0.1 }, usage: null });
    await ask.askAll();
    expect((await ask.texts(org)).text).toMatchObject({ reason: "bad_answer", rating: null });
  });

  it("triage_ac_011 (the sender's own limit): the text waits what it says, and the state stands", async () => {
    await ask.wait(org, "text");
    ask.sender.reply = () => word("rate", 12);
    await ask.askAll();
    expect(await state()).toBe("working");
    expect((await ask.texts(org)).text).toMatchObject({ state: "waiting", sent_at: null });
    ask.sender.reply = () => answer(0.8);
    expect(await ask.untilAsked()).toBe(12 * SECOND);
    expect((await ask.texts(org)).text?.rating).toBe("high");
  });

  it("triage_ac_011 (the sender stops): the texts wait, the page says so, and they are asked once it is back", async () => {
    await ask.wait(org, "text");
    ask.sender.reply = () => null;
    await ask.askAll();
    expect(await state()).toBe("no_sender");
    const asked = ask.sender.asked.length;
    ask.sender.config_ = null;
    await ask.look();
    await ask.askAll();
    expect(ask.sender.asked).toHaveLength(asked);
    // The recipient that the admin confirmed is not gone: the function stays on.
    expect((await ask.kit.cursor(org))?.active).toBe(true);
    expect((await ask.functionRow()).model).toBe("test-model");
    ask.sender.config_ = CONFIG;
    ask.sender.reply = () => answer(0.8);
    await ask.look();
    await ask.askAll();
    expect(await state()).toBe("working");
    expect((await ask.texts(org)).text?.rating).toBe("high");
  });

  it.each([
    ["list", { list_digest: "e".repeat(64) }],
    ["question set", { question_set: "another" }],
    // An admin has confirmed the sender's, and the reader is of an older version.
    ["data version", { data_version: 2 }],
  ])(
    "triage_ac_011 (the two parts have another %s): nothing is asked, and what waits is once they are the same",
    async (_, change) => {
      ask.sender.config_ = { ...CONFIG, ...change };
      await ask.look();
      if ("data_version" in change) {
        // Another kind of data ends the confirmation, and an admin confirms the sender's.
        expect((await ask.kit.cursor(org))?.active).toBe(false);
        ask.kit.clock += SECOND;
        await ask.kit.switch(org, ask.kit.clock, { recipient: { ...RECIPIENT, ...change } });
        await ask.look();
      }
      await ask.wait(org, "text");
      await ask.askAll();
      expect(ask.sender.asked).toEqual([]);
      expect((await ask.functionRow()).state).toBe("versions_differ");
      expect((await ask.texts(org)).text?.state).toBe("waiting");

      ask.sender.reply = () => answer(0.8);
      if ("data_version" in change) {
        // The reader's new version starts.
        await ask.restart(PASSING, { dataVersion: 2 });
      } else {
        ask.sender.config_ = CONFIG;
        await ask.look();
      }
      await ask.askAll();
      expect(await state()).toBe("working");
      expect((await ask.texts(org)).text?.rating).toBe("high");
    },
  );

  it("triage_ac_011 (a store does not answer the reading): the page says since when, until it answers", async () => {
    ask.state.read(ask.now());
    const before = ask.now();
    ask.kit.clock += 5 * SECOND;
    const since = ask.now();
    ask.state.readingFailed(since);
    ask.kit.clock += 60 * SECOND;
    ask.state.readingFailed(ask.now());
    await ask.state.write();
    expect(await ask.functionRow()).toMatchObject({
      state: "stores_silent",
      state_since: since,
      read_at: before,
    });
    ask.state.read(ask.now());
    await ask.state.write();
    expect(await ask.functionRow()).toMatchObject({ state: "working", read_at: ask.now() });
  });

  it("triage_ac_011 (PostgreSQL is away when the answer comes): it is written once it is back, and not asked again", async () => {
    await ask.wait(org, "text");
    const connect = ask.pool.connect;
    let away = 0;
    ask.sender.reply = () => {
      away = 3;
      return answer(0.8);
    };
    // The pool's own queries give it a callback, and a transaction awaits it.
    ask.pool.connect = function (this: typeof ask.pool, ...given: unknown[]) {
      if (away <= 0) return Reflect.apply(connect, this, given);
      away -= 1;
      const error = new Error("away");
      const [done] = given as [((err: Error) => void)?];
      return done === undefined ? Promise.reject(error) : done(error);
    } as never;
    try {
      // The look for a next text fails too, and the program's loop tries it again.
      await ask.asking.fill().catch(() => {});
      await ask.asking.settled();
    } finally {
      ask.pool.connect = connect;
    }
    expect(away).toBe(0);
    expect(ask.sender.asked).toHaveLength(1);
    expect((await ask.texts(org)).text?.rating).toBe("high");
    expect((await ask.usage(org))[0]).toMatchObject({ texts: 1 });
  });

  it("triage_ac_011 (this version's AI has not passed): the state says so and nothing is asked", async () => {
    await ask.wait(org, "text");
    await ask.restart({ passed: false, record: null });
    await ask.askAll();
    expect(ask.sender.asked).toEqual([]);
    expect(await ask.functionRow()).toMatchObject({
      state: "not_passed",
      passed: false,
      evaluation: null,
    });
    expect((await ask.texts(org)).text).toMatchObject({ reason: "turned_off" });
  });
});

describe("triage_ac_006 (once): a crash between an answer and its write", () => {
  it("triage_ac_006 (a crash): at most the 8 in flight are asked twice", async () => {
    for (let i = 0; i < 20; i += 1) await ask.wait(org, `text ${i}`);
    // Answered, and the process gone before a write: its Asking is left with its answers.
    ask.sender.reply = () => new Promise(() => {});
    expect(await ask.asking.fill()).toBe(8);
    ask.sender.reply = () => answer(0.1);
    await ask.restart();
    await ask.askAll();
    const times = new Map<string, number>();
    for (const text of ask.sender.texts) times.set(text, (times.get(text) ?? 0) + 1);
    expect(times.size).toBe(20);
    expect([...times.values()].filter((n) => n === 2)).toHaveLength(8);
    expect(Math.max(...times.values())).toBe(2);
    for (const text of Object.values(await ask.texts(org))) expect(text.state).toBe("rated");
  });
});
