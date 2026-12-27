import { afterEach, beforeEach, describe, expect, inject, it } from "vitest";
import type { RateReply } from "../../src/link/index.js";
import { endOverdue } from "../../src/reader/waiting.js";
import { AskKit, answer, word } from "./asking-kit.js";
import { DAY, HOUR, RECIPIENT, SECOND, newOrg } from "./reader-kit.js";

// SPEC-039 §Operational §2, §4 and §6: which text goes, to whom, and what its answer becomes.

let ask: AskKit;
let org: string;
beforeEach(async () => {
  ask = await AskKit.start(inject("stores"));
  org = newOrg();
  await ask.kit.switch(org, ask.kit.clock - HOUR);
  await ask.look();
});
afterEach(async () => {
  await ask?.stop();
});

/** The vendor says nothing until it is told to, and then answers in 5 ms. */
function held(): () => void {
  let give = () => {};
  const told = new Promise<void>((resolve) => {
    give = resolve;
  });
  ask.sender.reply = async () => {
    await told;
    await new Promise((resolve) => setTimeout(resolve, 5));
    return answer(0.1);
  };
  return give;
}

describe("triage_ac_008 (the order)", () => {
  it("triage_ac_008 (100 waiting and a slow vendor): the newest go first, at most 8 at once", async () => {
    // Written in an order that is not the arrivals'.
    for (let i = 0; i < 100; i += 1) {
      const place = (i * 37) % 100;
      await ask.wait(org, `text ${place}`, { arrived: ask.kit.clock - place * SECOND });
    }
    const give = held();
    expect(await ask.asking.fill()).toBe(8);
    expect(await ask.asking.fill()).toBe(0);
    give();
    await ask.askAll();
    expect(ask.sender.texts).toHaveLength(100);
    expect(ask.sender.texts.slice(0, 8)).toEqual(Array.from({ length: 8 }, (_, i) => `text ${i}`));
    // Within 8 of its place, since 8 are answered in any order.
    for (const [i, text] of ask.sender.texts.entries()) {
      expect(Math.abs(Number(text.slice(5)) - i)).toBeLessThan(8);
    }
    expect(ask.sender.most).toBe(8);
  });

  it("triage_ac_008 (one that comes while others wait): it goes before the older", async () => {
    for (let i = 0; i < 20; i += 1) {
      await ask.wait(org, `old ${i}`, { arrived: ask.kit.clock - HOUR - i * SECOND });
    }
    const give = held();
    await ask.asking.fill();
    await ask.wait(org, "new");
    give();
    await ask.asking.settled();
    await ask.asking.fill();
    await ask.asking.settled();
    expect(ask.sender.texts[8]).toBe("new");
  });

  it("triage_ac_008 (a text of 25 hours): it is not sent and reads waited_too_long", async () => {
    await ask.wait(org, "of 25 hours", { arrived: ask.kit.clock - 25 * HOUR });
    await ask.wait(org, "of 23 hours", { arrived: ask.kit.clock - 23 * HOUR });
    await ask.askAll();
    expect(ask.sender.texts).toEqual(["of 23 hours"]);
    await endOverdue(ask.pool, ask.now());
    const texts = await ask.texts(org);
    expect(texts["of 25 hours"]).toMatchObject({ state: "not_rated", reason: "waited_too_long" });
    expect(texts["of 23 hours"]).toMatchObject({ state: "rated" });
  });
});

describe("triage_ac_010 (the rating): what is written", () => {
  it("triage_ac_010 (an answer): the mark's figures, the recipient, and the new end", async () => {
    const arrived = ask.kit.clock - HOUR;
    for (const text of ["low", "medium", "high"]) await ask.wait(org, text, { arrived });
    const p = { low: 0.29, medium: 0.3, high: 0.7 } as Record<string, number>;
    ask.sender.reply = ({ text }) => answer(p[text] ?? 0, { model: "the-one-that-answered" });
    await ask.askAll();
    const texts = await ask.texts(org);
    for (const text of ["low", "medium", "high"]) {
      expect(texts[text]).toMatchObject({
        state: "rated",
        rating: text,
        probability: p[text],
        leading_question: "one",
        ...RECIPIENT,
        answered_by: "the-one-that-answered",
        input_tokens: 700,
        tokens_estimated: false,
        in_use: true,
      });
      const days = ((texts[text]?.kept_until.getTime() ?? 0) - arrived) / DAY;
      expect(days).toBe(text === "low" ? 30 : 365);
    }
    // One transaction: the day's usage has the three.
    expect(await ask.usage(org)).toEqual([
      {
        day: ask.now().toISOString().slice(0, 10),
        texts: 3,
        input: 2100,
        output: 27,
        estimated: 0,
      },
    ]);
  });
});

describe("triage_ac_005 (two keys): what is asked", () => {
  it("triage_ac_005 (no switch, or off): nothing is sent", async () => {
    const [never, off] = [newOrg(), newOrg()];
    await ask.wait(never, "never on");
    await ask.kit.switch(off, ask.kit.clock - HOUR);
    await ask.look();
    await ask.wait(off, "off since");
    await ask.wait(org, "of an org that is on", { arrived: ask.kit.clock - HOUR / 2 });
    await ask.kit.switch(off, ask.kit.clock, { on: false });
    // Before the look at the switches: off takes effect at once.
    await ask.askAll();
    expect(ask.sender.texts).toEqual(["of an org that is on"]);
    await ask.look();
    expect((await ask.texts(off))["off since"]).toMatchObject({
      state: "not_rated",
      reason: "turned_off",
      sent_at: null,
    });
  });

  it("triage_ac_005 (turned off with 8 in flight): those end, and no other is sent", async () => {
    for (let i = 0; i < 20; i += 1) await ask.wait(org, `text ${i}`);
    const answers: ((reply: RateReply) => void)[] = [];
    ask.sender.reply = () => new Promise((resolve) => answers.push(resolve));
    expect(await ask.asking.fill()).toBe(8);
    await ask.kit.switch(org, ask.kit.clock, { on: false });
    await ask.look();
    for (const give of answers) give(answer(0.8));
    await ask.askAll();
    expect(ask.sender.asked).toHaveLength(8);
    const states = Object.values(await ask.texts(org)).map((t) => t.rating ?? t.reason);
    expect(states.filter((s) => s === "high")).toHaveLength(8);
    expect(states.filter((s) => s === "turned_off")).toHaveLength(12);
  });

  it.each([
    ["address", { address: "https://other.test/v1" }],
    ["model", { model: "other-model" }],
    ["data version", { data_version: 2 }],
  ])("triage_ac_005 (the sender has another %s): nothing more is sent", async (_, change) => {
    await ask.wait(org, "before");
    await ask.askAll();
    await ask.wait(org, "waits");
    ask.sender.config_ = { ...(ask.sender.config_ as never as object), ...change } as never;
    await ask.look();
    await ask.askAll();
    expect(ask.sender.texts).toEqual(["before"]);
    expect((await ask.texts(org)).before?.state).toBe("rated");
    expect((await ask.texts(org)).waits).toMatchObject({ reason: "turned_off" });
  });

  it("triage_ac_005 (the sender started with another between the look and the text): changed turns the org off", async () => {
    await ask.wait(org, "first");
    await ask.wait(org, "second");
    const other = { ...(ask.sender.config_ as never as object), model: "other-model" } as never;
    ask.sender.reply = () => {
      ask.sender.config_ = other;
      return word("changed");
    };
    await ask.askAll();
    // Those that were in flight, and what they name is what the admin confirmed.
    expect(ask.sender.asked.length).toBeLessThanOrEqual(2);
    for (const request of ask.sender.asked) expect(request).toMatchObject(RECIPIENT);
    for (const text of Object.values(await ask.texts(org))) {
      expect(text).toMatchObject({ reason: "turned_off", sent_at: null, address: null });
    }
    expect((await ask.kit.cursor(org))?.active).toBe(false);
    await ask.wait(org, "third");
    const before = ask.sender.asked.length;
    await ask.askAll();
    expect(ask.sender.asked).toHaveLength(before);
  });

  it("triage_ac_005 (changed, and then the same recipient again): it is off until an admin confirms again", async () => {
    await ask.wait(org, "before");
    // No look sees the other recipient: the sender says it to the text, and is the confirmed one again.
    ask.sender.reply = () => word("changed");
    await ask.askAll();
    const { rows } = await ask.kit.super.query(
      "SELECT max(switch_id)::text AS last FROM ai.switches WHERE org_id = $1",
      [org],
    );
    for (let i = 0; i < 2; i += 1) {
      await ask.look();
      expect(await ask.kit.cursor(org)).toMatchObject({
        active: false,
        ended_switch: rows[0].last,
      });
    }
    // Nor does a reader that starts again put it on.
    await ask.restart();
    expect((await ask.kit.cursor(org))?.active).toBe(false);
    expect((await ask.texts(org)).before).toMatchObject({ reason: "turned_off", sent_at: null });

    ask.sender.reply = () => answer(0.8);
    await ask.kit.switch(org, ask.kit.clock);
    await ask.look();
    await ask.wait(org, "after");
    await ask.askAll();
    expect(ask.sender.texts).toEqual(["before", "after"]);
    expect((await ask.texts(org)).after?.rating).toBe("high");
  });
});
