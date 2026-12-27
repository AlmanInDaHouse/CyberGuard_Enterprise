import { afterEach, beforeEach, describe, expect, inject, it } from "vitest";
import { loadDailyEvents } from "../../src/reader/daily.js";
import { AskKit, answer, word } from "./asking-kit.js";
import { DAY, HOUR, newOrg } from "./reader-kit.js";

// SPEC-039 §Operational §8: the 12 invented events, once a day for each address and model in use.

let ask: AskKit;
let org: string;
const events = loadDailyEvents();
beforeEach(async () => {
  ask = await AskKit.start(inject("stores"));
  // The days go by, and no text may say that it comes from the future.
  ask.kit.clock -= 10 * DAY;
  org = newOrg();
  await ask.kit.switch(org, ask.kit.clock - HOUR);
  await ask.look();
});
afterEach(async () => {
  await ask?.stop();
});

/** The first `n` of the 12 are rated high, and the others low. */
const high = (n: number, model?: string) => {
  const first = new Set(events.slice(0, n).map((e) => e.text));
  ask.sender.reply = ({ text }) => answer(first.has(text) ? 0.9 : 0.1, { model });
};
const nextDay = async () => {
  ask.kit.clock += DAY;
  return ask.daily().turn();
};
const rows = async () =>
  (
    await ask.kit.super.query(
      "SELECT answered_by, is_reference, changed, ratings FROM ai.daily_checks ORDER BY created_at",
    )
  ).rows;

describe("triage_ac_017 (the daily check)", () => {
  it("triage_ac_017 (the same answers): the first run is the reference, once a day, and no notice", async () => {
    high(6);
    const daily = ask.daily();
    expect(await daily.turn()).toBe("reference");
    expect(ask.sender.texts).toEqual(events.map((e) => e.text));
    expect(await daily.turn()).toBe("nothing");
    // Another process the same day asks nothing either.
    expect(await ask.daily().turn()).toBe("nothing");
    expect(ask.sender.asked).toHaveLength(12);
    expect(await nextDay()).toBe("same");
    expect(ask.sender.asked).toHaveLength(24);
    expect(await ask.notices("model_changed")).toEqual([]);
    expect(await rows()).toMatchObject([
      { is_reference: true, changed: 0 },
      { is_reference: false, changed: 0 },
    ]);
  });

  it("triage_ac_017 (one rating changed): no notice; two give one, and only one", async () => {
    high(6);
    await ask.daily().turn();
    high(7);
    expect(await nextDay()).toBe("same");
    expect(await ask.notices("model_changed")).toEqual([]);
    high(8);
    expect(await nextDay()).toBe("changed");
    expect(await ask.notices("model_changed")).toEqual([{ org_id: null, numbers: {} }]);
    expect(await nextDay()).toBe("changed");
    expect(await ask.notices("model_changed")).toHaveLength(1);
    // The triage goes on.
    await ask.wait(org, "text");
    await ask.askAll();
    expect((await ask.texts(org)).text?.state).toBe("rated");
  });

  it("triage_ac_017 (another name): one notice, though every rating is the same", async () => {
    high(6, "clef-1");
    await ask.daily().turn();
    high(6, "clef-2");
    expect(await nextDay()).toBe("changed");
    expect(await ask.notices("model_changed")).toHaveLength(1);
  });

  it("triage_ac_017 (an admin's new key): the next run is the reference, and what changed before it is still told", async () => {
    high(6);
    await ask.daily().turn();
    await ask.kit.switch(org, ask.kit.clock + HOUR);
    high(9);
    ask.kit.clock += DAY;
    await ask.look();
    expect(await ask.daily().turn()).toBe("changed");
    expect((await rows())[1]).toMatchObject({ is_reference: true, changed: 3 });
    expect(await nextDay()).toBe("same");
    expect(await ask.notices("model_changed")).toHaveLength(1);
  });

  it("triage_ac_017 (the vendor fails in the midst): what is missing is asked later, and what is answered is not", async () => {
    high(6);
    const daily = ask.daily();
    let n = 0;
    const good = ask.sender.reply;
    ask.sender.reply = (request) => {
      n += 1;
      return n === 5 ? word("unavailable") : good(request);
    };
    expect(await daily.turn()).toBe("waits");
    expect(await rows()).toEqual([]);
    ask.kit.clock += 6_000;
    expect(await daily.turn()).toBe("reference");
    expect(ask.sender.asked).toHaveLength(13);
  });

  it("triage_ac_017 (an event with no rating): it is asked again in an hour and compares nothing until then", async () => {
    high(6);
    const daily = ask.daily();
    const good = ask.sender.reply;
    ask.sender.reply = (request) =>
      request.text === events[2]?.text ? word("bad_answer") : good(request);
    expect(await daily.turn()).toBe("waits");
    const asked = ask.sender.asked.length;
    expect(await daily.turn()).toBe("waits");
    expect(ask.sender.asked).toHaveLength(asked);
    ask.sender.reply = good;
    ask.kit.clock += HOUR;
    expect(await daily.turn()).toBe("reference");
  });

  it("triage_ac_017 (the day's texts): they count in the usage of one org, and none go with every org off", async () => {
    const orgs = [org, newOrg()].sort();
    await ask.kit.switch(
      orgs[0] === org ? (orgs[1] as string) : (orgs[0] as string),
      ask.kit.clock,
    );
    await ask.look();
    await ask.daily().turn();
    expect(await ask.usage(orgs[0] as string)).toMatchObject([{ texts: 12, input: 8400 }]);
    expect(await ask.usage(orgs[1] as string)).toEqual([]);
    for (const each of orgs) await ask.kit.switch(each, ask.kit.clock, { on: false });
    expect(await nextDay()).toBe("nothing");
    expect(ask.sender.asked).toHaveLength(12);
  });
});
