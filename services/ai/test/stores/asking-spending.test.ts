import { afterEach, beforeEach, describe, expect, inject, it } from "vitest";
import { noticeAmounts } from "../../src/reader/spending.js";
import { AskKit, TEST_SET, answer } from "./asking-kit.js";
import { HOUR, RECIPIENT, newOrg } from "./reader-kit.js";

// SPEC-039 §Operational §7: the tokens of each day, and one notice for a month and an amount.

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

const price = (of: string, amount: number | null, input = 2, output = 10, currency = "EUR") =>
  ask.kit.super.query(
    `INSERT INTO ai.prices (org_id, function, input_per_million, output_per_million, currency,
                            notice_amount, user_id)
     VALUES ($1, 'triage', $2, $3, $4, $5, gen_random_uuid())`,
    [of, input, output, currency, amount],
  );
const used = (of: string, day: string, input: number, output: number) =>
  ask.pool.query(
    `INSERT INTO ai.usage (org_id, function, day, texts, input_tokens, output_tokens)
     VALUES ($1, 'triage', $2, 1, $3, $4)`,
    [of, day, input, output],
  );

describe("triage_ac_016 (the spending)", () => {
  it("triage_ac_016 (the amount): passed by the last price, it gives one notice, not two, and nothing stops", async () => {
    const at = new Date("2026-05-17T12:00:00Z");
    // 3 million in and 0.5 out: 6 + 5 = 11. The months beside it do not count.
    await used(org, "2026-05-01", 1_000_000, 500_000);
    await used(org, "2026-05-31", 2_000_000, 0);
    await used(org, "2026-04-30", 90_000_000, 0);
    await used(org, "2026-06-01", 90_000_000, 0);
    expect(await noticeAmounts(ask.pool, at)).toBe(0);
    await price(org, 11);
    expect(await noticeAmounts(ask.pool, at)).toBe(0);
    await price(org, 10.99);
    expect(await noticeAmounts(ask.pool, at)).toBe(1);
    expect(await noticeAmounts(ask.pool, at)).toBe(0);
    expect(await ask.notices("amount_passed")).toEqual([
      { org_id: org, numbers: { month: "2026-05", amount: "10.99", currency: "EUR" } },
    ]);
    await ask.wait(org, "text");
    await ask.askAll();
    expect(ask.sender.asked).toHaveLength(1);
    // A new amount, and then a new month, can give another.
    await price(org, 5);
    expect(await noticeAmounts(ask.pool, at)).toBe(1);
    expect(await noticeAmounts(ask.pool, new Date("2026-06-02T00:00:00Z"))).toBe(1);
    expect(await ask.notices("amount_passed")).toHaveLength(3);
  });

  it("triage_ac_016 (the amount): the last price alone, no amount, and another org's use give none", async () => {
    const at = new Date("2026-05-17T12:00:00Z");
    const other = newOrg();
    await used(other, "2026-05-02", 9_000_000, 0);
    await price(org, 1);
    await price(other, 1);
    await price(other, null);
    expect(await noticeAmounts(ask.pool, at)).toBe(0);
    await price(other, 1, 0, 0);
    expect(await noticeAmounts(ask.pool, at)).toBe(0);
    await price(other, 1, 1, 0);
    expect(await noticeAmounts(ask.pool, at)).toBe(1);
    expect((await ask.notices("amount_passed"))[0]?.org_id).toBe(other);
  });

  it("triage_ac_016 (an answer with no count): one token for each 4 characters of what was sent, and counted as estimated", async () => {
    await ask.wait(org, "counted");
    await ask.askAll();
    ask.sender.reply = () => answer(0.1, { usage: null });
    await ask.wait(org, "a text with no count");
    await ask.askAll();
    const { buildMessage } = await import("../../src/message/index.js");
    const message = buildMessage({
      set: TEST_SET,
      class: "process",
      model: RECIPIENT.model,
      text: "a text with no count",
    });
    const estimate = Math.ceil(message.length / 4);
    expect(estimate).toBeGreaterThan(20);
    expect((await ask.texts(org))["a text with no count"]).toMatchObject({
      input_tokens: estimate,
      tokens_estimated: true,
    });
    expect((await ask.usage(org))[0]).toMatchObject({
      texts: 2,
      input: 700 + estimate,
      output: 9,
      estimated: 1,
    });
  });
});
