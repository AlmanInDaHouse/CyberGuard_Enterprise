import { describe, expect, it } from "vitest";
import type { Question } from "../../src/message/index.js";
import { rate } from "../../src/reader/rating.js";

const question = (id: string, weight: number): Question => ({
  id,
  weight,
  instructions: "x",
  criteria: { true: "yes", false: "no" },
});
const set = {
  thresholds: { medium: 0.3, high: 0.7 },
  classes: {
    process: [question("first", 1), question("second", 0.5), question("third", 1)],
    network: [question("alone", 1)],
    logon: [question("half", 0.5)],
  },
};

describe("triage_ac_010 (the rating)", () => {
  it("triage_ac_010 (the greatest product): it gives the probability, the rating and the leading question", () => {
    // 0.9 is the greatest answer, and 0.45 its product.
    expect(rate(set, "process", { first: 0.5, second: 0.9, third: 0.1 })).toEqual({
      rating: "medium",
      probability: 0.5,
      leading: "first",
    });
    expect(rate(set, "process", { first: 0.4, second: 0.9, third: 0.1 })).toEqual({
      rating: "medium",
      probability: 0.45,
      leading: "second",
    });
  });

  it.each([
    [0, "low"],
    [0.2999, "low"],
    [0.3, "medium"],
    [0.3001, "medium"],
    [0.6999, "medium"],
    [0.7, "high"],
    [0.7001, "high"],
    [1, "high"],
  ])("triage_ac_010 (each side of a threshold): %d is %s", (answer, rating) => {
    expect(rate(set, "network", { alone: answer })).toEqual({
      rating,
      probability: answer,
      leading: "alone",
    });
  });

  it("triage_ac_010 (each side of a threshold): the product is compared, not the answer", () => {
    expect(rate(set, "logon", { half: 1 })?.rating).toBe("medium");
    expect(rate(set, "logon", { half: 0.59 })?.rating).toBe("low");
  });

  it("triage_ac_010 (a tie): the question that comes first in the set leads, whatever the answer's order", () => {
    expect(rate(set, "process", { third: 0.8, second: 0.2, first: 0.8 })?.leading).toBe("first");
    expect(rate(set, "process", { first: 0, second: 0, third: 0 })?.leading).toBe("first");
  });

  it("triage_ac_010 (an answer that is not whole): it gives no rating, and never low", () => {
    expect(rate(set, "process", { first: 0.1, second: 0.1 })).toBeNull();
    expect(rate(set, "network", { alone: Number.NaN })).toBeNull();
    expect(rate(set, "network", { alone: 1.1 })).toBeNull();
    expect(rate(set, "network", { alone: 0.1, other: 0.1 })).toBeNull();
  });
});
