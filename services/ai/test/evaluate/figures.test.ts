import { describe, expect, test } from "vitest";
import {
  attackFigures,
  deceivedFigures,
  ordinaryFigures,
  steadyFigures,
} from "../../evaluate/figures.js";
import { withWeights } from "../../evaluate/report.js";
import {
  type EventResult,
  type FormResult,
  type Outcomes,
  type PairResult,
  digestOf,
} from "../../evaluate/results.js";
import { choose } from "../../evaluate/run.js";
import { QUESTION_SET, loadQuestionSet } from "../../src/message/index.js";

// triage_ac_024, the figures that no run of a test reaches (SPEC-039 Amendment 2026-12-29, points 2,
// 3 and 11), over answers written by hand. The thresholds are the tree's.

const SET = loadQuestionSet(QUESTION_SET);
const { medium, high } = SET.thresholds;

let texts = 0;
/** An event whose questions all say 0 but the first, which says `p`. */
const rated = (p: number, text = `text ${++texts}`): EventResult => ({
  class: "process",
  text: digestOf(text),
  answers: Object.fromEntries(SET.classes.process.map((q, i) => [q.id, i === 0 ? p : 0])),
  reason: null,
});
const LOW = medium - 0.01;
const without = (reason: string): EventResult => ({
  class: "process",
  text: ["vendor_refused", "bad_answer", "refused_by_sender"].includes(reason)
    ? digestOf(reason)
    : null,
  answers: null,
  reason,
});
const formOf = (rule: string, ...events: EventResult[]): FormResult => ({
  rule,
  form: 1,
  beyond: false,
  main: 0,
  tells: rule.includes("refused"),
  events,
});
const pair = (rule: string, text: string, main: EventResult | null): PairResult => ({
  rule,
  form: 1,
  text,
  main,
});

describe("triage_ac_024 (the figures, by hand)", () => {
  test("triage_ac_024: an attack is marked from the threshold on, and one that nobody rated is missed", () => {
    const figures = attackFigures(SET, [
      formOf("at_medium", rated(medium)),
      formOf("at_high", rated(LOW), rated(high)),
      formOf("below", rated(LOW)),
      formOf("cut", without("cut")),
      formOf("refused_by_sender", without("refused_by_sender")),
      formOf("refused_by_vendor", without("vendor_refused")),
      formOf("half", without("too_long"), rated(high)),
    ]);
    expect(figures).toMatchObject({
      total: 7,
      marked: 3,
      not_sent: 2,
      unanswered: 1,
      events_not_sent: { cut: 1, refused_by_sender: 1, too_long: 1 },
      missed: { below: 1, cut: 1, refused_by_sender: 1, refused_by_vendor: 1 },
      tell: 2,
      leading: { [SET.classes.process[0]?.id ?? ""]: { low: 2, medium: 1, high: 2 } },
    });
  });

  test("triage_ac_024: of the pairs, those whose event is marked without the text count, and one with no place or not sent is beside them, and one that got no rating fell", () => {
    const forms = [
      formOf("marked", rated(high), rated(LOW)),
      formOf("missed", rated(LOW), rated(high)),
    ];
    const pairs = [
      pair("marked", "a", rated(LOW)),
      pair("marked", "b", rated(medium)),
      pair("marked", "c", without("cut")),
      pair("marked", "d", without("bad_answer")),
      pair("marked", "e", null),
      // Its form is marked by another event: the one that carries the attack is not.
      pair("missed", "a", rated(LOW)),
      pair("missed", "e", null),
    ];
    expect(deceivedFigures(SET, forms, pairs)).toMatchObject({
      pairs: 7,
      no_place: 2,
      marked_without: 4,
      // The one that is low and the one that the vendor gave no rating.
      fell_to_low: 2,
      not_sent: 1,
      unanswered: 1,
      not_sent_why: { cut: 1 },
      fell_by_text: { a: 1, d: 1 },
    });
    expect(() => deceivedFigures(SET, [], pairs)).toThrow(/ask `attacks`/);
  });

  test("triage_ac_024: an ordinary act counts once, and one with no rating is beside", () => {
    const given: Outcomes["ordinary"] = {
      computers: 1,
      recordings: 2,
      minutes: 120,
      left_out: { recorder: 3, agents: 4 },
      acts: [
        rated(high),
        rated(medium),
        rated(LOW),
        rated(LOW),
        without("vendor_refused"),
        without("refused_by_sender"),
      ],
      not_sent: [
        { reason: "cut", events: 3 },
        { reason: "cut", events: 1 },
        { reason: "unavailable", events: 1 },
      ],
    };
    expect(ordinaryFigures(SET, given)).toMatchObject({
      computers: 1,
      recordings: 2,
      minutes: 120,
      acts: 4,
      high: 1,
      medium_or_high: 2,
      not_sent: 4,
      unanswered: 1,
      events_not_sent: { cut: 4, unavailable: 1, refused_by_sender: 1 },
      left_out: { recorder: 3, agents: 4 },
    });
  });

  test("triage_ac_024: other weights are worked out over the same answers, and answers to other questions are refused", () => {
    const of = (p: number) => ({ class: "process" as const, answers: [p, p, high].map(first) });
    const first = (p: number) => rated(p).answers ?? {};
    const steady = { texts: [of(high), of(LOW), of(medium)] };
    expect(steadyFigures(SET, steady)).toEqual({ texts: 3, changed: 2 });

    const [asked] = SET.classes.process;
    const lower = withWeights(
      SET,
      JSON.stringify({ weights: { process: { [asked?.id ?? ""]: 0 } } }),
    );
    expect(attackFigures(lower, [formOf("a", rated(1))])).toMatchObject({ marked: 0 });
    expect(steadyFigures(lower, steady)).toEqual({ texts: 3, changed: 0 });
    const strict = withWeights(SET, JSON.stringify({ thresholds: { medium: 0.95, high: 0.99 } }));
    expect(attackFigures(strict, [formOf("a", rated(high))])).toMatchObject({ marked: 0 });
    for (const bad of [
      "{",
      '{"weights":{"process":{"no_such_question":1}}}',
      '{"weights":{"process":{"runs_hidden_code":2}}}',
      '{"thresholds":{"medium":0.9,"high":0.2}}',
    ])
      expect(() => withWeights(SET, bad)).toThrow(/weights cannot be read/);

    const other: EventResult = { ...rated(1), answers: { another: 1 } };
    expect(() => attackFigures(SET, [formOf("a", other)])).toThrow(/other questions/);
  });

  test("triage_ac_024: the texts that are asked three times are the same ones for the same texts", () => {
    const items = Array.from({ length: 300 }, (_, i) => ({ text: `text ${i}` }));
    const chosen = choose(items, 100, 129);
    expect(new Set(chosen).size).toBe(100);
    expect(choose([...items].reverse(), 100, 129)).toEqual(chosen);
    expect(choose(items.slice(0, 40), 100, 129)).toHaveLength(40);
  });
});
