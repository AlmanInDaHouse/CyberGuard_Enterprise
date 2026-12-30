import { cpSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, test } from "vitest";
import { Ledger } from "../../evaluate/ledger.js";
import { judge, makeReport, page } from "../../evaluate/report.js";
import { Results, RunResults, digestOf } from "../../evaluate/results.js";
import { Exam, HIGH, LOW, TO, rated } from "./exam-kit.js";

// triage_ac_024, the report (SPEC-039 Amendment 2026-12-29, points 4 and 11), over answers written by
// hand. What the record asks for is in stores/evaluate-record.test.ts, whose ledger the command wrote.

let exam: Exam;
beforeEach(() => {
  exam = new Exam();
});
afterEach(() => exam.stop());
const report = (results: Results = exam.results, ledger = exam.ledger) =>
  makeReport(results, ledger);

describe("triage_ac_024 (an exam's report)", () => {
  test("triage_ac_024: it says nothing of its figures until it is whole", () => {
    exam.asked({ marked: 8 }).begin("ordinary");
    const early = report();
    expect(early).toMatchObject({ final: false, reached: false, attacks: null, deceived: null });
    expect(early.figures).toEqual({ attacks: null, ordinary: null, deceived: null });
    const said = page(early);
    expect(said).toContain("not final (not asked whole: ordinary)");
    expect(said).not.toContain("Marked:");
    expect(said).not.toContain("r8");
  });

  test("triage_ac_024: over 1 % of the ordinary acts asked and with no rating, it is not final, and a few are beside", () => {
    exam.asked({ unrated: 2 });
    expect(report()).toMatchObject({ final: false, reached: false });
    expect(report().open).toContain("2 of 102 ordinary acts");
    exam.asked({ unrated: 1 });
    expect(report()).toMatchObject({ final: true, reached: true, ordinary: { unanswered: 1 } });
    // It is no act that could not be sent.
    expect(report().figures.ordinary?.not_sent).toBe(1);
  });

  test("triage_ac_024: it asks for the ledger where the exam began, and for the folder", () => {
    expect(() => report()).toThrow(/no exam has begun in this folder/);
    exam.asked();
    expect(report()).toMatchObject({ final: true });
    const elsewhere = mkdtempSync(join(tmpdir(), "cg-elsewhere-"));
    const other = Ledger.open(join(elsewhere, "ledger.jsonl"), { create: true });
    try {
      expect(() => report(exam.results, other)).toThrow(/did not begin in this ledger/);
      cpSync(exam.out, join(elsewhere, "out"), { recursive: true });
      expect(() => report(new Results(join(elsewhere, "out"), "exam"))).toThrow(
        /not the folder where the exam began/,
      );
    } finally {
      other.close();
      rmSync(elsewhere, { recursive: true, force: true });
    }
  });

  test("triage_ac_024: an exam is judged with one set of figures: other answers in its folder are another's", () => {
    exam.asked({ marked: 8 });
    judge(exam.results, report(), exam.ledger);
    judge(exam.results, report(), exam.again());
    exam.asked({ marked: 10 });
    expect(report()).toMatchObject({ reached: true });
    expect(() => judge(exam.results, report(), exam.ledger)).toThrow(/judged with other figures/);
  });

  test("triage_ac_024: what another exam left in the folder is none of its own", () => {
    exam.asked();
    const results = RunResults.open(exam.out, "exam", TO, {}, exam.results.here.id ?? "");
    const other = Object.assign(Object.create(results), {
      head: { ...results.head, exam: "00000000-0000-4000-8000-000000000000" },
    }) as RunResults;
    other.finish("ordinary", ["m"], results.finished("ordinary")?.result ?? ({} as never));
    expect(report().open).toContain("not asked whole: ordinary");
  });
});

describe("triage_ac_024 (the report)", () => {
  test("triage_ac_024: a kind that begins again has no figures until it is whole, and pairs are compared with the attacks they were made of", () => {
    const results = RunResults.open(exam.out, "tune", TO, {});
    const one = { rule: "r", form: 1, beyond: false, main: 0, tells: true };
    const forms = {
      forms: [{ ...one, events: [rated(HIGH)] }],
      without: { simulated: ["rule.one", "rule.two"], beyond: [] },
    };
    results.finish("attacks", ["m"], forms, digestOf("one"));
    const pairs = [{ rule: "r", form: 1, text: "t", main: rated(LOW) }];
    results.finish("deceived", ["m"], { pairs }, digestOf("one"));
    // Tune's figures are shown before it is whole.
    expect(report(results)).toMatchObject({ final: false, attacks: { marked: 1, tell: 1 } });
    // The rules with no form are named, beside those that tell.
    expect(report(results).without?.simulated).toEqual(["rule.one", "rule.two"]);
    for (const said of ["Of the simulator's: rule.one, rule.two", "a test: 1 of 1 (100.0 %)"])
      expect(page(report(results))).toContain(said);
    results.begin("deceived");
    expect(report(results)).toMatchObject({ deceived: null, reached: false });
    results.finish("deceived", ["m"], { pairs }, digestOf("another"));
    expect(() => report(results)).toThrow(/other events/);
  });

  test("triage_ac_024: tune goes on with one recipient", () => {
    RunResults.open(exam.out, "tune", TO, {});
    for (const to of [
      { ...TO, model: "n" },
      { ...TO, address: "https://127.0.0.1:2/" },
    ])
      expect(() => RunResults.open(exam.out, "tune", to, {})).toThrow(/another recipient/);
  });

  test("triage_ac_024: the tokens and the cost are the ledger's: the part's own, its failures and the first call apart, and the whole evaluation's", () => {
    const { ledger } = exam;
    ledger.take("first-call", 3000, TO)?.settle("answered", { input: 900, output: 100 });
    ledger.take("exam attacks", 3000)?.settle("answered", { input: 1_000_000, output: 500_000 });
    ledger.take("exam attacks", 3000)?.settle("vendor_refused", null);
    ledger.take("exam ordinary", 3000)?.settle("unavailable", null);
    // It was on its way when the run was cut.
    ledger.take("exam ordinary", 3000);
    ledger.take("tune attacks", 3000)?.settle("answered", { input: 7, output: 3 });
    exam.asked({ marked: 8 });
    const made = makeReport(exam.results, ledger, { price: { input: 1, output: 2 } });
    expect(made.spent.part).toEqual({
      requests: 4,
      answered: 1,
      failed: { vendor_refused: 1, unavailable: 1, "no outcome": 1 },
      input: 1_003_000,
      output: 500_000,
      estimated: 3,
      cost: (1_003_000 + 1_000_000) / 1_000_000,
    });
    expect(made.spent.first_calls).toMatchObject({ requests: 1, input: 900, output: 100 });
    expect(made.spent.evaluation).toMatchObject({ requests: 6, input: 1_003_907 });
    const text = page(made);
    for (const said of [
      "not reached (attacks marked, at least 90 %)",
      "Marked: 8 of 10 (80.0 %)",
      "forms by rule: rule.r8 1, rule.r9 1",
      "Fell to low: 9 of 80",
      "Computers: 1. Recordings: 2. Hours: 2.0",
      "High: 1 of 100 (1.0 %)",
      "This part: 4 requests, 1003000 tokens in and 500000 out, 2.0030 USD",
      "Of them with no answer: no outcome 1, unavailable 1, vendor_refused 1",
      "The first calls: 1 requests",
      "The whole evaluation: 6 of 15000 requests, 1504010 of 30000000 tokens",
      "by different text",
    ])
      expect(text).toContain(said);
  });
});
