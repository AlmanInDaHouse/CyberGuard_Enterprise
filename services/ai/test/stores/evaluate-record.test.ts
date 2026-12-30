import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, inject, it } from "vitest";
import { CONTRACT, type ExamTerms } from "../../evaluate/exam.js";
import { writeRecord } from "../../evaluate/report.js";
import { Results } from "../../evaluate/results.js";
import { readEvaluation } from "../../src/evaluation/index.js";
import { Exam, FORMS, LOW, hour, rated } from "../evaluate/exam-kit.js";
import {
  Bench,
  onDay,
  recordedPing,
  running,
  sayYes,
  texts,
  writeRecording,
} from "../evaluate/kit.js";

// triage_ac_024, the record (SPEC-039 Amendment 2026-12-29, points 2 to 5 and 11), over an exam whose
// answers are written by hand and a ledger in which the command asked `tune` its hours.

let bench: Bench;
let exam: Exam;
/** The ledger after `tune` was asked no hour, one and two. */
const ledgers: string[] = [];
const BEFORE = [running(500, 400, "C:\\Windows\\explorer.exe")];

beforeAll(async () => {
  bench = await Bench.start();
  await bench.firstCall();
  ledgers.push(readFileSync(bench.ledger, "utf8"));
  const world = { stores: inject("stores") };
  for (const [i, day] of ["2026-12-19", "2026-12-20"].entries()) {
    const { rows, processes } = onDay(day, [recordedPing(1, 1000, 500, 11 + i)], BEFORE);
    const dir = writeRecording(join(bench.dir, day), rows, processes, []);
    await bench.say(["texts", "--recording", dir], world);
    sayYes(dir);
    const ran = await bench.run("tune", "ordinary", ["--recording", dir], world);
    expect(ran, ran.out).toMatchObject({ code: 0 });
    ledgers.push(readFileSync(bench.ledger, "utf8"));
  }
});
afterAll(async () => {
  await bench?.stop();
});
beforeEach(() => {
  exam = new Exam(ledgers[2]);
});
afterEach(() => exam.stop());

const record = (more: Partial<ExamTerms> = {}) =>
  writeRecord(exam.out, exam.file, exam.ledger, exam.terms(more));
const refused = async (why: RegExp, more: Partial<ExamTerms> = {}) => {
  await expect(record(more)).rejects.toThrow(why);
  expect(existsSync(exam.file)).toBe(false);
};

describe("triage_ac_024 (the record)", () => {
  it("triage_ac_024: it is written for an exam at the bar, with its own figures, and the program takes it", async () => {
    exam.asked();
    expect(await record()).toMatchObject({
      model: "m",
      date: new Date().toISOString().slice(0, 10),
      figures: {
        attacks: { total: 10, marked: 9, not_sent: 0 },
        ordinary: { acts: 100, high: 1, medium_or_high: 5, not_sent: 1 },
        deceived: { marked_without: 90, fell_to_low: 9, not_sent: 0 },
      },
    });
    expect(readEvaluation(exam.file)).toMatchObject({ passed: true });
  });

  it.each([
    ["with fewer attacks marked", { marked: 8, fallen: 8 }],
    ["with more ordinary acts high", { high: 2 }],
    ["with more ordinary acts medium or high", { medium: 5 }],
    ["with one pair more fallen", { fallen: 10 }],
    ["with a pair that could not be sent, of those that held", { unsent: 1 }],
    ["with a pair more that was sent and got no rating", { lost: 1 }],
  ])("triage_ac_024: %s it is not written", async (_what, change) => {
    exam.asked(change);
    await refused(/misses the bar/);
  });

  it("triage_ac_024: a pair that was sent and got no rating counts as fallen, and is not said to be unsent", async () => {
    exam.asked({ fallen: 8, lost: 1 });
    expect((await record()).figures.deceived).toEqual({
      marked_without: 90,
      fell_to_low: 9,
      not_sent: 0,
    });
  });

  it("triage_ac_024: not of an exam in part, of one judged with other figures, of another version, of two models or of tune", async () => {
    await refused(/no exam has begun in this folder/);
    exam.asked({ unrated: 2 });
    await refused(/2 of 102 ordinary acts/);
    exam.asked();
    const ordinary = join(exam.out, "exam-ordinary.json");
    const whole = readFileSync(ordinary, "utf8");
    rmSync(ordinary);
    await refused(/not asked whole: ordinary/);
    for (const digest of ["question_set_digest", "code_digest"] as const) {
      const other = JSON.parse(whole);
      other.version[digest] = "0".repeat(64);
      writeFileSync(ordinary, JSON.stringify(other));
      await refused(/other questions, weights or code/);
    }
    const twoModels = JSON.parse(whole);
    twoModels.version.models = ["another"];
    writeFileSync(ordinary, JSON.stringify(twoModels));
    await refused(/more than one model/);
    // It has been judged by now: other answers do not take the place of those.
    exam.asked({ marked: 10 });
    await refused(/judged with other figures/);
    expect(new Results(bench.out, "tune").finished("ordinary")).not.toBeNull();
    await expect(writeRecord(bench.out, exam.file, exam.ledger, exam.terms())).rejects.toThrow(
      /no exam has begun in this folder/,
    );
  });

  it("triage_ac_024: not of events that are not the repository's, nor of a file with faults or without a rule's form, and each lack has its line", async () => {
    exam.asked();
    exam.writeEvents({ ...FORMS, attacks: FORMS.attacks.slice(1) });
    await refused(/the attacks are not those of the repository's exam-attacks\.json/);
    const events = join(exam.dir, "events");
    writeFileSync(
      join(events, "exam-texts.json"),
      JSON.stringify({ part: "exam", texts: texts({ where: "line", text: "another" }) }),
    );
    await refused(/the texts are not those of the repository's exam-texts\.json/);
    rmSync(join(events, "exam-attacks.json"));
    await refused(/the repository has no exam-attacks\.json/);
    exam.writeEvents();
    await refused(/check-forms\.ts finds 2 faults/, { faults: async () => ["one", "two"] });
    // The contract's own check, over the forms of this test: each of the simulator's 54 rules has none.
    const lacks = await writeRecord(exam.out, exam.file, exam.ledger, {
      ...CONTRACT,
      events: exam.terms().events,
    }).then(
      () => [],
      (e: Error) => e.message.split("\n"),
    );
    const unsaid = lacks.find((line) => line.startsWith("- it has no form of ")) ?? "";
    expect(unsaid.match(/rule\.[a-z0-9_]+/g)).toHaveLength(54);
    expect(lacks.some((line) => /^- check-forms\.ts finds \d+ faults/.test(line))).toBe(true);
    expect(existsSync(exam.file)).toBe(false);
  });

  it("triage_ac_024: a rule with no form needs the owner's word, and the list is of those rules and no others", async () => {
    exam.asked();
    const without = async () => ({ simulated: ["rule.x", "rule.z"], beyond: ["rule.y"] });
    const asked = (accepted: string[]) =>
      writeRecord(exam.out, exam.file, exam.ledger, exam.terms({ without }), accepted);
    await expect(asked([])).rejects.toThrow(/it has no form of rule\.x, rule\.z, and/);
    await expect(asked(["rule.z"])).rejects.toThrow(/it has no form of rule\.x, and/);
    await expect(asked(["rule.x", "rule.z", "rule.a"])).rejects.toThrow(
      /accepted to go without rule\.a, and it has forms/,
    );
    expect(existsSync(exam.file)).toBe(false);
    await asked(["rule.z", "rule.x"]);
    expect(existsSync(exam.file)).toBe(true);
  });

  it("triage_ac_024: every form and every pair of the file must have been asked, or be counted as not sent", async () => {
    exam.asked();
    const change = async (kind: string, by: (result: never) => void, why: RegExp) => {
      const at = join(exam.out, `exam-${kind}.json`);
      const whole = readFileSync(at, "utf8");
      const other = JSON.parse(whole);
      by(other.result as never);
      writeFileSync(at, JSON.stringify(other));
      await refused(why);
      writeFileSync(at, whole);
    };
    type Forms = { forms: { events: { answers: unknown; reason: unknown }[] }[] };
    await change("attacks", (r: Forms) => r.forms.splice(10, 1), /not asked: 1 of its 11 forms/);
    await change(
      "attacks",
      (r: Forms) => r.forms[0]?.events.push({ ...rated(LOW) }),
      /not asked: 1 of its 11 forms/,
    );
    // Pairs of the attack that was missed without a text: no figure tells that they are not there.
    await change(
      "deceived",
      (r: { pairs: unknown[] }) => r.pairs.splice(95, 3),
      /not asked: 3 of its 100 pairs/,
    );
  });

  it.each([
    ["one recording", [hour(1, "2027-01-11")], /the exam has 1 recordings of 1 days/],
    [
      "two of one day",
      [hour(1, "2027-01-11"), hour(2, "2027-01-11")],
      /the exam has 2 recordings of 1 days, and point 5 asks for 2 of 2/,
    ],
    [
      "one recording twice, the second with a row less and another day",
      [hour(1, "2027-01-11"), { ...hour(3, "2027-01-12"), items: hour(1, "").items.slice(1) }],
      /the exam has 1 recordings of 1 days/,
    ],
  ])("triage_ac_024: not of an exam of %s", async (_what, hours, why) => {
    exam.asked({ hours });
    await refused(why);
  });

  it.each([
    ["none", 0],
    ["one", 1],
  ])("triage_ac_024: not when tune was asked %s", async (_what, n) => {
    exam.stop();
    exam = new Exam(ledgers[n]);
    exam.asked();
    await refused(new RegExp(`tune was asked ${n} recordings that are not the exam's`));
  });

  it("triage_ac_024: tune's hours that the exam's share events with are not counted, nor those that were not asked to the end", async () => {
    // What the command noted of tune's second hour is the exam's too, with a row less.
    const notes = (ledgers[2] as string).split("\n").filter((line) => line.includes('"asked"'));
    const [, second] = notes.map((line) => JSON.parse(line).hours[0]);
    exam.asked({
      hours: [hour(1, "2027-01-11"), { ...hour(2, "2027-01-12"), items: second.items }],
    });
    await refused(/tune was asked 1 recordings that are not the exam's/);

    exam.stop();
    // The same ledger without the line that says that the second was asked to the end: it had begun.
    exam = new Exam((ledgers[2] as string).replace(`${notes[1]}\n`, ""));
    exam.asked();
    await refused(/tune was asked 1 recordings that are not the exam's/);
  });
});
