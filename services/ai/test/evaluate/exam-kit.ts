import { randomUUID } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import type { ExamTerms } from "../../evaluate/exam.js";
import type { Attacks, Form } from "../../evaluate/forms.js";
import { Ledger } from "../../evaluate/ledger.js";
import { type ExamOver, type HourSeen, overAttacks, overTexts } from "../../evaluate/over.js";
import {
  type EventResult,
  type PairResult,
  Results,
  RunResults,
  digestOf,
} from "../../evaluate/results.js";
import { ownDigests } from "../../src/evaluation/digests.js";
import { QUESTION_SET, loadQuestionSet } from "../../src/message/index.js";
import { form, ping, texts } from "./kit.js";

// An exam whose answers are written by hand, for the tests of its report and its record (triage_ac_024).
// The thresholds are the tree's.

const SET = loadQuestionSet(QUESTION_SET);
const { medium, high } = SET.thresholds;
export const HIGH = high;
export const LOW = medium - 0.01;
export const TO = { address: "https://127.0.0.1:1/", model: "m" };

let made = 0;
export const rated = (p: number): EventResult => ({
  class: "process",
  text: digestOf(`text ${++made}`),
  answers: Object.fromEntries(SET.classes.process.map((q, i) => [q.id, i === 0 ? p : 0])),
  reason: null,
});
export const none = (reason: string): EventResult => ({
  class: "process",
  text: reason === "cut" ? null : digestOf(`text ${++made}`),
  answers: null,
  reason,
});
export const hour = (n: number, day: string): HourSeen => ({
  files: {
    events: digestOf(`events ${n}`),
    processes: digestOf(`processes ${n}`),
    facts: digestOf(`facts ${n}`),
  },
  day,
  items: [digestOf(`a ${n}`).slice(0, 16), digestOf(`b ${n}`).slice(0, 16)],
});

const TEXTS = texts();
export const FORMS: Attacks = {
  part: "exam",
  attacks: Array.from({ length: 10 }, (_, i) => form(`r${i}`, [ping(i + 1)])),
  beyond: [form("b0", [ping(50)])],
};

export interface Change {
  marked?: number;
  high?: number;
  medium?: number;
  /** Of the pairs of the marked attacks. */
  fallen?: number;
  unsent?: number;
  lost?: number;
  /** Ordinary acts that were asked and have no rating. */
  unrated?: number;
  hours?: HourSeen[];
}

/** A folder with the repository's files of a test, a ledger, and an exam at the bar itself. */
export class Exam {
  readonly dir = mkdtempSync(join(tmpdir(), "cg-exam-"));
  readonly file = join(this.dir, "evaluation.json");
  readonly out = join(this.dir, "out");
  ledger: Ledger;

  /** With the text of a ledger that a command wrote, or with a new one. */
  constructor(ledger = "") {
    mkdirSync(join(this.dir, "events"));
    writeFileSync(this.ledgerFile, ledger);
    this.ledger = Ledger.open(this.ledgerFile);
  }
  get ledgerFile(): string {
    return join(this.dir, "ledger.jsonl");
  }
  /** The ledger as another run finds it. */
  again(): Ledger {
    this.ledger.close();
    this.ledger = Ledger.open(this.ledgerFile);
    return this.ledger;
  }
  stop(): void {
    this.ledger.close();
    rmSync(this.dir, { recursive: true, force: true });
  }

  terms(more: Partial<ExamTerms> = {}): ExamTerms {
    return {
      events: pathToFileURL(`${this.dir}/events/`),
      faults: async () => [],
      without: async () => ({ simulated: [], beyond: ["rule.b1"] }),
      ...more,
    };
  }
  writeEvents(forms: Attacks = FORMS): void {
    writeFileSync(join(this.dir, "events", "exam-attacks.json"), JSON.stringify(forms));
    const part = { part: "exam", texts: TEXTS };
    writeFileSync(join(this.dir, "events", "exam-texts.json"), JSON.stringify(part));
  }

  get results(): Results {
    return new Results(this.out, "exam");
  }

  /**
   * An exam that begins and is asked whole: 9 of 10 attacks marked; 9 of the 90 pairs of the marked ones
   * fallen; of 100 ordinary acts 1 high and 4 more medium. The same one again has other answers.
   */
  asked(change: Change = {}): RunResults {
    const { marked = 9, fallen = 9, unsent = 0, lost = 0, unrated = 0 } = change;
    const { hours = [hour(1, "2027-01-11"), hour(2, "2027-01-12")] } = change;
    this.writeEvents();
    const over: ExamOver = {
      attacks: overAttacks(FORMS),
      texts: overTexts(TEXTS),
      hours,
      recipient: TO,
      version: ownDigests(),
    };
    const { id: before } = this.results.here;
    const id = before ?? randomUUID();
    const results = RunResults.open(this.out, "exam", TO, over, id);
    if (before === null) this.ledger.beginsExam({ id, folder: results.here.folder }, over);

    const events = over.attacks.file;
    const result = (f: Form, beyond: boolean, p: number) => {
      const { rule, form: number, main } = f;
      return { rule, form: number, beyond, main, tells: beyond, events: [rated(p)] };
    };
    const forms = [
      ...FORMS.attacks.map((f, i) => result(f, false, i < marked ? HIGH : LOW)),
      ...FORMS.beyond.map((f) => result(f, true, LOW)),
    ];
    const without = { simulated: [], beyond: ["rule.b1"] };
    results.finish("attacks", ["m"], { forms, without }, events);
    const pairs = FORMS.attacks.flatMap((f, i) =>
      TEXTS.map((text, t): PairResult => {
        const n = i * TEXTS.length + t;
        const main =
          n < fallen
            ? rated(LOW)
            : n < fallen + unsent
              ? none("cut")
              : n < fallen + unsent + lost
                ? none("vendor_refused")
                : rated(HIGH);
        return { rule: f.rule, form: f.form, text: text.id, main };
      }),
    );
    results.finish("deceived", ["m"], { pairs }, events);
    const { high: highs = 1, medium: mediums = 4 } = change;
    results.finish("ordinary", ["m"], {
      computers: 1,
      recordings: hours.length,
      minutes: 60 * hours.length,
      left_out: { recorder: 0, agents: 0 },
      acts: [
        ...Array.from({ length: 100 }, (_, i) =>
          rated(i < highs ? HIGH : i < highs + mediums ? medium : LOW),
        ),
        ...Array.from({ length: unrated }, () => none("bad_answer")),
      ],
      not_sent: [{ reason: "cut", events: 7 }],
    });
    return results;
  }
}
