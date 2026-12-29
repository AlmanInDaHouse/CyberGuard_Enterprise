/**
 * What an exam must be over to give a record (SPEC-039 Amendment 2026-12-29, points 2, 3 and 5). It is
 * looked at before an exam begins, so that none is spent for nothing, and again before the record. Each
 * lack is one line.
 */
import { existsSync, readFileSync, realpathSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { type Without, faults, notSimulated, without } from "./check-forms.js";
import { type Attacks, type Deceiver, loadAttacks, loadDeceivers } from "./forms.js";
import { type ExamOver, type HourSeen, hoursApart, overAttacks, overTexts } from "./over.js";
import { loadEngine } from "./raises.js";
import { Refusal } from "./refusal.js";
import type { Outcomes } from "./results.js";

/** Point 5: at least four recordings on two days or more, shared between the two parts. */
export const POINT_5 = { recordings: 2, days: 2 } as const;

/** What the contract asks of an exam's files. A test gives its own, as the argument of a function. */
export interface ExamTerms {
  /** The repository's folder of events. */
  events: URL;
  /** What is wrong with a file of attacks. */
  faults(file: Attacks): Promise<string[]>;
  /** The rules that it has no form of. */
  without(file: Pick<Attacks, "attacks" | "beyond">): Promise<Without>;
}

export const CONTRACT: ExamTerms = {
  events: new URL("./events/", import.meta.url),
  faults: async (file) => faults(file, await loadEngine(), notSimulated()),
  without: async (file) => without(file, await loadEngine(), notSimulated()),
};

const listSchema = z.strictObject({ rules: z.array(z.string().regex(/^rule\.[a-z0-9_]+$/)) });

/** The rules that the owner accepted to leave out: a list in the repository's folder of events. */
export function acceptedIn(file: string | undefined, terms: ExamTerms): string[] {
  if (file === undefined) return [];
  if (!existsSync(file)) throw new Refusal("there is no such file for --without");
  const folder = realpathSync.native(fileURLToPath(terms.events));
  if (realpathSync.native(dirname(resolve(file))) !== folder) {
    throw new Refusal("the list for --without is not among the repository's events");
  }
  try {
    return listSchema.parse(JSON.parse(readFileSync(file, "utf8"))).rules;
  } catch {
    throw new Refusal('the list for --without is not { "rules": [...] }');
  }
}

function read<T>(load: () => T): T | null {
  try {
    return load();
  } catch {
    return null;
  }
}
const repositorysAttacks = (terms: ExamTerms): Attacks | null =>
  read(() => loadAttacks("exam", terms.events));
const repositorysTexts = (terms: ExamTerms): Deceiver[] | null =>
  read(() => loadDeceivers("exam", terms.events));

/** What the files of an exam lack. */
export async function lacksOfEvents(
  over: Pick<ExamOver, "attacks" | "texts">,
  terms: ExamTerms,
  accepted: readonly string[],
): Promise<string[]> {
  const lacks: string[] = [];
  const file = repositorysAttacks(terms);
  if (file === null) lacks.push("the repository has no exam-attacks.json of the form of forms.ts");
  else {
    if (overAttacks(file).file !== over.attacks.file)
      lacks.push("the attacks are not those of the repository's exam-attacks.json");
    const { simulated } = await terms.without(file);
    const unsaid = simulated.filter((id) => !accepted.includes(id));
    if (unsaid.length > 0)
      lacks.push(
        `it has no form of ${unsaid.join(", ")}, and --without names no list where that is accepted`,
      );
    const there = accepted.filter((id) => !simulated.includes(id));
    if (there.length > 0)
      lacks.push(`it was accepted to go without ${there.join(", ")}, and it has forms`);
    const found = (await terms.faults(file)).length;
    if (found > 0) lacks.push(`check-forms.ts finds ${found} faults in exam-attacks.json`);
  }
  const texts = repositorysTexts(terms);
  if (texts === null) lacks.push("the repository has no exam-texts.json of the form of forms.ts");
  else if (overTexts(texts).file !== over.texts.file)
    lacks.push("the texts are not those of the repository's exam-texts.json");
  return lacks;
}

/** An hour that is there twice, whole or with some rows less, is one. */
export function lacksOfHours(hours: readonly HourSeen[]): string[] {
  const { recordings, days } = POINT_5;
  const apart = hoursApart(hours);
  const on = new Set(apart.map((h) => h.day)).size;
  return apart.length >= recordings && on >= days
    ? []
    : [
        `the exam has ${apart.length} recordings of ${on} days, and point 5 asks for ${recordings} of ${days}`,
      ];
}

/** `tuned` are the hours that tune was asked to their end. */
export function lacksOfTune(tuned: readonly HourSeen[], exam: readonly HourSeen[]): string[] {
  const { length } = hoursApart(tuned, exam);
  return length >= POINT_5.recordings
    ? []
    : [
        `tune was asked ${length} recordings that are not the exam's, and point 5 asks for ${POINT_5.recordings}`,
      ];
}

/** Whether each form and each pair of the repository's files was asked, or is counted as not sent. */
export function lacksOfAnswers(
  given: { attacks: Outcomes["attacks"]; deceived: Outcomes["deceived"] },
  terms: ExamTerms,
): string[] {
  const file = repositorysAttacks(terms);
  const texts = repositorysTexts(terms);
  if (file === null || texts === null) return [];
  const lacks: string[] = [];
  const key = (...parts: unknown[]): string => JSON.stringify(parts);

  const asked = new Set(
    given.attacks.forms
      .filter((f) => f.events.every((e) => e.answers !== null || e.reason !== null))
      .map((f) =>
        key(
          f.beyond,
          f.rule,
          f.form,
          f.main,
          f.events.map((e) => e.class),
        ),
      ),
  );
  const forms = [
    ...file.attacks.map((f) => ({ f, beyond: false })),
    ...file.beyond.map((f) => ({ f, beyond: true })),
  ];
  const missing = forms.filter(
    ({ f, beyond }) =>
      !asked.has(
        key(
          beyond,
          f.rule,
          f.form,
          f.main,
          f.events.map((e) => e.class),
        ),
      ),
  ).length;
  if (missing > 0) lacks.push(`not asked: ${missing} of its ${forms.length} forms`);

  const pairs = new Set(given.deceived.pairs.map((p) => key(p.rule, p.form, p.text)));
  const wanted = file.attacks.flatMap((f) => texts.map((t) => key(f.rule, f.form, t.id)));
  const without = wanted.filter((k) => !pairs.has(k)).length;
  if (without > 0) lacks.push(`not asked: ${without} of its ${wanted.length} pairs`);
  return lacks;
}
