/**
 * What an exam must be over to give a record (SPEC-039 Amendment 2026-12-29, points 2, 3 and 5). It is
 * looked at before an exam begins, so that none is spent for nothing, and again before the record. Each
 * lack is one line.
 */
import { faults, notSimulated } from "./check-forms.js";
import { type Attacks, type Deceiver, loadAttacks, loadDeceivers } from "./forms.js";
import { type ExamOver, type HourSeen, hoursApart, overAttacks, overTexts } from "./over.js";
import { loadEngine } from "./raises.js";
import type { Outcomes } from "./results.js";

/** Point 2: the rules that the simulator can raise, those that it cannot, and the forms of each. */
export const POINT_2 = { simulated: 54, beyond: 15, forms: 3 } as const;
/** Point 5: at least four recordings on two days or more, shared between the two parts. */
export const POINT_5 = { recordings: 2, days: 2 } as const;

/** What the contract asks of an exam's files. A test gives its own, as the argument of a function. */
export interface ExamTerms {
  /** The repository's folder of events. */
  events: URL;
  /** What is wrong with a file of attacks. */
  faults(file: Attacks): Promise<string[]>;
  /** Forms. */
  attacks: number;
  beyond: number;
}

export const CONTRACT: ExamTerms = {
  events: new URL("./events/", import.meta.url),
  faults: async (file) => faults(file, await loadEngine(), notSimulated()),
  attacks: POINT_2.simulated * POINT_2.forms,
  beyond: POINT_2.beyond * POINT_2.forms,
};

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
): Promise<string[]> {
  const lacks: string[] = [];
  const file = repositorysAttacks(terms);
  if (file === null) lacks.push("the repository has no exam-attacks.json of the form of forms.ts");
  else {
    if (overAttacks(file).file !== over.attacks.file)
      lacks.push("the attacks are not those of the repository's exam-attacks.json");
    const [attacks, beyond] = [file.attacks.length, file.beyond.length];
    if (attacks !== terms.attacks)
      lacks.push(`it has ${attacks} forms of attacks, and point 2 asks for ${terms.attacks}`);
    if (beyond !== terms.beyond)
      lacks.push(
        `it has ${beyond} forms beyond the simulator, and point 2 asks for ${terms.beyond}`,
      );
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
