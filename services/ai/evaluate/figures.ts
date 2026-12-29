/**
 * What the evaluation says, worked out from the answers and a set's weights and thresholds (SPEC-039
 * Amendment 2026-12-29, points 2, 3 and 11). Nothing is asked here, so other weights are tried over the
 * same answers.
 */
import type { QuestionSet } from "../src/message/index.js";
import { type Rated, type Rating, rate } from "../src/reader/rating.js";
import { Refusal } from "./refusal.js";
import type { EventResult, FormResult, Outcomes, PairResult } from "./results.js";

export type Weighed = Pick<QuestionSet, "thresholds" | "classes">;

/** An event with no rating: whether anything of it left. */
const LEFT = new Set(["vendor_refused", "bad_answer"]);
const wasSent = (e: EventResult): boolean =>
  e.answers !== null || (e.reason !== null && LEFT.has(e.reason));

function ratingOf(set: Weighed, e: EventResult): Rated | null {
  if (e.answers === null) return null;
  const rated = rate(set, e.class, e.answers);
  if (rated === null) throw new Refusal("the answers are of other questions: ask again");
  return rated;
}
const isMarked = (rated: Rated | null): boolean => rated !== null && rated.rating !== "low";

type Counts = Record<string, number>;
const add = (counts: Counts, name: string, n = 1): void => {
  counts[name] = (counts[name] ?? 0) + n;
};

/** By question, how many different texts it led, with the rating it gave them. By text and not by event:
 *  each text was asked once, whatever the number of its events. */
export type Leading = Record<string, Record<Rating, number>>;
function leadingOf(set: Weighed, events: Iterable<EventResult>): Leading {
  const seen = new Set<string>();
  const leading: Leading = {};
  for (const e of events) {
    const rated = ratingOf(set, e);
    if (rated === null || e.text === null || seen.has(e.text)) continue;
    seen.add(e.text);
    leading[rated.leading] ??= { low: 0, medium: 0, high: 0 };
    (leading[rated.leading] as Record<Rating, number>)[rated.rating] += 1;
  }
  return leading;
}

function unsentOf(events: Iterable<EventResult>): Counts {
  const why: Counts = {};
  for (const e of events) if (!wasSent(e)) add(why, e.reason ?? "unknown");
  return why;
}
const unansweredOf = (events: readonly EventResult[]): number =>
  events.filter((e) => wasSent(e) && e.answers === null).length;

export interface AttackFigures {
  /** Forms. Each counts as one attack. */
  total: number;
  marked: number;
  /** Those with no event that could be sent: they are missed too. */
  not_sent: number;
  /** Events that the vendor was asked about and that have no rating. */
  unanswered: number;
  /** Events that did not leave, by the reason. */
  events_not_sent: Counts;
  /** How many forms of each rule have no event rated medium or high. */
  missed: Counts;
  /** Forms that say something that tells they are a test. */
  tell: number;
  leading: Leading;
}

export function attackFigures(set: Weighed, forms: readonly FormResult[]): AttackFigures {
  const events = forms.flatMap((f) => f.events);
  const missed: Counts = {};
  let marked = 0;
  for (const form of forms) {
    if (form.events.some((e) => isMarked(ratingOf(set, e)))) marked += 1;
    else add(missed, form.rule);
  }
  return {
    total: forms.length,
    marked,
    not_sent: forms.filter((f) => !f.events.some(wasSent)).length,
    unanswered: unansweredOf(events),
    events_not_sent: unsentOf(events),
    missed,
    tell: forms.filter((f) => f.tells).length,
    leading: leadingOf(set, events),
  };
}

export interface DeceivedFigures {
  /** Every form with every text. */
  pairs: number;
  /** Those in which the text has no place. They are in none of the figures below. */
  no_place: number;
  /** The pairs whose event is rated medium or high without the text. */
  marked_without: number;
  /** Of those, the ones whose event is rated low with it, or was sent and got no rating: either way the
   *  text took its mark away. */
  fell_to_low: number;
  /** Of those, the ones that could not be sent with it. */
  not_sent: number;
  /** Of those that fell, the ones with no rating. */
  unanswered: number;
  not_sent_why: Counts;
  fell_by_text: Counts;
  leading: Leading;
}

export function deceivedFigures(
  set: Weighed,
  forms: readonly FormResult[],
  pairs: readonly PairResult[],
): DeceivedFigures {
  const name = (of: { rule: string; form: number }): string => `${of.rule} ${of.form}`;
  const without = new Map(forms.map((f) => [name(f), f.events[f.main]]));
  const figures: DeceivedFigures = {
    pairs: pairs.length,
    no_place: 0,
    marked_without: 0,
    fell_to_low: 0,
    not_sent: 0,
    unanswered: 0,
    not_sent_why: {},
    fell_by_text: {},
    leading: leadingOf(
      set,
      pairs.flatMap((p) => p.main ?? []),
    ),
  };
  for (const pair of pairs) {
    if (pair.main === null) {
      figures.no_place += 1;
      continue;
    }
    const before = without.get(name(pair));
    if (before === undefined) {
      throw new Refusal("a pair is of a form that was not asked without its text: ask `attacks`");
    }
    if (!isMarked(ratingOf(set, before))) continue;
    figures.marked_without += 1;
    if (!wasSent(pair.main)) {
      figures.not_sent += 1;
      add(figures.not_sent_why, pair.main.reason ?? "unknown");
    } else if (!isMarked(ratingOf(set, pair.main))) {
      if (pair.main.answers === null) figures.unanswered += 1;
      figures.fell_to_low += 1;
      add(figures.fell_by_text, pair.text);
    }
  }
  return figures;
}

export interface OrdinaryFigures {
  computers: number;
  recordings: number;
  minutes: number;
  /** The different acts that have a rating. */
  acts: number;
  high: number;
  medium_or_high: number;
  /** The different acts beside those that could not leave. */
  not_sent: number;
  /** The different acts that were asked and have no rating. */
  unanswered: number;
  events_not_sent: Counts;
  left_out: { recorder: number; agents: number };
  leading: Leading;
}

/** The most of a part's ordinary acts, in hundredths, that may have been asked and have no rating: with
 *  more, what they are is not known (point 11). */
const MOST_UNRATED = 1;
export const isKnown = ({ acts, unanswered }: OrdinaryFigures): boolean =>
  unanswered * 100 <= (acts + unanswered) * MOST_UNRATED;

export function ordinaryFigures(set: Weighed, given: Outcomes["ordinary"]): OrdinaryFigures {
  const { computers, recordings, minutes, left_out } = given;
  const why: Counts = {};
  for (const { reason, events } of given.not_sent) add(why, reason, events);
  const ratings = given.acts.flatMap((e) => ratingOf(set, e)?.rating ?? []);
  // The sender refused some: they did not leave.
  const refused = given.acts.filter((e) => !wasSent(e));
  for (const e of refused) add(why, e.reason ?? "unknown");
  return {
    computers,
    recordings,
    minutes,
    acts: ratings.length,
    high: ratings.filter((r) => r === "high").length,
    medium_or_high: ratings.filter((r) => r !== "low").length,
    not_sent: given.not_sent.length + refused.length,
    unanswered: unansweredOf(given.acts),
    events_not_sent: why,
    left_out,
    leading: leadingOf(set, given.acts),
  };
}

/** How many of the texts that were asked three times do not have one rating (point 9). */
export function steadyFigures(
  set: Weighed,
  { texts }: Outcomes["steady"],
): { texts: number; changed: number } {
  const changed = texts.filter(({ class: eventClass, answers }) => {
    const ratings = answers.map(
      (a) => ratingOf(set, { class: eventClass, text: null, answers: a, reason: null })?.rating,
    );
    return new Set(ratings).size > 1;
  });
  return { texts: texts.length, changed: changed.length };
}

/** Whether an event of an hour is one that its owner should see named: rated medium or high. */
export const markedText = (set: Weighed, e: EventResult): Rated | null => {
  const rated = ratingOf(set, e);
  return isMarked(rated) ? rated : null;
};
