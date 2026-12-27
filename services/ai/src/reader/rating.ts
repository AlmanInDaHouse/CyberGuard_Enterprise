/**
 * The rating of a text from its answers (SPEC-039 §Operational §4). One strong sign is enough, so the
 * greatest product decides and the page can say which question it was.
 */
import type { EventClass } from "../filter/index.js";
import type { QuestionSet } from "../message/index.js";

export type Rating = "low" | "medium" | "high";

export interface Rated {
  rating: Rating;
  /** The greatest product, from 0 to 1, not rounded. */
  probability: number;
  /** The id of the question it comes from. */
  leading: string;
}

/**
 * `null` when the answers are not those of the class's questions, each from 0 to 1: such an answer
 * rates nothing, and never low.
 *
 * On a tie the question that comes first in the set's file leads, so the same answers always give
 * the same mark. The thresholds are compared with the product as it is, before any rounding.
 */
export function rate(
  set: Pick<QuestionSet, "thresholds" | "classes">,
  eventClass: EventClass,
  answers: Readonly<Record<string, number>>,
): Rated | null {
  const questions = set.classes[eventClass];
  if (Object.keys(answers).length !== questions.length) return null;
  let greatest: { id: string; product: number } | null = null;
  for (const { id, weight } of questions) {
    const answer = Object.hasOwn(answers, id) ? answers[id] : undefined;
    if (answer === undefined || !(answer >= 0 && answer <= 1)) return null;
    const product = answer * weight;
    if (greatest === null || product > greatest.product) greatest = { id, product };
  }
  if (greatest === null) return null;
  const { medium, high } = set.thresholds;
  return {
    rating: greatest.product < medium ? "low" : greatest.product < high ? "medium" : "high",
    probability: greatest.product,
    leading: greatest.id,
  };
}
