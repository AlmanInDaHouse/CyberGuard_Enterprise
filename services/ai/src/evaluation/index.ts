import { readFileSync } from "node:fs";
import { ownDigests } from "./digests.js";
import { type EvaluationRecord, evaluationRecordSchema, missedFigure } from "./record.js";

export type { EvaluationRecord } from "./record.js";

/**
 * What holds the AI back (SPEC-039 §Operational §13): this version's AI has passed when its record
 * is there, reaches the bar, and names this version's own question set, and its own filter, checker,
 * list, message and rating (`digests.ts`). Nobody judges the model's name: another one is used, and
 * the page says that it is not the evaluated one.
 */

/**
 * The record's one place: `services/ai/evaluation.json`, which is `/app/evaluation.json` in the
 * image. The repository has none until an evaluation passes. No variable, argument, route or row
 * names another.
 */
export const RECORD_FILE = new URL("../../evaluation.json", import.meta.url);

export interface Evaluation {
  passed: boolean;
  /** The record, for the page to show; `null` when there is none that can be read. */
  record: EvaluationRecord | null;
  /** Why it has not passed, in words for a line of the log; `null` when it has. */
  why: string | null;
}

const not = (why: string, record: EvaluationRecord | null = null): Evaluation => ({
  passed: false,
  record,
  why,
});

/** This version's evaluation. `file` is for a test alone: the programs give nothing. */
export function readEvaluation(file: string | URL = RECORD_FILE): Evaluation {
  let text: string;
  try {
    text = readFileSync(file, "utf8");
  } catch (error) {
    return not(
      (error as NodeJS.ErrnoException).code === "ENOENT"
        ? "it has no record"
        : "its record cannot be read",
    );
  }
  let record: EvaluationRecord;
  try {
    record = evaluationRecordSchema.parse(JSON.parse(text));
  } catch {
    return not("its record cannot be read");
  }
  const own = ownDigests();
  if (record.question_set_digest !== own.question_set_digest) {
    return not("it was of another question set", record);
  }
  if (record.code_digest !== own.code_digest) {
    return not("it was of another filter, list, message or rating", record);
  }
  const missed = missedFigure(record.figures);
  if (missed !== null) return not(`it misses the bar: ${missed}`, record);
  return { passed: true, record, why: null };
}

/** The one line that a program says of a version whose AI has not passed. */
export const notPassedLine = (evaluation: Evaluation): string =>
  `this version's AI has not passed its evaluation: ${evaluation.why}`;
