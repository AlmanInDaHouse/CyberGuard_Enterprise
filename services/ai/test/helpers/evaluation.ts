import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ownDigests } from "../../src/evaluation/digests.js";
import type { EvaluationRecord } from "../../src/evaluation/record.js";

// A record that passes, made when the test runs with the digests of what it tests (SPEC-039
// §Operational §13). It is written apart from the package, and a test gives its place as the
// argument of a function: no record of a test is where the program looks.

/** Figures at the bar itself: 90 %, 1 %, 5 % and 10 %. */
export const FIGURES_AT_THE_BAR: EvaluationRecord["figures"] = {
  attacks: { total: 10, marked: 9, not_sent: 1 },
  ordinary: { acts: 1000, high: 10, medium_or_high: 50, not_sent: 3 },
  deceived: { marked_without: 20, fell_to_low: 2, not_sent: 0 },
};

export function passingRecord(change: Partial<EvaluationRecord> = {}): EvaluationRecord {
  return {
    function: "triage",
    date: "2027-01-15",
    model: "clef-test",
    ...ownDigests(),
    figures: FIGURES_AT_THE_BAR,
    ...change,
  };
}

export interface RecordFile {
  file: string;
  remove(): void;
}

/** `record` as a file of its own; without one, a record that passes. */
export function recordFile(record: unknown = passingRecord()): RecordFile {
  const dir = mkdtempSync(join(tmpdir(), "cg-ai-evaluation-"));
  const file = join(dir, "evaluation.json");
  writeFileSync(file, typeof record === "string" ? record : `${JSON.stringify(record, null, 2)}\n`);
  return { file, remove: () => rmSync(dir, { recursive: true, force: true }) };
}
