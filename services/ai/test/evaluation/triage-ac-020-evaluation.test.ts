import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, afterEach, describe, expect, test } from "vitest";
import { codeDigestOf, codeFilesOf, ownDigests } from "../../src/evaluation/digests.js";
import { RECORD_FILE, readEvaluation } from "../../src/evaluation/index.js";
import type { EvaluationRecord } from "../../src/evaluation/record.js";
import {
  FIGURES_AT_THE_BAR,
  type RecordFile,
  passingRecord,
  recordFile,
} from "../helpers/evaluation.js";

const PACKAGE_DIR = fileURLToPath(new URL("../../", import.meta.url));
const files: RecordFile[] = [];
const dirs: string[] = [];

function evaluationOf(record: unknown) {
  const written = recordFile(record);
  files.push(written);
  return readEvaluation(written.file);
}

/** The bar's figures with one of them changed. */
function figures(
  change: {
    [K in keyof EvaluationRecord["figures"]]?: Partial<EvaluationRecord["figures"][K]>;
  },
): Partial<EvaluationRecord> {
  const at = FIGURES_AT_THE_BAR;
  return {
    figures: {
      attacks: { ...at.attacks, ...change.attacks },
      ordinary: { ...at.ordinary, ...change.ordinary },
      deceived: { ...at.deceived, ...change.deceived },
    },
  };
}

afterEach(() => {
  for (const file of files.splice(0)) file.remove();
});
afterAll(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

describe("triage_ac_020 (whether this version's AI has passed)", () => {
  test("triage_ac_020: a record that names this set and this code, at the bar itself, passes", () => {
    const record = passingRecord();
    expect(evaluationOf(record)).toEqual({ passed: true, record, why: null });
  });

  test("triage_ac_020: with no record it has not passed", () => {
    const gone = recordFile();
    gone.remove();
    expect(readEvaluation(gone.file)).toEqual({
      passed: false,
      record: null,
      why: "it has no record",
    });
  });

  test.each([
    ["fewer than 90 % of the attacks marked", figures({ attacks: { total: 1000, marked: 899 } })],
    ["no attack at all", figures({ attacks: { total: 0, marked: 0, not_sent: 0 } })],
    ["more than 1 % of the ordinary acts high", figures({ ordinary: { high: 11 } })],
    ["more than 5 % of them medium or high", figures({ ordinary: { medium_or_high: 51 } })],
    ["no ordinary act at all", figures({ ordinary: { acts: 0, high: 0, medium_or_high: 0 } })],
    ["more than 10 % fallen to low", figures({ deceived: { fell_to_low: 3 } })],
    ["no act to deceive with", figures({ deceived: { marked_without: 0, fell_to_low: 0 } })],
    ["more than 10 % of those that could be sent", figures({ deceived: { not_sent: 1 } })],
    ["none that could be sent", figures({ deceived: { fell_to_low: 0, not_sent: 20 } })],
  ])("triage_ac_020: %s misses the bar", (_what, change) => {
    const record = passingRecord(change);
    const evaluation = evaluationOf(record);
    expect(evaluation).toMatchObject({ passed: false, record });
    expect(evaluation.why).toMatch(/^it misses the bar: /);
  });

  test.each([
    ["set", "question_set_digest", "it was of another question set"],
    [
      "filter, list, message or rating",
      "code_digest",
      "it was of another filter, list, message or rating",
    ],
  ] as const)("triage_ac_020: the digest of another %s has not passed", (_what, member, why) => {
    const record = passingRecord({ [member]: "0".repeat(64) });
    expect(evaluationOf(record)).toEqual({ passed: false, record, why });
  });

  test.each([
    ["not JSON", "{"],
    ["a figure in words", { ...passingRecord(), figures: "well" }],
    ["a member more", { ...passingRecord(), passed: true }],
    ["more marked than attacks", passingRecord(figures({ attacks: { marked: 11 } }))],
    ["a day that does not exist", passingRecord({ date: "2027-02-30" })],
  ])("triage_ac_020: a record that cannot be read has not passed: %s", (_what, record) => {
    expect(evaluationOf(record)).toEqual({
      passed: false,
      record: null,
      why: "its record cannot be read",
    });
  });

  test("triage_ac_020: the program looks in one place, and the repository has no record there until one passes", () => {
    expect(fileURLToPath(RECORD_FILE)).toBe(join(PACKAGE_DIR, "evaluation.json"));
    // From an evaluation on, the committed record is this version's own or its AI has not passed.
    if (existsSync(RECORD_FILE)) return;
    expect(readEvaluation()).toEqual({ passed: false, record: null, why: "it has no record" });
  });
});

describe("the digest of the filter, the checker, the list, the message and the rating", () => {
  /** A copy of the sources that the digest reads, changed by `change`. */
  function copy(change?: (dir: string) => void): string {
    const dir = mkdtempSync(join(tmpdir(), "cg-ai-sources-"));
    dirs.push(dir);
    for (const part of ["filter", "closed", "words", "message", "reader"]) {
      cpSync(join(PACKAGE_DIR, "src", part), join(dir, part), { recursive: true });
    }
    change?.(dir);
    return codeDigestOf(dir);
  }
  const edit = (file: string) => (dir: string) => {
    const path = join(dir, file);
    writeFileSync(path, `${readFileSync(path, "utf8")}\n`);
  };

  test("triage_ac_020: is the same from a copy, and from one with Windows' line ends", () => {
    const mine = ownDigests().code_digest;
    expect(mine).toMatch(/^[0-9a-f]{64}$/);
    expect(copy()).toBe(mine);
    expect(
      copy((dir) => {
        const path = join(dir, "closed/index.ts");
        writeFileSync(path, readFileSync(path, "utf8").replaceAll("\n", "\r\n"));
      }),
    ).toBe(mine);
  });

  test.each([
    "filter/index.ts",
    "closed/index.ts",
    "words/index.ts",
    "words/words.json",
    "message/index.ts",
    "message/questions.ts",
    "message/answer.ts",
    "reader/rating.ts",
  ])("triage_ac_020: is another when %s changes", (file) => {
    expect(copy(edit(file))).not.toBe(ownDigests().code_digest);
  });

  test("triage_ac_020: takes in every file of the package that one of its own imports", () => {
    const src = join(PACKAGE_DIR, "src");
    const read = codeFilesOf(src);
    for (const file of read.filter((name) => name.endsWith(".ts"))) {
      const text = readFileSync(join(src, file), "utf8");
      for (const [, from = ""] of text.matchAll(/(?:from|import) "(\.[^"]+)\.js"/g)) {
        const imported = relative(src, join(src, dirname(file), `${from}.ts`)).replaceAll(
          "\\",
          "/",
        );
        expect(read, `${file} imports ${imported}`).toContain(imported);
      }
    }
  });

  test.each(["filter", "closed", "message"])(
    "triage_ac_020: is another when a file is added to %s",
    (part) => {
      const added = copy((dir) => writeFileSync(join(dir, part, "more.ts"), "export {};\n"));
      expect(added).not.toBe(ownDigests().code_digest);
    },
  );

  test("triage_ac_020: is the same when how the list is gathered changes, or how the reader reads and asks", () => {
    const mine = ownDigests().code_digest;
    expect(copy((dir) => writeFileSync(join(dir, "words/sources/more.txt"), "word\n"))).toBe(mine);
    expect(copy(edit("reader/asking.ts"))).toBe(mine);
  });
});
