import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { QUESTION_SET, loadQuestionSet } from "../message/index.js";

/**
 * What an evaluation is of (SPEC-039 §Operational §13 and its Amendment 2026-12-27): the question set,
 * and the filter, the checker, the list, the message and the rating. A change to any asks for the
 * evaluation again.
 */

/**
 * Where the build writes the code's digest, beside this file. The image holds no sources, and what
 * the compiler writes of them can change with the compiler alone, so the digest is always of the
 * sources.
 */
export const BUILT_DIGEST = "code-digest.txt";

/**
 * The files the digest reads under `src`, in one order everywhere: the filter, the checker, what both
 * read of the list when they run, the message with the answer's reading, and the rating. A model's
 * answers depend on the message's form as they do on the questions.
 *
 * Left out: how the list is gathered, since `words.json` is what it gives; and what the reader gives
 * the filter beside the event's columns, the names to hide, the part of the day and `seen`
 * (`events.ts`, `hostnames.ts`, `part-of-day.ts`, `marks.ts`), files that change for other reasons.
 */
export function codeFilesOf(src: string): string[] {
  const code = ["filter", "closed", "message"].flatMap((dir) =>
    readdirSync(join(src, dir), { recursive: true, encoding: "utf8" })
      .map((name) => `${dir}/${name.replaceAll("\\", "/")}`)
      .filter((name) => name.endsWith(".ts")),
  );
  return [
    ...code,
    "reader/rating.ts",
    "words/index.ts",
    "words/near.ts",
    "words/words.json",
  ].sort();
}

/** SHA-256 over each file's name, length and text. A line's end is LF whatever the checkout wrote. */
export function codeDigestOf(src: string): string {
  const digest = createHash("sha256");
  for (const file of codeFilesOf(src)) {
    const text = readFileSync(join(src, file), "utf8").replaceAll("\r\n", "\n");
    digest.update(`${file}\n${Buffer.byteLength(text)}\n`).update(text);
  }
  return digest.digest("hex");
}

export interface Digests {
  question_set_digest: string;
  code_digest: string;
}

/** The digests of this version: worked out when it runs from its sources, and read in the image. */
export function ownDigests(): Digests {
  return {
    question_set_digest: loadQuestionSet(QUESTION_SET).digest,
    code_digest: import.meta.url.endsWith(".ts")
      ? codeDigestOf(fileURLToPath(new URL("..", import.meta.url)))
      : readFileSync(new URL(BUILT_DIGEST, import.meta.url), "utf8").trim(),
  };
}
