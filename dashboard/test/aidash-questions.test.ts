// @vitest-environment node
import { readFileSync, readdirSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { questionText } from "../src/lib/api/ai";

// aidash_questions — SPEC-039 §Operational §11 and its Amendment 2026-12-31, point 4: a mark names the
// question that weighed most in the product's words. The sets are services/ai's own files, so a question
// that is added there without its words fails here.

const FOLDER = new URL("../../services/ai/questions/", import.meta.url);
interface SetFile {
  classes: Record<string, { id: string }[]>;
}
const idsOf = (file: string): string[] => {
  const { classes } = JSON.parse(readFileSync(new URL(file, FOLDER), "utf8")) as SetFile;
  return Object.values(classes).flatMap((questions) => questions.map(({ id }) => id));
};
const UNKNOWN = questionText("a question of nobody's");

describe("aidash_questions", () => {
  const files = readdirSync(FOLDER);

  test("aidash_questions: the set in use is among those read, with its three new questions", () => {
    expect(files).toContain("triage-2.json");
    expect(idsOf("triage-2.json")).toEqual(
      expect.arrayContaining(["odd_parent", "opens_a_way_out", "gives_rights"]),
    );
  });

  for (const file of files) {
    test(`aidash_questions: each question of ${file} has its words, and no two have the same`, () => {
      const ids = [...new Set(idsOf(file))];
      const words = ids.map(questionText);
      for (const [i, text] of words.entries()) {
        expect(text, ids[i]).not.toBe(UNKNOWN);
        expect(text, ids[i]).toMatch(/^[A-Z].*\?$/);
      }
      expect(new Set(words).size).toBe(ids.length);
    });
  }

  test("aidash_questions: a tool that only can take passwords is not said to have taken them", () => {
    expect(questionText("takes_secrets")).toContain("a tool that can take them");
    expect(questionText("weakens_defences")).toContain("a tool for that started by a script");
    expect(questionText("poses_as_another")).not.toContain("parent");
  });
});
