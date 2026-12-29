import { describe, expect, test } from "vitest";
import { evaluateRule, parseRule } from "../src/detect/engine.js";
import { UnsupportedRuleError } from "../src/detect/errors.js";
import { evt, rawRule } from "./helpers/eval.js";

// cmdrule_ac_005 — SPEC-040 §Data contracts §3: a rule that reads the line and whose condition can
// be true with every line block false is refused at load, since it would fire without having read a
// line; the refusal names the condition.

const IMAGE = { "Image|endswith": "\\tool.exe" };
const PARENT = { "ParentImage|endswith": "\\parent.exe" };
const LINE = { "CommandLine|contains": "alpha" };
const OTHER_LINE = { "CommandLine|contains|all": ["beta", "gamma"] };

/** Detections whose condition holds for some assignment with every line block false. */
const REFUSED: [string, Record<string, unknown>][] = [
  ["an or with a block over Image", { image: IMAGE, line: LINE, condition: "image or line" }],
  ["a not over a line block", { image: IMAGE, line: LINE, condition: "image and not line" }],
  [
    "a not over one line block beside an or with another",
    { image: IMAGE, line: LINE, other: OTHER_LINE, condition: "line or (image and not other)" },
  ],
  [
    "an or that only two blocks met together open",
    {
      image: IMAGE,
      parent: PARENT,
      line: LINE,
      condition: "(image and line) or (image and parent)",
    },
  ],
  [
    "a not over a block of Image beside an or",
    { image: IMAGE, parent: PARENT, line: LINE, condition: "line or (parent and not image)" },
  ],
  [
    "a block made only of exists",
    {
      parent: { "ParentImage|exists": false },
      image: IMAGE,
      line: LINE,
      condition: "line or (image and parent)",
    },
  ],
];

const ACCEPTED: [string, Record<string, unknown>][] = [
  ["a line block alone", { line: LINE, condition: "line" }],
  ["a line block and one over Image", { image: IMAGE, line: LINE, condition: "image and line" }],
  ["two line blocks", { line: LINE, other: OTHER_LINE, condition: "line or other" }],
  [
    "a not over a line block beside another line block",
    { line: LINE, other: OTHER_LINE, condition: "line and not other" },
  ],
  ["a not over a block of Image", { image: IMAGE, line: LINE, condition: "line and not image" }],
  [
    "a block that holds the line and Image together",
    { both: { ...IMAGE, ...LINE }, parent: PARENT, condition: "both and not parent" },
  ],
];

describe("cmdrule_ac_005 — the loader's check", () => {
  test.each(REFUSED)("cmdrule_ac_005: %s is refused", (_what, detection) => {
    const load = () => parseRule(rawRule(detection));
    expect(load).toThrow(UnsupportedRuleError);
    expect(load).toThrow(
      `condition "${String(detection.condition)}" can be true when no block that reads CommandLine matches (a rule that reads the line fires on no event whose line is not known)`,
    );
  });

  test("cmdrule_ac_005: a condition true with every block false is refused by the check of before", () => {
    const load = () => parseRule(rawRule({ line: LINE, condition: "not line" }));
    expect(load).toThrow('condition "not line" is true when no block matches');
  });

  test.each(ACCEPTED)(
    "cmdrule_ac_005: %s loads, and fires on no event without a line",
    (_what, d) => {
      const rule = parseRule(rawRule(d));
      for (const imageFileName of ["C:\\Tools\\tool.exe", "C:\\Tools\\else.exe"]) {
        for (const parentImage of ["C:\\Tools\\parent.exe", "C:\\Tools\\else.exe", null]) {
          for (const commandLine of [null, "", "  "]) {
            const event = evt({ imageFileName, parentImage, commandLine });
            expect(evaluateRule(rule, event)).toBeNull();
          }
        }
      }
    },
  );

  test("cmdrule_ac_005: the same conditions over Image and ParentImage alone load as before", () => {
    for (const condition of ["image or parent", "image and not parent"]) {
      expect(() => parseRule(rawRule({ image: IMAGE, parent: PARENT, condition }))).not.toThrow();
    }
  });
});
