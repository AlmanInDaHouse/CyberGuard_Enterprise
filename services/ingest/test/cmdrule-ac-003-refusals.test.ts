import { describe, expect, test } from "vitest";
import { parseRule } from "../src/detect/engine.js";
import { UnsupportedRuleError } from "../src/detect/errors.js";
import { rawCategoryRule, rawRule } from "./helpers/eval.js";

// cmdrule_ac_003 — SPEC-040 §Data contracts §1, §2 and §3: each value and each modifier that they
// refuse is refused at load, and the error names the construct. A control beside each group loads.

const chr = (...codes: number[]): string => String.fromCodePoint(...codes);

/** The refusal's own text; fails the test when the rule loads or fails otherwise. */
function refusal(detection: unknown, category = "process_creation"): string {
  try {
    parseRule(rawCategoryRule(category, detection));
  } catch (err) {
    if (err instanceof UnsupportedRuleError) return err.detail;
    throw err;
  }
  throw new Error("expected an UnsupportedRuleError, but the rule was accepted");
}

const withKey = (key: string, values: unknown) => ({ line: { [key]: values }, condition: "line" });

/** Each refused value, the words of its refusal, and a name to tell the case by. */
const REFUSED_VALUES: [string, string, string][] = [
  ...[0x22, 0x27, 0x60, 0x5e, 0x2018, 0x2019, 0x201a, 0x201b, 0x201c, 0x201d, 0x201e].map(
    (code): [string, string, string] => [
      `the removed character U+${code.toString(16)}`,
      `al${chr(code)}pha`,
      "holds a quote, a backtick or a caret",
    ],
  ),
  ...[0x2013, 0x2014, 0x2015].map((code): [string, string, string] => [
    `the dash U+${code.toString(16)}`,
    ` ${chr(code)}alpha`,
    'holds a dash other than "-"',
  ]),
  ...[0x00, 0x09, 0x0a, 0x0d, 0x1f, 0x85, 0xa0, 0x2003, 0x2028, 0x3000].map(
    (code): [string, string, string] => [
      `the blank U+${code.toString(16)}`,
      `alpha${chr(code)}beta`,
      "holds a blank other than a space",
    ],
  ),
  ["two spaces in a row", "alpha  beta", "holds two spaces in a row"],
  ["two spaces at an end", "alpha  ", "holds two spaces in a row"],
  ["a / at its start", "/alpha", 'holds a "/" at its start or after a space'],
  ["a / after a space", "alpha /beta", 'holds a "/" at its start or after a space'],
  ["a / after the space at its start", " /alpha", 'holds a "/" at its start or after a space'],
  ["one character", " a ", "has fewer than 2 characters that are not spaces"],
  ["one character of two units", ` ${chr(0x1f600)} `, "has fewer than 2 characters"],
  ["spaces alone", " ", "has fewer than 2 characters that are not spaces"],
  ["two characters alone", "-a", "has 2 characters that are not spaces, and not a space at each"],
  ["two characters and a space before", " -a", "and not a space at each end"],
  ["two characters and a space after", "-a ", "and not a space at each end"],
  ["the agent's mark", "-alpha:<redacted>", 'holds "redacted"'],
  ["the mark's word, in capitals", "REDACTED", 'holds "redacted"'],
  ["a wildcard", "al*pha", "contains a wildcard"],
  ["a one-character wildcard", "al?pha", "contains a wildcard"],
  ["nothing", "", "has an empty value"],
  ["an escaped backslash", "alpha\\\\beta", 'contains "\\\\"'],
];

describe("cmdrule_ac_003 — values", () => {
  test.each(REFUSED_VALUES)("cmdrule_ac_003: a value with %s is refused", (_what, value, words) => {
    for (const [key, values] of [
      ["CommandLine|contains", value],
      ["CommandLine|contains", ["alpha", value]],
      ["CommandLine|contains|all", ["alpha", value]],
    ] as const) {
      const detail = refusal(withKey(key, values));
      expect(detail).toContain('field "CommandLine" in block "line"');
      expect(detail).toContain(words);
    }
  });

  test("cmdrule_ac_003: a refusal quotes the rule's value", () => {
    expect(refusal(withKey("CommandLine|contains", "alpha /beta"))).toContain('"alpha /beta"');
  });

  test("cmdrule_ac_003: a value that is no string, or an empty list, is refused", () => {
    expect(refusal(withKey("CommandLine|contains", [123]))).toContain("has a non-string value");
    expect(refusal(withKey("CommandLine|contains", true))).toContain("has a non-string value");
    expect(refusal(withKey("CommandLine|contains", []))).toContain("has an empty value list");
  });

  test("cmdrule_ac_003: the forms a folded line can hold load", () => {
    for (const value of [
      " -alpha ",
      "alpha beta",
      "https://",
      "alpha/beta",
      "alpha:/beta",
      "\\alpha$",
      "a-b",
      "abc",
      "(alpha)",
      " -e ",
      " a b ",
      " sc \\",
    ]) {
      expect(() => parseRule(rawRule(withKey("CommandLine|contains", value))), value).not.toThrow();
    }
  });
});

describe("cmdrule_ac_003 — modifiers", () => {
  test("cmdrule_ac_003: no modifier, startswith, endswith, exists and cidr are refused on CommandLine", () => {
    expect(refusal(withKey("CommandLine", "alpha"))).toBe(
      'modifier "exact" is not allowed on line field "CommandLine" in block "line"',
    );
    for (const modifier of ["startswith", "endswith", "cidr"]) {
      expect(refusal(withKey(`CommandLine|${modifier}`, "alpha"))).toBe(
        `modifier "${modifier}" is not allowed on line field "CommandLine" in block "line"`,
      );
    }
    for (const present of [true, false]) {
      expect(refusal(withKey("CommandLine|exists", present))).toBe(
        'modifier "exists" is not allowed on line field "CommandLine" in block "line"',
      );
    }
    expect(refusal(withKey("CommandLine|exact", "alpha"))).toContain(
      'unsupported modifier "exact" on CommandLine',
    );
    expect(refusal(withKey("CommandLine|re", "alpha"))).toContain(
      'unsupported modifier "re" on CommandLine',
    );
  });

  test("cmdrule_ac_003: contains|all with one value is refused", () => {
    for (const values of ["alpha", ["alpha"]]) {
      expect(refusal(withKey("CommandLine|contains|all", values))).toBe(
        'contains|all on field "CommandLine" in block "line" has one value (it takes at least two)',
      );
    }
  });

  test("cmdrule_ac_003: all is refused on another field, alone and after another modifier", () => {
    const two = ["alpha", "beta"];
    for (const key of [
      "Image|contains|all",
      "ParentImage|endswith|all",
      "CommandLine|startswith|all",
      "CommandLine|endswith|all",
      "CommandLine|all|contains",
      "CommandLine|contains|all|all",
      "CommandLine|contains|contains",
    ]) {
      expect(refusal(withKey(key, two)), key).toBe(
        `field "${key}" in block "line" has more than one modifier`,
      );
    }
    for (const field of ["CommandLine", "Image"]) {
      expect(refusal(withKey(`${field}|all`, two))).toBe(
        `unsupported modifier "all" on ${field} in block "line"`,
      );
    }
    expect(refusal(withKey("Protocol|contains|all", two), "network_connection")).toContain(
      "has more than one modifier",
    );
  });
});

describe("cmdrule_ac_003 — fields", () => {
  test.each(["process_creation", "network_connection", "authentication"])(
    "cmdrule_ac_003: User is refused in a %s rule, naming SPEC-040",
    (category) => {
      for (const key of ["User", "User|endswith", "User|contains"]) {
        expect(refusal(withKey(key, "alpha"), category)).toMatch(
          /^field "User" in block "line" is not in the rule vocabulary.*SPEC-040/,
        );
      }
    },
  );

  test("cmdrule_ac_003: CommandLine is refused outside process_creation", () => {
    for (const category of ["network_connection", "authentication"]) {
      expect(refusal(withKey("CommandLine|contains", "alpha"), category)).toBe(
        `field "CommandLine" in block "line" is a "process_creation" field, not a "${category}" one (a rule reads the fields of its own category)`,
      );
    }
  });
});

describe("cmdrule_ac_003 — the other blocks", () => {
  /** A rule that reads the line and holds `count` blocks more, each over Image. */
  function withOthers(count: number): Record<string, unknown> {
    const names = Array.from({ length: count }, (_, i) => `other_${i + 1}`);
    return {
      line: { "CommandLine|contains": "alpha" },
      ...Object.fromEntries(names.map((name) => [name, { "Image|endswith": `\\${name}.exe` }])),
      condition: `line and (${names.join(" or ")})`,
    };
  }

  test("cmdrule_ac_003: a rule that reads the line may hold eight other blocks, and not nine", () => {
    expect(() => parseRule(rawRule(withOthers(8)))).not.toThrow();
    expect(refusal(withOthers(9))).toBe(
      "detection has 9 blocks that do not read CommandLine beside one that does (more than eight)",
    );
  });

  test("cmdrule_ac_003: a rule that does not read the line may hold more", () => {
    const { line: _line, ...others } = withOthers(9);
    const names = Object.keys(others).filter((name) => name !== "condition");
    expect(() => parseRule(rawRule({ ...others, condition: names.join(" or ") }))).not.toThrow();
  });
});
