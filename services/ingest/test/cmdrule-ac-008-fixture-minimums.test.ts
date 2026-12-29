import { expect, test } from "vitest";
import { type LineCase, lineFixtureGaps } from "./helpers/line-fixtures.js";

// cmdrule_ac_008 — SPEC-040 §Data contracts §5: the minimums of the fixture of a rule that reads
// the line, each seen to be asked for on a fixture that lacks it alone. The rules' own fixtures
// are read against them in rules-ac-002-fixtures.test.ts.

const TOOL = "C:\\Tools\\tool.exe";
const PARENT = "C:\\Tools\\parent.exe";
const DASH = String.fromCharCode(0x2013);

const positive = (name: string, line: string | null, over: Record<string, unknown> = {}) => ({
  name,
  event: { Image: TOOL, ParentImage: PARENT, CommandLine: line, ...over },
  expected_match: true,
});
const negative = (name: string, line: string | null, over: Record<string, unknown> = {}) => ({
  ...positive(name, line, over),
  expected_match: false,
});

/** A fixture that meets every minimum. */
const FULL: Record<string, LineCase> = {
  plain: positive("plain", "tool -alpha"),
  other: positive("another value", "tool -beta -p <redacted>", { ParentImage: null }),
  tricks: positive("the tricks", `tool  "/al^pha"`),
  unknown: negative("no line", null),
  near: negative("a near miss", "tool -alphabet"),
  ordinary: negative("an ordinary use", "tool -list", { ParentImage: "C:\\Tools\\console.exe" }),
  otherTool: negative("another tool", "else -alpha", { Image: "C:\\Tools\\else.exe" }),
};

/** FULL with some cases replaced, or left out where the replacement is null. */
function gaps(over: Record<string, LineCase | null> = {}): string[] {
  const cases = Object.values({ ...FULL, ...over }).filter((c): c is LineCase => c !== null);
  return lineFixtureGaps(cases);
}

const FEW_POSITIVES = "three positive cases";
const FEW_NEGATIVES = "four negative cases";
const NO_TRICKS =
  "a positive case whose line holds the three tricks: extra blanks, a quote or a caret, and another dash or slash";
const NO_HIDDEN = "a positive case whose line holds <redacted>, as the agent hides a secret in it";
const NO_UNKNOWN = "a negative case with CommandLine: null";
const NO_NEAR =
  "two negative cases with a line: a near miss, one key away from a positive, and an ordinary use of a positive's program";

test("cmdrule_ac_008: a fixture with every minimum lacks nothing", () => {
  expect(gaps()).toEqual([]);
});

test("cmdrule_ac_008: three positive and four negative cases are asked for", () => {
  expect(gaps({ other: null })).toEqual([FEW_POSITIVES, NO_HIDDEN]);
  expect(gaps({ otherTool: null })).toEqual([FEW_NEGATIVES]);
});

test("cmdrule_ac_008: one positive holds the three kinds of trick together", () => {
  for (const line of [
    "tool -alpha",
    `tool "/al^pha"`, // One blank.
    "tool  /alpha", // No quote.
    `tool  "-al^pha"`, // The plain dash.
    `"C:\\Tools\\tool.exe"  /alpha`, // The program's own quotes are none.
    `tool  "-alpha" https://files.example/a`, // An address's slashes start no word.
  ]) {
    expect(gaps({ tricks: positive("the tricks", line) }), line).toEqual([NO_TRICKS]);
  }
  for (const line of [
    `tool\t"/alpha"`,
    `tool  ${DASH}al\`pha`,
    `"C:\\Tools\\tool.exe"  ^/alpha`,
    `tool  '/alpha'`,
  ]) {
    expect(gaps({ tricks: positive("the tricks", line) }), line).toEqual([]);
  }
  // Three kinds in three cases are not one written with all.
  expect(
    gaps({
      plain: positive("plain", "tool  -alpha"),
      other: positive("quotes", "tool -al^pha <redacted>"),
      tricks: positive("slash", "tool /alpha"),
    }),
  ).toEqual([NO_TRICKS]);
  // A negative case's tricks are not a positive's.
  expect(
    gaps({
      tricks: positive("the tricks", "tool -alpha -list"),
      otherTool: negative("another tool", `else  "/al^pha"`, { Image: "C:\\Tools\\else.exe" }),
    }),
  ).toEqual([NO_TRICKS]);
});

test("cmdrule_ac_008: one positive holds what the agent hides", () => {
  const other = positive("another value", "tool -beta -p word", { ParentImage: null });
  expect(gaps({ other })).toEqual([NO_HIDDEN]);
});

test("cmdrule_ac_008: one negative writes CommandLine: null", () => {
  expect(gaps({ unknown: negative("a line", "tool -help") })).toEqual([NO_UNKNOWN]);
  // Left out is not known too, but the fixture says it.
  const { CommandLine: _line, ...event } = negative("no key", null).event;
  expect(gaps({ unknown: { name: "no key", event, expected_match: false } })).toEqual([NO_UNKNOWN]);
});

test("cmdrule_ac_008: a near miss and an ordinary use are two cases, each with a line", () => {
  const elsewhere = { Image: "C:\\Tools\\else.exe", ParentImage: "C:\\Tools\\console.exe" };
  // Without the near miss: the ordinary use differs in two keys.
  expect(gaps({ near: negative("far", "else -list", elsewhere) })).toEqual([NO_NEAR]);
  // Without the ordinary use: the near miss alone has the program of a positive.
  expect(gaps({ ordinary: negative("far", "else -list", elsewhere) })).toEqual([NO_NEAR]);
  // The case without a line, one key away from a positive, is no near miss.
  expect(gaps({ near: negative("no line either", null, { ParentImage: null }) })).toEqual([
    NO_NEAR,
  ]);
  // Another image with the line of a positive is one.
  expect(
    gaps({ near: negative("another program", "tool -alpha", { Image: "C:\\Tools\\else.exe" }) }),
  ).toEqual([]);
});
