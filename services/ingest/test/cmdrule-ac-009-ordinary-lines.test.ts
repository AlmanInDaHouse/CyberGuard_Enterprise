import { existsSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { loadRules, parseRule } from "../src/detect/engine.js";
import { RULES_WINDOWS_DIR, readsLine } from "./helpers/detect.js";
import { rawRule } from "./helpers/eval.js";
import {
  MIN_LINES,
  ORDINARY_LINES_FILE,
  ORIGINS,
  type OrdinaryLine,
  ordinaryFileFaults,
  ordinaryMatchFaults,
  parseOrdinaryLines,
  readOrdinaryLines,
} from "./helpers/ordinary-lines.js";

// cmdrule_ac_009 — SPEC-040 §Data contracts §5: `rules/tests/ordinary-command-lines.json` holds at
// least 150 lines of ordinary programs, from each of the places §5 names, each with where it was
// written from; and no rule of the whole set matches one of them but as it is marked, on three
// lines at most for each rule.

const rules = loadRules(RULES_WINDOWS_DIR);

// The file comes with the rules that read the line: once one is loaded, it must be there.
describe.skipIf(!existsSync(ORDINARY_LINES_FILE) && !rules.some(readsLine))(
  "cmdrule_ac_009 — the file",
  () => {
    test("cmdrule_ac_009: it has its minimum, its origins and no entry twice", () => {
      expect(ordinaryFileFaults(readOrdinaryLines())).toEqual([]);
    });

    test("cmdrule_ac_009: no rule matches a line but the marked ones", () => {
      expect(ordinaryMatchFaults(readOrdinaryLines(), rules)).toEqual([]);
    });
  },
);

describe("cmdrule_ac_009 — what is asked of it", () => {
  const line = (i: number, over: Partial<OrdinaryLine> = {}): OrdinaryLine => ({
    name: `line-${i}`,
    from: ORIGINS[i % ORIGINS.length] as OrdinaryLine["from"],
    source: "a test",
    Image: "C:\\Tools\\tool.exe",
    ParentImage: null,
    CommandLine: `tool.exe -n ${i}`,
    ...over,
  });
  const enough = Array.from({ length: MIN_LINES }, (_, i) => line(i));
  /** `enough` with its first entries replaced. */
  const withFirst = (...first: Partial<OrdinaryLine>[]) =>
    enough.map((l, i) => ({ ...l, ...first[i] }));

  test("cmdrule_ac_009: a file short of a minimum is told", () => {
    expect(ordinaryFileFaults(enough)).toEqual([]);
    expect(ordinaryFileFaults(enough.slice(1))).toEqual([
      `${MIN_LINES - 1} lines, fewer than ${MIN_LINES}`,
    ]);
    expect(
      ordinaryFileFaults(
        enough.map((l) => ({ ...l, from: l.from === "office" ? "windows" : l.from })),
      ),
    ).toEqual(["no line from office"]);
    expect(ordinaryFileFaults(withFirst({ name: "line-1" }))).toEqual([
      'the name "line-1" stands twice',
    ]);
    expect(ordinaryFileFaults(withFirst({ CommandLine: "tool.exe -n 1" }))).toEqual([
      "line-0: its image, parent and line stand in another entry too",
      "line-1: its image, parent and line stand in another entry too",
    ]);
    const marked = { raises: ["rule.test"] } as Partial<OrdinaryLine>;
    expect(ordinaryFileFaults(withFirst(marked, marked, marked))).toEqual([]);
    expect(ordinaryFileFaults(withFirst(marked, marked, marked, marked))).toEqual([
      "rule.test is marked on more than 3 lines",
    ]);
  });

  test("cmdrule_ac_009: a line that a rule matches and is not marked, or marked and not matched, is told", () => {
    const rule = parseRule(
      rawRule({ line: { "CommandLine|contains": " -add " }, condition: "line" }),
    );
    const adds = line(1, { CommandLine: "tool.exe /ADD" });
    expect(ordinaryMatchFaults([line(0), { ...adds, raises: ["rule.test"] }], [rule])).toEqual([]);
    expect(ordinaryMatchFaults([adds], [rule])).toEqual(["line-1: rule.test matches it"]);
    expect(ordinaryMatchFaults([line(0, { raises: ["rule.test"] })], [rule])).toEqual([
      "line-0: marked with rule.test, which does not match it",
    ]);
  });

  test("cmdrule_ac_009: an entry of another form is refused, by its place and without its line", () => {
    const parse = (entry: Record<string, unknown>) => () =>
      parseOrdinaryLines({ description: "a test", lines: [{ ...line(0), ...entry }] });
    expect(parse({})).not.toThrow();
    expect(parse({ source: undefined })).toThrow("lines.0.source: invalid_type");
    expect(parse({ from: "elsewhere" })).toThrow("lines.0.from: invalid_value");
    expect(parse({ note: "x" })).toThrow("lines.0: unrecognized_keys");
    expect(parse({ raises: [] })).toThrow("lines.0.raises: too_small");
    expect(parse({ CommandLine: 7 })).toThrow("lines.0.CommandLine: invalid_type");
  });
});
