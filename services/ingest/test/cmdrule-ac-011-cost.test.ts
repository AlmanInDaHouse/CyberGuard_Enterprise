import { afterEach, describe, expect, test, vi } from "vitest";
import { FoldedLine, LineValue, foldCommandLine } from "../src/detect/command-line.js";
import { evaluateRule, loadRules, parseRule } from "../src/detect/engine.js";
import type { NormalizedProcessEvent, SigmaRule } from "../src/detect/types.js";
import { RULES_WINDOWS_DIR, readsLine } from "./helpers/detect.js";
import { evt, rawRule } from "./helpers/eval.js";

// cmdrule_ac_011 — SPEC-040 §Operational §2: the line is folded once for each Launch, when a
// loaded rule reads it, in time linear in its length; and the 69 rules over a batch of 1000
// Launches whose lines have the 4096 units the server accepts take less than one second on the
// development host, lines written to be slow among them.

/** The most units of a line the server takes (schemas.ts). */
const LINE_UNITS = 4096;
const BATCH = 1000;
const BUDGET_MS = 1000;
/** SPEC-040 §Data contracts §4: how many rules read the line. */
const LINE_RULES = 23;

const loaded = loadRules(RULES_WINDOWS_DIR);

/**
 * A rule of forty values more than a rule of §4 needs, over no other field: it stands in for one
 * of the 23 that is not loaded, so that the batch meets as many. None is made once they all are.
 */
function standIn(n: number): SigmaRule {
  const values = Array.from({ length: 40 }, (_, i) => ` -option${n}x${i}`);
  return parseRule(
    rawRule({
      act: { "CommandLine|contains": values },
      both: { "CommandLine|contains|all": [` tool${n} `, `-value${n}`] },
      not_that: { "CommandLine|contains": [`-dry${n}`, `-list${n}`] },
      condition: "(act or both) and not not_that",
    }),
  );
}
const missing = Math.max(0, LINE_RULES - loaded.filter(readsLine).length);
const rules = [...loaded, ...Array.from({ length: missing }, (_, n) => standIn(n))];

/** Every value of a rule over the line. */
const values = rules.flatMap((r) =>
  r.blocks.flatMap((b) => b.fields.flatMap((f) => (f.kind === "line" ? f.values : []))),
);

const fill = (unit: string): string =>
  unit.repeat(Math.ceil(LINE_UNITS / unit.length)).slice(0, LINE_UNITS);

/**
 * The slow lines. `near` holds each of some values without its last character and without its
 * first, so that every run of three of its units is in the line and the value is not: what the
 * evaluator does to pass over an absent value is of no use there, for as many as the line fits.
 */
const near = (from: number): string => {
  let line = "";
  for (let i = from; line.length < LINE_UNITS; i += 1) {
    const text = values[i % values.length]?.text ?? "";
    line += `${text.slice(0, -1)}#${text.slice(1)}#`;
  }
  return line.slice(0, LINE_UNITS);
};
const LINES: readonly [string, (i: number) => string][] = [
  ["ordinary", (i) => fill(` --path=C:\\Data\\report-${i}.txt /quiet "a b"`)],
  ["near", (i) => near(i * 7)],
  ["blanks and dashes", () => fill(" -")],
  ["one letter", () => fill("e")],
  ["quotes and carets", () => fill(`"' ^`)],
  ["long dashes", () => fill(` ${String.fromCharCode(0x2013)}/`)],
  ["a wide script", () => fill(` ${String.fromCharCode(0x4e2d)}/add`)],
  ["what lowering lengthens", () => fill(String.fromCharCode(0x130))],
];

const IMAGES = [
  "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
  "C:\\Windows\\System32\\cmd.exe",
  "C:\\Tools\\tool.exe",
];

/** A batch whose lines `line` makes, each event a new one: a folded line is kept with its event. */
const batch = (line: (i: number) => string): NormalizedProcessEvent[] =>
  Array.from({ length: BATCH }, (_, i) =>
    evt({
      imageFileName: IMAGES[i % IMAGES.length] as string,
      parentImage: "C:\\Windows\\explorer.exe",
      commandLine: line(i),
    }),
  );

/** The shortest of three passes of the rules over a batch: a wait for a processor is not theirs. */
function passMs(line: (i: number) => string): number {
  const times = [1, 2, 3].map(() => {
    const events = batch(line);
    const start = performance.now();
    for (const event of events) for (const rule of rules) evaluateRule(rule, event);
    return performance.now() - start;
  });
  return Math.min(...times);
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("cmdrule_ac_011", () => {
  test("cmdrule_ac_011: the rule set over 1000 Launches with lines of 4096 units takes less than one second", () => {
    expect(rules.length).toBeGreaterThanOrEqual(69);
    expect(rules.filter(readsLine).length).toBeGreaterThanOrEqual(LINE_RULES);
    for (const [, line] of LINES) expect(line(1)).toHaveLength(LINE_UNITS);
    const mixed = passMs((i) => (LINES[i % LINES.length] as (typeof LINES)[number])[1](i));
    const each = LINES.map(([name, line]) => [name, Math.round(passMs(line))] as const);
    console.log(
      `cmdrule_ac_011: ${rules.length} rules (${missing} stand-ins), ${values.length} values; ${BATCH} lines of ${LINE_UNITS}: mixed ${Math.round(mixed)} ms; ${each.map(([name, ms]) => `${name} ${ms}`).join(", ")}`,
    );
    expect(mixed).toBeLessThan(BUDGET_MS);
    // A batch of one slow kind alone is past what §Operational §2 states: it only stays of that order.
    for (const [name, ms] of each) expect(ms, name).toBeLessThan(5 * BUDGET_MS);
  });

  test("cmdrule_ac_011: a line a thousand times longer is folded in the time of a linear pass", () => {
    // A pass that grew with the square of the length would take hours on four million units.
    for (const unit of [" ", `"`, " -", `" `, " /a", "a"]) {
      const start = performance.now();
      foldCommandLine(unit.repeat((1000 * LINE_UNITS) / unit.length));
      expect(performance.now() - start, JSON.stringify(unit)).toBeLessThan(5000);
    }
  });

  test("cmdrule_ac_011: what a value is passed over by never hides one that is in the line", () => {
    // Few letters, so that many values are there, or all but there; a wide one and one of two
    // units among them. The numbers are drawn from a fixed seed.
    const letters = [
      "a",
      "b",
      " ",
      "-",
      "\\",
      String.fromCharCode(0x4e2d),
      String.fromCodePoint(0x1f600),
    ];
    let seed = 128;
    const draw = (below: number): number => {
      seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff;
      return (seed >>> 8) % below;
    };
    const text = (length: number) =>
      Array.from({ length }, () => letters[draw(letters.length)] as string).join("");
    let there = 0;
    let absent = 0;
    for (let i = 0; i < 4000; i += 1) {
      const line = FoldedLine.of(`x${text(1 + draw(60))}`);
      if (line === null) throw new Error("a line with a letter is not absent");
      const at = draw(line.text.length - 2);
      // Half of them cut from the line itself.
      const value = i % 2 === 0 ? text(3 + draw(4)) : line.text.slice(at, at + 3 + draw(8));
      const isThere = line.text.includes(value);
      if (isThere) there += 1;
      else absent += 1;
      expect(line.holds(new LineValue(value)), `case ${i}`).toBe(isThere);
    }
    expect(Math.min(there, absent)).toBeGreaterThan(300);
    // Each value of the loaded rules, alone in a line of its own.
    for (const value of values) {
      expect(new FoldedLine(` x${value.text}x `).holds(value)).toBe(true);
    }
  });

  test("cmdrule_ac_011: a line is folded once for each Launch, and only when a rule reads it", () => {
    const folding = vi.spyOn(FoldedLine, "of");
    const events = [evt({ commandLine: "tool.exe one" }), evt({ commandLine: "tool.exe two" })];
    const without = loaded.filter((r) => !readsLine(r));
    for (const event of events) for (const rule of without) evaluateRule(rule, event);
    expect(folding).not.toHaveBeenCalled();
    for (let pass = 0; pass < 2; pass += 1) {
      for (const event of events) for (const rule of rules) evaluateRule(rule, event);
    }
    expect(folding.mock.calls).toEqual([["tool.exe one"], ["tool.exe two"]]);
    // Not for a line that is not known, nor for a Terminate.
    folding.mockClear();
    for (const rule of rules) {
      evaluateRule(rule, evt({ commandLine: null }));
      evaluateRule(rule, evt({ commandLine: "tool.exe three", activityId: 2 }));
    }
    expect(folding).not.toHaveBeenCalled();
  });
});
