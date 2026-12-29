import { expect, test } from "vitest";
import { evaluateRule, parseRule } from "../src/detect/engine.js";
import { evt, rawRule } from "./helpers/eval.js";

// cmdrule_ac_002 — SPEC-040 §Data contracts §2: `contains` is the OR of its values and
// `contains|all` their AND, in any order; both in one block are both met; matching ignores case.

const matches = (detection: unknown, commandLine: string | null, over = {}): boolean =>
  evaluateRule(parseRule(rawRule(detection)), evt({ commandLine, ...over })) !== null;

test("cmdrule_ac_002: contains is the OR of its values, one value or a list", () => {
  const one = { line: { "CommandLine|contains": "alpha" }, condition: "line" };
  expect(matches(one, "tool alpha")).toBe(true);
  expect(matches(one, "tool beta")).toBe(false);
  const list = { line: { "CommandLine|contains": ["alpha", "beta"] }, condition: "line" };
  expect(matches(list, "tool alpha")).toBe(true);
  expect(matches(list, "tool beta")).toBe(true);
  expect(matches(list, "tool alpha beta")).toBe(true);
  expect(matches(list, "tool gamma")).toBe(false);
});

test("cmdrule_ac_002: contains|all is the AND of its values, in any order", () => {
  const all = {
    line: { "CommandLine|contains|all": ["alpha", "beta", "gamma"] },
    condition: "line",
  };
  expect(matches(all, "tool alpha beta gamma")).toBe(true);
  expect(matches(all, "tool gamma alpha beta")).toBe(true);
  for (const short of ["tool alpha beta", "tool beta gamma", "tool gamma alpha", "tool"]) {
    expect(matches(all, short), short).toBe(false);
  }
});

test("cmdrule_ac_002: both modifiers in one block are both met", () => {
  const both = {
    line: {
      "CommandLine|contains": ["alpha", "beta"],
      "CommandLine|contains|all": ["gamma", "delta"],
    },
    condition: "line",
  };
  expect(matches(both, "tool beta gamma delta")).toBe(true);
  expect(matches(both, "tool delta gamma alpha")).toBe(true);
  expect(matches(both, "tool gamma delta")).toBe(false);
  expect(matches(both, "tool alpha gamma")).toBe(false);
});

test("cmdrule_ac_002: the line and another field of one block are both met", () => {
  const block = {
    line: { "Image|endswith": "\\tool.exe", "CommandLine|contains": "alpha" },
    condition: "line",
  };
  const image = { imageFileName: "C:\\Windows\\System32\\tool.exe" };
  expect(matches(block, "tool alpha", image)).toBe(true);
  expect(matches(block, "tool alpha")).toBe(false);
  expect(matches(block, "tool beta", image)).toBe(false);
});

test("cmdrule_ac_002: matching ignores case, the line's and the value's", () => {
  const upper = { line: { "CommandLine|contains": "AlPhA" }, condition: "line" };
  expect(matches(upper, "TOOL ALPHA")).toBe(true);
  expect(matches(upper, "tool alpha")).toBe(true);
  const all = { line: { "CommandLine|contains|all": ["ALPHA", "beta"] }, condition: "line" };
  expect(matches(all, "tool BETA alpha")).toBe(true);
});

test("cmdrule_ac_002: a value with a space at each end is a whole word, at the ends of a line too", () => {
  const word = { line: { "CommandLine|contains": " alpha " }, condition: "line" };
  for (const line of ["alpha", "alpha tool", "tool alpha", "tool\talpha\ttool"]) {
    expect(matches(word, line), line).toBe(true);
  }
  for (const line of ["alphabet", "tool xalpha", "tool alpha.exe"]) {
    expect(matches(word, line), line).toBe(false);
  }
});

test("cmdrule_ac_002: a Terminate raises nothing, whatever its line", () => {
  const one = { line: { "CommandLine|contains": "alpha" }, condition: "line" };
  expect(matches(one, "tool alpha", { activityId: 2 })).toBe(false);
});
