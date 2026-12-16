import { expect, test } from "vitest";
import { evaluateRule, parseRule } from "../src/detect/engine.js";
import type { NormalizedEvent, SigmaRule } from "../src/detect/types.js";
import { evt, logonEvt, netEvt, rawCategoryRule } from "./helpers/eval.js";

// SPEC-030 v1det_ac_006 — dispatch by class (§Operational §1). A rule of each
// category against an event of each class: only its own class matches. A class 4001
// row, whose activity_id 1 means Open, matches no process_creation rule, not even one
// that requires `Image|exists: false`; a 1007 Terminate matches none. The class is
// the event's, never inferred from its members.

const EVENTS: Array<[string, NormalizedEvent]> = [
  ["a 1007 Launch", evt()],
  ["a 4001 Open", netEvt()],
  ["a 3002 Logon", logonEvt()],
];

/** A loaded rule of each category that its own class's event above meets. */
const RULES: Array<[string, NormalizedEvent["classUid"], SigmaRule]> = [
  [
    "process_creation",
    1007,
    parseRule(
      rawCategoryRule("process_creation", {
        selection: { "Image|endswith": "\\powershell.exe" },
        condition: "selection",
      }),
    ),
  ],
  [
    "network_connection",
    4001,
    parseRule(
      rawCategoryRule("network_connection", {
        selection: { DestinationPort: 3389 },
        condition: "selection",
      }),
    ),
  ],
  [
    "authentication",
    3002,
    parseRule(
      rawCategoryRule("authentication", {
        selection: { LogonType: 10 },
        condition: "selection",
      }),
    ),
  ],
];

/**
 * A rule of `category` whose one block is `block`, a block made only of `exists`
 * matchers: the loader refuses such a rule (§Data contracts §5), so it is built from
 * a loaded one by dropping its value block. It reaches the evaluator here only to
 * show that the class, not the fields, decides what a rule evaluates.
 */
function presenceOnly(category: string, block: Record<string, unknown>): SigmaRule {
  const loaded = parseRule(
    rawCategoryRule(category, {
      value: { [category === "authentication" ? "LogonType" : "SourcePort"]: 1 },
      presence: block,
      condition: "value and presence",
    }),
  );
  return {
    ...loaded,
    blocks: loaded.blocks.filter((b) => b.name === "presence"),
    condition: { type: "ident", name: "presence" },
  };
}

test("a rule of each category matches an event of its own class and of no other", () => {
  for (const [category, classUid, rule] of RULES) {
    for (const [name, event] of EVENTS) {
      const matched = evaluateRule(rule, event) !== null;
      expect(matched, `${category} rule on ${name}`).toBe(event.classUid === classUid);
    }
  }
});

test("a 4001 row matches no process_creation rule, not even one that requires Image|exists: false", () => {
  const launch = parseRule(
    rawCategoryRule("process_creation", {
      value: { "ParentImage|endswith": "\\winword.exe" },
      presence: { "Image|exists": false },
      condition: "value and presence",
    }),
  );
  const noImage: SigmaRule = {
    ...launch,
    blocks: launch.blocks.filter((b) => b.name === "presence"),
    condition: { type: "ident", name: "presence" },
  };
  // Control: a Launch with no image meets it.
  expect(evaluateRule(noImage, evt({ imageFileName: "" }))).not.toBeNull();
  // A connection and a logon have no image, and match nothing of process_creation.
  expect(evaluateRule(noImage, netEvt())).toBeNull();
  expect(evaluateRule(noImage, logonEvt())).toBeNull();
  for (const [, , rule] of RULES) {
    expect(evaluateRule(rule, netEvt({ activityId: 1 })) !== null).toBe(
      rule.logsourceCategory === "network_connection",
    );
  }
});

test("the same holds for the other two categories' absent fields", () => {
  const noPeer = presenceOnly("network_connection", { "SourceIp|exists": false });
  expect(evaluateRule(noPeer, netEvt({ srcIp: null }))).not.toBeNull();
  expect(evaluateRule(noPeer, evt())).toBeNull();
  expect(evaluateRule(noPeer, logonEvt({ srcIp: null }))).toBeNull();

  const noAddress = presenceOnly("authentication", { "IpAddress|exists": false });
  expect(evaluateRule(noAddress, logonEvt({ srcIp: null }))).not.toBeNull();
  expect(evaluateRule(noAddress, evt())).toBeNull();
  expect(evaluateRule(noAddress, netEvt({ srcIp: null }))).toBeNull();
});

test("a 1007 Terminate matches no rule; nor does any activity but 1 of the other classes", () => {
  for (const [category, , rule] of RULES) {
    expect(evaluateRule(rule, evt({ activityId: 2 })), category).toBeNull();
    expect(evaluateRule(rule, netEvt({ activityId: 2 })), category).toBeNull();
    expect(evaluateRule(rule, logonEvt({ activityId: 2 })), category).toBeNull();
  }
});
