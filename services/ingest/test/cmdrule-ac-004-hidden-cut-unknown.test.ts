import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, test } from "vitest";
import { evaluateRule, loadRules, parseRule } from "../src/detect/engine.js";
import { RULES_WINDOWS_DIR, readsLine } from "./helpers/detect.js";
import { evt, rawRule } from "./helpers/eval.js";
import type { LineCase } from "./helpers/line-fixtures.js";

// cmdrule_ac_004 — SPEC-040 §Data contracts §3, on events: a line in which the agent hid a secret,
// one cut at 1024 units, and one that is not known, on which no rule that reads the line fires.

/** Where the agent cuts a line, in UTF-16 units (ADR-0020 §2). */
const CUT = 1024;

const ADD = parseRule(rawRule({ line: { "CommandLine|contains": " -add " }, condition: "line" }));
const ADD_NOT_DRY = parseRule(
  rawRule({
    line: { "CommandLine|contains": " -add " },
    dry: { "CommandLine|contains": " -dry-run " },
    condition: "line and not dry",
  }),
);

const fires = (rule: typeof ADD, over: Parameters<typeof evt>[0]): boolean =>
  evaluateRule(rule, evt({ kernelRecordUnavailable: false, ...over })) !== null;

describe("cmdrule_ac_004 — a hidden secret", () => {
  test("cmdrule_ac_004: the words beside a hidden secret are read, on both of its sides", () => {
    const hidden = { cmdLineRedacted: true };
    expect(fires(ADD, { commandLine: "tool alice <redacted> /add", ...hidden })).toBe(true);
    expect(fires(ADD, { commandLine: "tool /add -password:<redacted> alice", ...hidden })).toBe(
      true,
    );
    // A second command after the one whose secret was hidden.
    expect(fires(ADD, { commandLine: "tool -p <redacted> alice & other /add", ...hidden })).toBe(
      true,
    );
    expect(fires(ADD, { commandLine: "tool alice <redacted>", ...hidden })).toBe(false);
  });

  test("cmdrule_ac_004: the marker alone changes nothing a rule reads", () => {
    for (const commandLine of ["tool /add", "tool /list"]) {
      expect(fires(ADD, { commandLine, cmdLineRedacted: true })).toBe(fires(ADD, { commandLine }));
    }
  });
});

describe("cmdrule_ac_004 — a cut line", () => {
  /** `line` as the agent sends it: its first 1024 units, and the marker when it lost some. */
  const arrived = (line: string) => ({
    commandLine: line.slice(0, CUT),
    cmdLinePossiblyTruncated: line.length > CUT,
  });
  const padding = "x".repeat(CUT);

  test("cmdrule_ac_004: a match before the cut stands", () => {
    const event = arrived(`tool /add ${padding}`);
    expect(event.cmdLinePossiblyTruncated).toBe(true);
    expect(fires(ADD, event)).toBe(true);
  });

  test("cmdrule_ac_004: words past the cut match nothing", () => {
    expect(fires(ADD, arrived(`tool ${padding} /add`))).toBe(false);
  });

  test("cmdrule_ac_004: a not over what does not appear in a cut line stands: the doubt raises the alert", () => {
    expect(fires(ADD_NOT_DRY, arrived(`tool /add ${padding} /dry-run`))).toBe(true);
    // The same words before the cut are read, and the rule holds back.
    expect(fires(ADD_NOT_DRY, arrived(`tool /add /dry-run ${padding}`))).toBe(false);
  });

  test("cmdrule_ac_004: a word that the cut leaves at the end of the line is read as whole", () => {
    const line = `${"tool ".padEnd(CUT - 4, "x").slice(0, CUT - 5)} /address`;
    const event = arrived(line);
    expect(event.commandLine.endsWith(" /add")).toBe(true);
    expect(fires(ADD, event)).toBe(true);
  });
});

describe("cmdrule_ac_004 — a line not known", () => {
  test("cmdrule_ac_004: every matcher over an absent line is false, whatever the block's other fields", () => {
    const both = parseRule(
      rawRule({
        both: { "Image|endswith": "\\powershell.exe", "CommandLine|contains": " -add " },
        every: { "CommandLine|contains|all": ["-add", "tool"] },
        condition: "both or every",
      }),
    );
    expect(fires(both, { commandLine: "tool /add" })).toBe(true);
    for (const kernelRecordUnavailable of [true, false]) {
      for (const commandLine of [null, "", " \t"]) {
        expect(fires(both, { commandLine, kernelRecordUnavailable })).toBe(false);
        expect(fires(ADD_NOT_DRY, { commandLine, kernelRecordUnavailable })).toBe(false);
      }
    }
  });

  test("cmdrule_ac_004: a rule over Image and ParentImage sees the event as before", () => {
    const office = loadRules(RULES_WINDOWS_DIR).find(
      (r) => r.id === "rule.office_spawns_script_host",
    );
    if (office === undefined) throw new Error("the office rule is not loaded");
    for (const commandLine of [null, "", "powershell.exe -File report.ps1"]) {
      expect(fires(office, { commandLine })).toBe(true);
    }
  });

  // SPEC-040's rules, each with the image and the parent of its own positive cases.
  const lineRules = loadRules(RULES_WINDOWS_DIR).filter(readsLine);
  const casesOf = (id: string): LineCase[] => {
    const file = join(RULES_WINDOWS_DIR, "..", "tests", `${id.replace(/^rule\./, "")}.test.json`);
    return (JSON.parse(readFileSync(file, "utf-8")) as { cases: LineCase[] }).cases;
  };

  test("cmdrule_ac_004: no rule that reads the line fires on a Launch without one, with the image and the parent of each one's positive cases", () => {
    const fired: string[] = [];
    for (const { id } of lineRules) {
      const positives = casesOf(id).filter((c) => c.expected_match);
      expect(positives.length, id).toBeGreaterThan(0);
      for (const c of positives) {
        const { Image, ParentImage } = c.event as { Image: string; ParentImage: string | null };
        for (const kernelRecordUnavailable of [true, false]) {
          const event = evt({
            imageFileName: Image,
            parentImage: ParentImage,
            commandLine: null,
            kernelRecordUnavailable,
          });
          for (const rule of lineRules) {
            if (evaluateRule(rule, event) !== null) fired.push(`${rule.id} on ${id}, ${c.name}`);
          }
        }
      }
    }
    expect(fired).toEqual([]);
  });
});
