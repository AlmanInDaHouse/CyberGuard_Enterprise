import { expect, test } from "vitest";
import { evaluateRule, loadRules } from "../src/detect/engine.js";
import { RULES_WINDOWS_DIR, readsLine } from "./helpers/detect.js";
import { evt } from "./helpers/eval.js";
import { LINE_PROBE, runLineProbe } from "./helpers/line-probe.js";

// cmdrule_ac_013 — SPEC-040: the probe that detect_ac_001's run starts, checked where nothing is
// elevated: its line raises the rule its file names and no other that reads the line, so that the
// elevated run asks for an alert the rule set can give; and the program does start and end. The
// alert from the agent's own capture is detect-ac-001-marquee.test.ts's.

const lineRules = loadRules(RULES_WINDOWS_DIR).filter(readsLine);

// The rule comes with the others that read the line: once one is loaded, it must be there.
test.skipIf(lineRules.length === 0)(
  "cmdrule_ac_013: the probe's line matches its rule and no other that reads the line",
  () => {
    const program = `C:\\Users\\someone\\AppData\\Local\\Temp\\probe\\${LINE_PROBE.program}`;
    const event = evt({
      processName: LINE_PROBE.program,
      imageFileName: program,
      parentImage: "C:\\Program Files\\nodejs\\node.exe",
      commandLine: `${program} ${LINE_PROBE.arguments}`,
      kernelRecordUnavailable: false,
    });
    const matched = lineRules.filter((rule) => evaluateRule(rule, event) !== null);
    expect(matched.map((rule) => rule.id)).toEqual([LINE_PROBE.rule_id]);
  },
);

test.skipIf(process.platform !== "win32")(
  "cmdrule_ac_013: the probe's program starts with its line and ends on its own",
  async () => {
    const run = await runLineProbe();
    expect(run.pid).toBeGreaterThan(0);
    expect(run.imageEnd.endsWith(`\\${LINE_PROBE.program}`)).toBe(true);
  },
  20_000,
);
