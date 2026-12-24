import { expect, test } from "vitest";
import { detectionLog } from "../src/server.js";

// The hardware lab of 2026-12-20 (E12): the driver's cap line came at error on each pass of a
// backlog, though a capped pass loses nothing and the next one follows at once (SPEC-018
// Amendment 2026-12-07). The cap is a warning; what the driver or its cycle reports of a
// failure, or of a detection cut short, stays an error.

type Line = { level: string; fields: Record<string, unknown>; event: string };

function recorder() {
  const lines: Line[] = [];
  const at = (level: string) => (fields: Record<string, unknown>, event: string) =>
    void lines.push({ level, fields, event });
  return { lines, log: { info: at("info"), warn: at("warn"), error: at("error") } };
}

test("the driver's drain cap is logged at warn, with its fields", () => {
  const { lines, log } = recorder();
  detectionLog(log)("detect_driver_drain_cap_reached", { orgId: "org-a", cap: 10 });
  expect(lines).toEqual([
    {
      level: "warn",
      fields: { orgId: "org-a", cap: 10 },
      event: "detect_driver_drain_cap_reached",
    },
  ]);
});

test.each(["detect_driver_pass_error", "detect_suppressions_capped", "detect_correlation_capped"])(
  "%s stays at error",
  (event) => {
    const { lines, log } = recorder();
    detectionLog(log)(event, { orgId: "org-a" });
    detectionLog(log)(event);
    expect(lines).toEqual([
      { level: "error", fields: { orgId: "org-a" }, event },
      { level: "error", fields: {}, event },
    ]);
  },
);
