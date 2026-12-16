import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { type DriverLog, startDetectionDriver } from "../src/detect/driver.js";
import { BATCH_LIMIT } from "../src/detect/index.js";
import type { DetectCycleResult } from "../src/detect/types.js";

// SPEC-018 Amendment 2026-12-07 (debt #35): after a pass in which an org reached the cap of ten
// cycles, the driver starts the next pass without waiting the interval; after a pass in which
// every org drained, or a pass that failed, it waits the interval as before. The driver runs over
// stub cycles and fake timers: no cycle touches a store.

const HOUR = 3_600_000;
const CAP = 10;
const FULL: DetectCycleResult = {
  processedThrough: null,
  eventsEvaluated: BATCH_LIMIT,
  alertsWritten: 0,
  alertsSuppressed: 0,
};
const SHORT: DetectCycleResult = {
  processedThrough: null,
  eventsEvaluated: BATCH_LIMIT - 1,
  alertsWritten: 0,
  alertsSuppressed: 0,
};

type Logged = { event: string; fields?: Record<string, unknown> };

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
});

afterEach(() => {
  vi.useRealTimers();
});

test("late_ac_010: a pass that reached the cap is followed by the next without the interval", async () => {
  let passes = 0;
  let cycles = 0;
  const logged: Logged[] = [];
  const log: DriverLog = (event, fields) => logged.push({ event, fields });
  // The first pass's ten cycles return full batches; the second pass drains at its first.
  const driver = startDetectionDriver({
    intervalMs: HOUR,
    listOrgs: async () => {
      passes += 1;
      return ["org-a"];
    },
    runCycle: async () => {
      cycles += 1;
      return cycles <= CAP ? FULL : SHORT;
    },
    log,
  });
  try {
    // The first pass starts after the interval, as before the amendment.
    await vi.advanceTimersByTimeAsync(HOUR - 1);
    expect(passes).toBe(0);
    await vi.advanceTimersByTimeAsync(1);
    // The first pass ran the cap's ten cycles and logged the cap for its org.
    expect(passes).toBe(1);
    expect(cycles).toBe(CAP);
    expect(logged).toContainEqual({
      event: "detect_driver_drain_cap_reached",
      fields: { orgId: "org-a", cap: CAP },
    });
    // The second pass starts without the clock advancing by the interval again: a timer of
    // 0 ms set inside a tick fires 1 ms later, as Node's does. It drains at its first cycle.
    await vi.advanceTimersByTimeAsync(1);
    expect(passes).toBe(2);
    expect(cycles).toBe(CAP + 1);
  } finally {
    await driver.stop();
  }
});

test("late_ac_010: one org that reached the cap is enough, whatever the others did", async () => {
  let passes = 0;
  let cyclesA = 0;
  let cyclesB = 0;
  // org-a's first ten cycles return full batches; org-b drains at each of its cycles.
  const driver = startDetectionDriver({
    intervalMs: HOUR,
    listOrgs: async () => {
      passes += 1;
      return ["org-a", "org-b"];
    },
    runCycle: async (orgId) => {
      if (orgId === "org-a") {
        cyclesA += 1;
        return cyclesA <= CAP ? FULL : SHORT;
      }
      cyclesB += 1;
      return SHORT;
    },
  });
  try {
    await vi.advanceTimersByTimeAsync(HOUR);
    expect(passes).toBe(1);
    expect(cyclesA).toBe(CAP);
    expect(cyclesB).toBe(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(passes).toBe(2);
    expect(cyclesA).toBe(CAP + 1);
    expect(cyclesB).toBe(2);
  } finally {
    await driver.stop();
  }
});

test("late_ac_011: a pass in which every org drained waits the interval", async () => {
  let passes = 0;
  let cycles = 0;
  const driver = startDetectionDriver({
    intervalMs: HOUR,
    listOrgs: async () => {
      passes += 1;
      return ["org-a", "org-b"];
    },
    runCycle: async () => {
      cycles += 1;
      return SHORT;
    },
  });
  try {
    await vi.advanceTimersByTimeAsync(HOUR);
    expect(passes).toBe(1);
    expect(cycles).toBe(2);
    // No cycle runs until the clock has advanced by the interval again.
    await vi.advanceTimersByTimeAsync(HOUR - 1);
    expect(passes).toBe(1);
    expect(cycles).toBe(2);
    await vi.advanceTimersByTimeAsync(1);
    expect(passes).toBe(2);
    expect(cycles).toBe(4);
  } finally {
    await driver.stop();
  }
});

test("late_ac_011: a pass in which one org reached the cap and another's cycle failed waits the interval", async () => {
  let passes = 0;
  let cyclesA = 0;
  let cyclesB = 0;
  const logged: Logged[] = [];
  const log: DriverLog = (event, fields) => logged.push({ event, fields });
  const driver = startDetectionDriver({
    intervalMs: HOUR,
    listOrgs: async () => {
      passes += 1;
      return ["org-a", "org-b"];
    },
    runCycle: async (orgId) => {
      if (orgId === "org-a") {
        cyclesA += 1;
        return FULL;
      }
      cyclesB += 1;
      throw new Error("org-b's cycle failed");
    },
    log,
  });
  try {
    await vi.advanceTimersByTimeAsync(HOUR);
    // org-a reached the cap, then org-b's cycle failed: the pass failed.
    expect(passes).toBe(1);
    expect(cyclesA).toBe(CAP);
    expect(cyclesB).toBe(1);
    expect(logged.map((l) => l.event)).toEqual([
      "detect_driver_drain_cap_reached",
      "detect_driver_pass_error",
    ]);
    // A failed pass waits the interval, whatever it did before it failed.
    await vi.advanceTimersByTimeAsync(HOUR - 1);
    expect(passes).toBe(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(passes).toBe(2);
  } finally {
    await driver.stop();
  }
});
