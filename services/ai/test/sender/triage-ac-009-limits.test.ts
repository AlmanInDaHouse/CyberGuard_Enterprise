import { afterEach, expect, test, vi } from "vitest";
import { type Admission, createLimits } from "../../src/sender/limits.js";

// SPEC-039 triage_ac_009: the count of a minute and of an hour, by a clock of the test's.

afterEach(() => {
  vi.useRealTimers();
});

const end = (admission: Admission): boolean => {
  if (admission.admitted) admission.done();
  return admission.admitted;
};

test("triage_ac_009: no minute, wherever it begins, has more than its texts", () => {
  let now = 0;
  const limits = createLimits({ now: () => now, perMinute: 3 });
  const taken: number[] = [];
  for (now = 0; now < 300_000; now += 1_700) if (end(limits.admit())) taken.push(now);
  for (const from of taken) {
    expect(taken.filter((at) => at >= from && at < from + 60_000).length).toBeLessThanOrEqual(3);
  }
  expect(taken.length).toBeGreaterThanOrEqual(12);
});

test("triage_ac_009: 12,000 an hour, whatever the minutes allow, with the seconds to the next", () => {
  let now = 0;
  const limits = createLimits({ now: () => now });
  let taken = 0;
  // 300 at the start of each minute: the 40th ends the hour's.
  for (let minute = 0; minute < 60; minute++) {
    now = minute * 60_000;
    for (let i = 0; i < 301; i++) if (end(limits.admit())) taken += 1;
  }
  expect(taken).toBe(12_000);
  now = 59 * 60_000 + 30_000;
  expect(limits.admit()).toEqual({ admitted: false, word: "rate", wait_seconds: 30 });
  now = 60 * 60_000;
  expect(end(limits.admit())).toBe(true);
});

test("triage_ac_009: a text that finds no place is not counted, and a place is given back once", () => {
  const limits = createLimits({ now: () => 0, perMinute: 3, inFlight: 2 });
  const [a, b] = [limits.admit(), limits.admit()];
  expect(limits.admit()).toEqual({ admitted: false, word: "busy", wait_seconds: null });
  if (!a.admitted || !b.admitted) throw new Error("the first two are admitted");
  a.done();
  a.done();
  expect(limits.admit().admitted).toBe(true);
  b.done();
  expect(limits.admit()).toMatchObject({ word: "rate" });
});

test("triage_ac_009: a step of the system's time changes no count", () => {
  vi.useFakeTimers({ toFake: ["Date"] });
  const limits = createLimits({ perMinute: 2 });
  end(limits.admit());
  end(limits.admit());
  for (const step of [2 * 3_600_000, -5 * 3_600_000]) {
    vi.setSystemTime(Date.now() + step);
    expect(limits.admit()).toMatchObject({ admitted: false, word: "rate" });
  }
});
