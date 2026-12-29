import { randomInt } from "node:crypto";
import { expect, test } from "vitest";
import { SLICE } from "./hostile-seeds.js";
import { faultsOf, run } from "./hostile.js";

// SPEC-038, aifilter_ac_001: 20,000 events of a seed drawn now. A failure prints it, and
// AIFILTER_SEED=<seed> runs the same events again.
test("aifilter_ac_001 (closed): hostile events of a new seed", () => {
  const seed = Number(process.env.AIFILTER_SEED ?? randomInt(1, 2 ** 31));
  const r = run(seed, 0, SLICE);
  expect(faultsOf(r)).toEqual([]);
  expect(r.sent + r.tooLong + r.unread, `seed ${seed}`).toBe(SLICE);
  expect(r.sent, `seed ${seed}`).toBeGreaterThan(0.95 * SLICE);
});
