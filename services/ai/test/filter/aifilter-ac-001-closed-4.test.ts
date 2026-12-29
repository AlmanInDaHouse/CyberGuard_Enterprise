import { expect, test } from "vitest";
import { FIXED_SEED, SLICE } from "./hostile-seeds.js";
import { faultsOf, run } from "./hostile.js";

// SPEC-038, aifilter_ac_001: part 4 of 5 of the 100,000 events of the fixed seed, a worker for each.
test("aifilter_ac_001 (closed): hostile events of the fixed seed, part 4 of 5", () => {
  const r = run(FIXED_SEED, 3 * SLICE, SLICE);
  expect(faultsOf(r)).toEqual([]);
  expect(r.sent + r.tooLong + r.unread).toBe(SLICE);
  // A filter that refused everything would let nothing out either.
  expect(r.sent).toBeGreaterThan(0.95 * SLICE);
});
