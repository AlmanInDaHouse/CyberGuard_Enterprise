import { expect, it } from "vitest";
import { COPIES_AN_HOUR } from "../../src/reader/copies.js";
import { BATCH_ROWS, SETTLE_MARGIN_MS } from "../../src/reader/events.js";
import { MAX_IN_FLIGHT } from "../../src/reader/pace.js";
import { LONGEST_WAIT_HOURS, MAX_WAITING } from "../../src/reader/waiting.js";

// The store tests set bounds of their own where the contract's would take too long to reach. These are
// the contract's.

it("triage_ac_008 (the figures of §Operational §1, §2 and §10): those of the contract", () => {
  expect({
    rowsARead: BATCH_ROWS,
    behindClickHousesClock: SETTLE_MARGIN_MS,
    waiting: MAX_WAITING,
    waitsHours: LONGEST_WAIT_HOURS,
    inFlight: MAX_IN_FLIGHT,
    copiesAnHour: COPIES_AN_HOUR,
  }).toEqual({
    rowsARead: 1000,
    behindClickHousesClock: 5000,
    waiting: 20_000,
    waitsHours: 24,
    inFlight: 8,
    copiesAnHour: 30,
  });
});
