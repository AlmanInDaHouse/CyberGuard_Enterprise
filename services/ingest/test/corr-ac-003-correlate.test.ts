import { describe, expect, test } from "vitest";
import { correlate, correlationEnds } from "../src/detect/correlate.js";
import { parseRule } from "../src/detect/engine.js";
import type {
  NormalizedEvent,
  NormalizedLogonEvent,
  NormalizedNetworkEvent,
  SigmaRule,
} from "../src/detect/types.js";
import { logonEvt, netEvt, rawCategoryRule } from "./helpers/eval.js";

// SPEC-034 corr_ac_003 — the correlator (§Data contracts §3): a pure correlate(rule, rows,
// ends). Per type, the threshold met exactly fires at the event meeting it and one short does
// not; a row arriving after the end, its time in the window, counts; both ends of the timespan
// count; a temporal_ordered rule's first step is strictly first; groups are apart by agent and
// by value; `ALICE` and `alice` are one name, `2001:DB8::5` and `2001:db8::5` one address; `-`
// and `<withheld>` are absent; a copy counts once.

const AGENT = globalThis.crypto.randomUUID();
const OTHER_AGENT = globalThis.crypto.randomUUID();
const BASE_MS = Date.parse("2026-12-12T10:00:00Z");

/** The event time `seconds` after the base, in ClickHouse's DateTime64(9) form. */
function at(seconds: number, nanos = 0): string {
  const iso = new Date(BASE_MS + Math.floor(seconds) * 1000).toISOString();
  return `${iso.slice(0, 10)} ${iso.slice(11, 19)}.${String(nanos).padStart(9, "0")}`;
}

/** A wrong password for `userName` from `srcIp`, at `seconds`. */
function wrong(seconds: number, over: Partial<NormalizedLogonEvent> = {}): NormalizedLogonEvent {
  return logonEvt({
    eventId: globalThis.crypto.randomUUID(),
    agentId: AGENT,
    statusId: 2,
    logonTypeId: 3,
    statusCode: "0xc000006d",
    statusDetail: "0xc000006a",
    srcIp: "203.0.113.7",
    userUid: "S-1-5-21-1-2-3-1001",
    userName: "alice",
    time: at(seconds),
    ...over,
  });
}

/** A success for `userName` from `srcIp`, at `seconds`. */
function success(seconds: number, over: Partial<NormalizedLogonEvent> = {}): NormalizedLogonEvent {
  return logonEvt({
    eventId: globalThis.crypto.randomUUID(),
    agentId: AGENT,
    statusId: 1,
    logonTypeId: 3,
    srcIp: "203.0.113.7",
    userUid: "S-1-5-21-1-2-3-1001",
    userName: "alice",
    time: at(seconds),
    ...over,
  });
}

/** An outbound connection of pid 4242 to `dstIp`, at `seconds`. */
function connection(
  seconds: number,
  dstIp: string,
  over: Partial<NormalizedNetworkEvent> = {},
): NormalizedNetworkEvent {
  return netEvt({
    eventId: globalThis.crypto.randomUUID(),
    agentId: AGENT,
    pid: 4242,
    direction: "outbound",
    srcIp: "10.0.0.20",
    dstIp,
    dstPort: 445,
    time: at(seconds),
    ...over,
  });
}

const FAILED = { failed: { EventID: 4625, "IpAddress|exists": true }, condition: "failed" };

/** event_count: three failures from one source in a minute. */
const COUNT: SigmaRule = parseRule(
  rawCategoryRule("authentication", FAILED, {
    correlation: {
      type: "event_count",
      "group-by": ["IpAddress"],
      timespan: "1m",
      condition: { gte: 3 },
    },
  }),
);

/** value_count: failures for three accounts from one source in a minute. */
const VALUES: SigmaRule = parseRule(
  rawCategoryRule("authentication", FAILED, {
    correlation: {
      type: "value_count",
      "group-by": ["IpAddress"],
      timespan: "1m",
      condition: { field: "TargetUserName", gte: 3 },
    },
  }),
);

/** value_count over a connection: one process to three addresses in a minute. */
const SWEEP: SigmaRule = parseRule(
  rawCategoryRule(
    "network_connection",
    { outbound: { Initiated: "true" }, condition: "outbound" },
    {
      correlation: {
        type: "value_count",
        "group-by": ["ProcessId"],
        timespan: "1m",
        condition: { field: "DestinationIp", gte: 3 },
      },
    },
  ),
);

/** temporal_ordered: three wrong passwords for one account from one source, then its success. */
const ORDERED: SigmaRule = parseRule(
  rawCategoryRule(
    "authentication",
    {
      wrong_password: { EventID: 4625, SubStatus: "0xc000006a", "IpAddress|exists": true },
      success: { EventID: 4624, "IpAddress|exists": true },
      condition: "wrong_password or success",
    },
    {
      correlation: {
        type: "temporal_ordered",
        "group-by": ["IpAddress", "TargetUserName"],
        timespan: "1m",
        sequence: [{ block: "wrong_password", gte: 3 }, { block: "success" }],
      },
    },
  ),
);

/** The indexes of `events`, read and in arrival order, at which `rule` fires. */
function firesAt(rule: SigmaRule, events: NormalizedEvent[]): number[] {
  return correlate(rule, events, correlationEnds(rule, events)).map((f) => events.indexOf(f.end));
}

describe("corr_ac_003 — event_count", () => {
  test("the threshold met exactly fires at the event meeting it; one short does not", () => {
    expect(firesAt(COUNT, [wrong(0), wrong(10), wrong(20)])).toEqual([2]);
    expect(firesAt(COUNT, [wrong(0), wrong(10)])).toEqual([]);
  });

  test("a row arriving after the end, its time in the window, counts", () => {
    expect(firesAt(COUNT, [wrong(20), wrong(0), wrong(10)])).toEqual([0]);
  });

  test("both ends of the timespan count", () => {
    // The window of the end at 60 s is [0 s, 60 s], both included.
    expect(firesAt(COUNT, [wrong(0), wrong(30), wrong(60)])).toEqual([2]);
    // One nanosecond later, the event at 0 s is out of it.
    const late = wrong(60, { time: at(60, 1) });
    expect(firesAt(COUNT, [wrong(0), wrong(30), late])).toEqual([]);
  });

  test("groups are apart by agent and by value", () => {
    const otherSource = { srcIp: "198.51.100.8" };
    expect(firesAt(COUNT, [wrong(0), wrong(10), wrong(20, otherSource)])).toEqual([]);
    expect(firesAt(COUNT, [wrong(0), wrong(10), wrong(20, { agentId: OTHER_AGENT })])).toEqual([]);
  });

  test("2001:DB8::5 and 2001:db8::5 are one address", () => {
    const events = [
      wrong(0, { srcIp: "2001:DB8::5" }),
      wrong(10, { srcIp: "2001:db8::5" }),
      wrong(20, { srcIp: "2001:db8:0:0::5" }),
    ];
    expect(firesAt(COUNT, events)).toEqual([2]);
  });

  test("a copy counts once", () => {
    const first = wrong(0);
    expect(firesAt(COUNT, [first, { ...first }, wrong(10)])).toEqual([]);
    // An id another agent carries is that agent's event: counted in its own group alone.
    expect(firesAt(COUNT, [first, { ...first, agentId: OTHER_AGENT }, wrong(10)])).toEqual([]);
  });

  test("an event whose group-by field is absent is neither an end nor counted", () => {
    expect(firesAt(COUNT, [wrong(0), wrong(10, { srcIp: null }), wrong(20)])).toEqual([]);
  });

  test("the alert cites its end first, then the newest others of its window, at most 20", () => {
    const events = Array.from({ length: 25 }, (_, i) => wrong(i));
    const [first] = correlate(COUNT, events, [events[24] as NormalizedEvent]);
    expect(first?.sourceEvents).toHaveLength(20);
    expect(first?.sourceEvents).toEqual(
      [24, 23, 22, 21, 20, 19, 18, 17, 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5].map(
        (i) => events[i]?.eventId,
      ),
    );
  });
});

describe("corr_ac_003 — value_count", () => {
  test("the threshold met exactly fires at the event meeting it; one short does not", () => {
    const accounts = ["alice", "bob", "carol"];
    const events = accounts.map((userName, i) => wrong(10 * i, { userName }));
    expect(firesAt(VALUES, events)).toEqual([2]);
    expect(firesAt(VALUES, events.slice(0, 2))).toEqual([]);
  });

  test("a repeated value counts once", () => {
    expect(firesAt(VALUES, [wrong(0), wrong(10), wrong(20), wrong(30)])).toEqual([]);
  });

  test("ALICE and alice are one name", () => {
    const events = [
      wrong(0, { userName: "alice" }),
      wrong(10, { userName: "ALICE" }),
      wrong(20, { userName: "bob" }),
    ];
    expect(firesAt(VALUES, events)).toEqual([]);
    expect(firesAt(VALUES, [...events, wrong(30, { userName: "carol" })])).toEqual([3]);
  });

  test("- and <withheld> are absent", () => {
    const events = [
      wrong(0, { userName: "alice" }),
      wrong(10, { userName: "-" }),
      wrong(20, { userName: "<withheld>" }),
      wrong(30, { userName: "bob" }),
    ];
    expect(firesAt(VALUES, events)).toEqual([]);
  });

  test("a row arriving after the end, its time in the window, counts", () => {
    const events = [
      wrong(20, { userName: "carol" }),
      wrong(0, { userName: "alice" }),
      wrong(10, { userName: "bob" }),
    ];
    expect(firesAt(VALUES, events)).toEqual([0]);
  });

  test("both ends of the timespan count", () => {
    const events = [
      wrong(0, { userName: "alice" }),
      wrong(30, { userName: "bob" }),
      wrong(60, { userName: "carol" }),
    ];
    expect(firesAt(VALUES, events)).toEqual([2]);
  });

  test("groups are apart by agent and by value", () => {
    expect(
      firesAt(VALUES, [
        wrong(0, { userName: "alice" }),
        wrong(10, { userName: "bob" }),
        wrong(20, { userName: "carol", srcIp: "198.51.100.8" }),
      ]),
    ).toEqual([]);
    expect(
      firesAt(VALUES, [
        wrong(0, { userName: "alice" }),
        wrong(10, { userName: "bob" }),
        wrong(20, { userName: "carol", agentId: OTHER_AGENT }),
      ]),
    ).toEqual([]);
  });

  test("addresses are counted as addresses: 2001:DB8::5 and 2001:db8::5 are one", () => {
    const sweep = [
      connection(0, "2001:DB8::5"),
      connection(10, "2001:db8::5"),
      connection(20, "2001:db8::6"),
    ];
    expect(firesAt(SWEEP, sweep)).toEqual([]);
    expect(firesAt(SWEEP, [...sweep, connection(30, "2001:db8::7")])).toEqual([3]);
    // Another pid is another group.
    expect(
      firesAt(SWEEP, [
        connection(0, "10.0.1.1"),
        connection(10, "10.0.1.2"),
        connection(20, "10.0.1.3", { pid: 4243 }),
      ]),
    ).toEqual([]);
  });

  test("the alert cites its end, then the newest event of each other value", () => {
    const events = [
      wrong(0, { userName: "alice" }),
      wrong(5, { userName: "alice" }),
      wrong(10, { userName: "bob" }),
      wrong(20, { userName: "carol" }),
    ];
    const fired = correlate(VALUES, events, correlationEnds(VALUES, events));
    expect(fired.map((f) => f.sourceEvents)).toEqual([
      [events[3]?.eventId, events[2]?.eventId, events[1]?.eventId],
    ]);
  });
});

describe("corr_ac_003 — temporal_ordered", () => {
  test("the threshold met exactly fires at the second step; one short does not", () => {
    expect(firesAt(ORDERED, [wrong(0), wrong(10), wrong(20), success(30)])).toEqual([3]);
    expect(firesAt(ORDERED, [wrong(0), wrong(10), success(30)])).toEqual([]);
  });

  test("the first step is strictly first", () => {
    expect(firesAt(ORDERED, [wrong(0), wrong(10), wrong(20), success(20)])).toEqual([]);
    const later = success(20, { time: at(20, 1) });
    expect(firesAt(ORDERED, [wrong(0), wrong(10), wrong(20), later])).toEqual([3]);
  });

  test("the second step first does not fire", () => {
    expect(firesAt(ORDERED, [success(0), wrong(10), wrong(20), wrong(30)])).toEqual([]);
  });

  test("a row arriving after the end, its time in the window, counts", () => {
    expect(firesAt(ORDERED, [success(30), wrong(0), wrong(10), wrong(20)])).toEqual([0]);
  });

  test("both ends of the timespan count", () => {
    expect(firesAt(ORDERED, [wrong(0), wrong(10), wrong(20), success(60)])).toEqual([3]);
    const late = success(60, { time: at(60, 1) });
    expect(firesAt(ORDERED, [wrong(0), wrong(10), wrong(20), late])).toEqual([]);
  });

  test("groups are apart by account and agent; ALICE and alice are one name", () => {
    expect(
      firesAt(ORDERED, [wrong(0), wrong(10), wrong(20), success(30, { userName: "bob" })]),
    ).toEqual([]);
    expect(
      firesAt(ORDERED, [wrong(0), wrong(10), wrong(20), success(30, { agentId: OTHER_AGENT })]),
    ).toEqual([]);
    const shouting = { userName: "ALICE" };
    expect(
      firesAt(ORDERED, [wrong(0, shouting), wrong(10, shouting), wrong(20), success(30)]),
    ).toEqual([3]);
  });

  test("- and <withheld> are absent: no group", () => {
    for (const userName of ["-", "<withheld>"]) {
      const as = { userName };
      expect(
        firesAt(ORDERED, [wrong(0, as), wrong(10, as), wrong(20, as), success(30, as)]),
        userName,
      ).toEqual([]);
    }
  });

  test("a copy counts once", () => {
    const first = wrong(0);
    expect(firesAt(ORDERED, [first, { ...first }, wrong(10), success(30)])).toEqual([]);
  });

  test("the alert cites its end, then the newest first-step events", () => {
    const events = [wrong(0), wrong(10), wrong(20), wrong(25), success(30)];
    const fired = correlate(ORDERED, events, correlationEnds(ORDERED, events));
    expect(fired.map((f) => f.sourceEvents)).toEqual([
      [4, 3, 2, 1, 0].map((i) => events[i]?.eventId),
    ]);
  });
});
