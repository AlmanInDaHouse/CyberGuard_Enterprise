import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import { onNow } from "../../src/reader/switches.js";
import { FN, HOUR, Kit, RECIPIENT, SECOND, newOrg, processRow } from "./reader-kit.js";

// SPEC-039 §Operational §1.2, §6 and §13: triage_ac_005's parts about where the reading starts and
// what turns the function off, and triage_ac_020's about a version that has not passed.

const OTHER = { address: "https://other.test/v1/decide", model: "other-model", data_version: 1 };
const NOT_PASSED = { ...FN, passed: false };

let kit: Kit;
beforeAll(async () => {
  kit = await Kit.start(inject("stores"));
});
afterAll(async () => {
  await kit?.stop();
});

/** One start of an act of its own, `ago` before now. */
const start = (org: string, ago: number) =>
  processRow({ org, agent: randomUUID(), line: `n ${randomUUID()}`, arrived: kit.clock - ago });

const markedIds = async (org: string) => (await kit.marks(org)).map((m) => m.event_id).sort();
const ids = (...rows: { event_id: string }[]) => rows.map((r) => r.event_id).sort();
const states = async (org: string) => (await kit.texts(org)).map((t) => t.reason ?? t.state);

test("triage_ac_005: with no switch, or with one that says off, no org is on and nothing is read", async () => {
  const [none, off] = [newOrg(), newOrg()];
  await kit.store([start(none, 60 * SECOND), start(off, 60 * SECOND)]);
  await kit.switch(off, kit.clock - HOUR, { on: false });
  const look = await kit.look();
  expect(look.on.filter((o) => [none, off].includes(o.orgId))).toEqual([]);
  expect(await kit.marks(none)).toHaveLength(0);
  expect(await kit.marks(off)).toHaveLength(0);
});

test("triage_ac_005: on, the first events read are those that arrived after it, with 1,000 older ones in the store", async () => {
  const org = newOrg();
  await kit.store(Array.from({ length: 1000 }, (_, i) => start(org, 2 * HOUR + i * SECOND)));
  await kit.switch(org, kit.clock - 10 * 60 * SECOND);
  const after = [start(org, 9 * 60 * SECOND), start(org, 60 * SECOND)];
  await kit.store([start(org, 10 * 60 * SECOND + 1), ...after]);
  const reads = await kit.read(org);
  expect(reads.reduce((n, r) => n + r.events, 0)).toBe(2);
  expect(await markedIds(org)).toEqual(ids(...after));
});

test("triage_ac_005: off, what waited reads turned_off, what was rated stays, and nothing more is read", async () => {
  const org = newOrg();
  await kit.switch(org, kit.clock - HOUR);
  await kit.store([start(org, 50 * 60 * SECOND)]);
  await kit.read(org);
  await kit.rate(org, "medium");
  await kit.store([start(org, 40 * 60 * SECOND)]);
  await kit.read(org);
  await kit.switch(org, kit.clock - 30 * 60 * SECOND, { on: false });
  expect(await onNow(kit.deps.pool, org, FN)).toBeNull();
  const look = await kit.look();
  expect(look).toMatchObject({ stopped: 1, turnedOff: 1 });
  expect(look.on.some((o) => o.orgId === org)).toBe(false);
  expect(await states(org)).toEqual(["rated", "turned_off"]);
  expect((await kit.marks(org)).map((m) => m.reason ?? m.rating)).toEqual(["medium", "turned_off"]);
  expect(await kit.look()).toMatchObject({ stopped: 0, turnedOff: 0 });
});

test("triage_ac_005: off and on again, the reading starts at the new moment, also when the reader was stopped in between", async () => {
  for (const looked of [true, false]) {
    const org = newOrg();
    await kit.switch(org, kit.clock - 3 * HOUR);
    const before = start(org, 2.5 * HOUR);
    await kit.store([before]);
    await kit.read(org);
    await kit.switch(org, kit.clock - 2 * HOUR, { on: false });
    if (looked) await kit.look();
    const between = start(org, 1.5 * HOUR);
    await kit.switch(org, kit.clock - HOUR);
    const after = start(org, 0.5 * HOUR);
    await kit.store([between, after]);
    // What waits is of before: it is not asked, though the last switch says on.
    expect(await onNow(kit.deps.pool, org, FN)).toBeNull();
    await kit.read(org);
    expect(await markedIds(org)).toEqual(ids(before, after));
    expect(await states(org)).toEqual(["turned_off", "waiting"]);
  }
});

test("triage_ac_005: a change of the address, the model or the data version turns it off until an admin confirms again", async () => {
  for (const change of [
    { address: OTHER.address },
    { model: OTHER.model },
    { data_version: 2 },
  ] as const) {
    const org = newOrg();
    await kit.switch(org, kit.clock - 2 * HOUR);
    const before = start(org, 1.9 * HOUR);
    await kit.store([before]);
    await kit.read(org);
    const changed = { ...RECIPIENT, ...change };
    const fn = { sender: changed, passed: true };
    expect(await onNow(kit.deps.pool, org, fn)).toBeNull();
    const look = await kit.look(fn);
    expect(look.on.some((o) => o.orgId === org)).toBe(false);
    expect(await states(org)).toEqual(["turned_off"]);

    await kit.store([start(org, 1.5 * HOUR)]);
    await kit.switch(org, kit.clock - HOUR, { recipient: changed });
    const after = start(org, 0.5 * HOUR);
    await kit.store([after]);
    await kit.read(org, {}, fn);
    expect(await markedIds(org)).toEqual(ids(before, after));
  }
});

/** ADR-0024 §3: "until an admin confirms again: the consent was for that recipient and that data". */
describe("triage_ac_005 (a change ends the admin's confirmation)", () => {
  /** The switch that the change has ended, or that it would. */
  let confirmation: string;
  const ended = async (org: string) => (await kit.cursor(org))?.ended_switch;
  /** The function went on 3 hours ago, and one of its texts waits. */
  const confirmed = async (): Promise<string> => {
    const org = newOrg();
    confirmation = await kit.switch(org, kit.clock - 3 * HOUR);
    await kit.store([start(org, 2.5 * HOUR)]);
    await kit.read(org);
    expect(await states(org)).toEqual(["waiting"]);
    return org;
  };
  const isOn = async (org: string, fn = FN) => (await kit.look(fn)).on.some((o) => o.orgId === org);
  /** Off though the sender says the confirmed three, and what comes is not read. */
  const staysOff = async (org: string) => {
    await kit.store([start(org, 60 * SECOND)]);
    for (let i = 0; i < 2; i += 1) expect(await isOn(org)).toBe(false);
    expect(await onNow(kit.deps.pool, org, FN)).toBeNull();
    expect((await kit.cursor(org))?.active).toBe(false);
    expect(await ended(org)).toBe(confirmation);
    expect(await kit.marks(org)).toHaveLength(1);
  };
  /** An admin's new switch for the same three starts at its own moment, and not at the look's. */
  const startsAgain = async (org: string) => {
    await kit.switch(org, kit.clock - 30 * SECOND);
    const after = start(org, 20 * SECOND);
    await kit.store([after]);
    await kit.read(org);
    expect((await kit.marks(org)).map((m) => m.event_id)).toContain(after.event_id);
    expect(await kit.marks(org)).toHaveLength(2);
    expect(await isOn(org)).toBe(true);
    // The api compares it with the last switch, which is another now.
    expect(await ended(org)).toBe(confirmation);
  };

  test.each([
    ["address", { address: OTHER.address }],
    ["model", { model: OTHER.model }],
    ["data version", { data_version: 2 }],
  ])(
    "triage_ac_005 (the %s changes and comes back): the function stays off until an admin confirms again",
    async (_, change) => {
      const org = await confirmed();
      expect(await isOn(org, { sender: { ...RECIPIENT, ...change }, passed: true })).toBe(false);
      expect(await states(org)).toEqual(["turned_off"]);
      await staysOff(org);
      await startsAgain(org);
    },
  );

  test("triage_ac_005 (the reader starts again between a change and its undoing): it is off all the same", async () => {
    const org = await confirmed();
    await kit.look({ sender: OTHER, passed: true });
    // A new process, to which the sender has not answered yet, and then the confirmed three.
    expect(await isOn(org, { sender: null, passed: true })).toBe(false);
    await staysOff(org);
    await startsAgain(org);
  });

  test("triage_ac_005 (a change before the reader had seen the switch): that switch is ended too", async () => {
    const org = newOrg();
    const id = await kit.switch(org, kit.clock - HOUR);
    expect(await isOn(org, { sender: OTHER, passed: true })).toBe(false);
    expect(await isOn(org)).toBe(false);
    expect(await ended(org)).toBe(id);
    // Another org's switch is its own.
    const other = newOrg();
    await kit.switch(other, kit.clock - HOUR);
    expect(await isOn(other)).toBe(true);
  });

  test("triage_ac_005 (another recipient said since the last look that was written, and the confirmed one now): nothing is asked, and the confirmation ends", async () => {
    const org = await confirmed();
    const reported = [
      { to: OTHER, at: new Date(kit.clock - 60 * SECOND) },
      { to: RECIPIENT, at: new Date(kit.clock) },
    ];
    expect(await onNow(kit.deps.pool, org, { ...FN, reported })).toBeNull();
    expect(await isOn(org, { ...FN, reported })).toBe(false);
    await staysOff(org);
    await startsAgain(org);
  });

  test("triage_ac_005 (another recipient said before the admin confirmed this one): it ends nothing", async () => {
    const org = newOrg();
    await kit.switch(org, kit.clock - 60 * SECOND);
    // Before it, and in the same millisecond, which is read in the admin's favour.
    for (const ago of [61 * SECOND, 60 * SECOND]) {
      const reported = [{ to: OTHER, at: new Date(kit.clock - ago) }];
      expect(await isOn(org, { ...FN, reported })).toBe(true);
      expect(await onNow(kit.deps.pool, org, { ...FN, reported })).not.toBeNull();
    }
    expect(await ended(org)).toBeNull();
  });

  test("triage_ac_005 (an admin turns it off after a change, and then on): the new switch is what counts", async () => {
    const org = await confirmed();
    await kit.look({ sender: OTHER, passed: true });
    await kit.switch(org, kit.clock - 10 * 60 * SECOND, { on: false });
    await staysOff(org);
    await startsAgain(org);
  });

  test("triage_ac_005 (a sender that says nothing): it has changed nothing, and the function goes on", async () => {
    const org = await confirmed();
    for (let i = 0; i < 2; i += 1) {
      expect(await isOn(org, { sender: null, passed: true })).toBe(true);
    }
    expect(await isOn(org)).toBe(true);
    expect(await states(org)).toEqual(["waiting"]);
    expect(await ended(org)).toBeNull();
  });

  test("triage_ac_020 (a version that has not passed, whose sender names another recipient): the confirmation ends", async () => {
    const org = await confirmed();
    expect(await isOn(org, { sender: OTHER, passed: false })).toBe(false);
    await staysOff(org);
    await startsAgain(org);
  });

  test("triage_ac_020 (a version that has not passed, and one that has): the same switch is on again", async () => {
    const org = await confirmed();
    for (const sender of [null, RECIPIENT]) {
      expect(await isOn(org, { sender, passed: false })).toBe(false);
      expect(await isOn(org)).toBe(true);
    }
    expect(await ended(org)).toBeNull();
  });
});

test("triage_ac_005: a reader that stops and starts with nothing changed goes on from its cursor", async () => {
  const org = newOrg();
  await kit.switch(org, kit.clock - 3 * HOUR);
  const first = start(org, 2 * HOUR);
  await kit.store([first]);
  await kit.read(org);
  const missed = start(org, HOUR);
  await kit.store([missed]);
  // A new process: the sender has not answered it yet.
  const look = await kit.look({ sender: null, passed: true });
  expect(look.on.some((o) => o.orgId === org)).toBe(true);
  await kit.read(org);
  expect(await markedIds(org)).toEqual(ids(first, missed));
  expect(await states(org)).toEqual(["waiting", "waiting"]);
});

test("triage_ac_005: a switch that the sender has not answered for does not start, and then starts at its own moment", async () => {
  const org = newOrg();
  await kit.switch(org, kit.clock - HOUR);
  const event = start(org, 0.5 * HOUR);
  await kit.store([event]);
  const look = await kit.look({ sender: null, passed: true });
  expect(look.on.some((o) => o.orgId === org)).toBe(false);
  await kit.read(org);
  expect(await markedIds(org)).toEqual(ids(event));
});

test("triage_ac_005: an admin who confirms the same recipient again turns nothing off", async () => {
  const org = newOrg();
  await kit.switch(org, kit.clock - 3 * HOUR);
  await kit.store([start(org, 2 * HOUR)]);
  await kit.read(org);
  const missed = start(org, 1.5 * HOUR);
  await kit.store([missed]);
  await kit.switch(org, kit.clock - HOUR, { timeZone: "Asia/Tokyo" });
  const on = await kit.on(org);
  expect(on.timeZone).toBe("Asia/Tokyo");
  await kit.read(org);
  expect((await kit.mark(org, missed)).state).toBe("waiting");
  expect(await states(org)).toEqual(["waiting", "waiting"]);
});

test("triage_ac_005: a batch that was read before the function went off writes nothing after it", async () => {
  const org = newOrg();
  await kit.switch(org, kit.clock - HOUR);
  await kit.store([start(org, 60 * SECOND)]);
  const on = await kit.on(org);
  const { readOrg } = await import("../../src/reader/read-org.js");
  await kit.switch(org, kit.clock, { on: false });
  expect(await readOrg(kit.deps, on, FN)).toMatchObject({ written: false, next: null });
  expect(await kit.marks(org)).toHaveLength(0);
});

test("triage_ac_020: in a version that has not passed no event is read and what waited reads turned_off; the marks made stay", async () => {
  const org = newOrg();
  await kit.switch(org, kit.clock - 3 * HOUR);
  const rated = start(org, 2.5 * HOUR);
  await kit.store([rated]);
  await kit.read(org);
  await kit.rate(org, "high");
  await kit.store([start(org, 2 * HOUR)]);
  await kit.read(org);
  // The sender ended at its start, so the reader has no answer of it.
  const look = await kit.look({ sender: null, passed: false });
  expect(look.on).toEqual([]);
  expect(await states(org)).toEqual(["rated", "turned_off"]);
  expect((await kit.mark(org, rated)).rating).toBe("high");
});

test("triage_ac_020: with a passing version again, a new event gets its mark with no new switch, and one that arrived in between has none", async () => {
  const seenBefore = newOrg();
  const neverSeen = newOrg();
  await kit.switch(seenBefore, kit.clock - 3 * HOUR);
  await kit.look();
  await kit.switch(neverSeen, kit.clock - 2 * HOUR);
  await kit.look(NOT_PASSED);
  for (const org of [seenBefore, neverSeen]) await kit.store([start(org, 60 * SECOND)]);
  const now = kit.clock;
  kit.clock = now - 30 * SECOND;
  await kit.look();
  kit.clock = now;
  for (const org of [seenBefore, neverSeen]) {
    const after = start(org, 20 * SECOND);
    await kit.store([after]);
    await kit.read(org);
    expect(await markedIds(org)).toEqual(ids(after));
  }
});
