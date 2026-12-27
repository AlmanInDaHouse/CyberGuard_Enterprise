import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import { endOverdue } from "../../src/reader/waiting.js";
import { DAY, HOUR, Kit, SECOND, newOrg, processRow } from "./reader-kit.js";

// triage_ac_008's parts about the bound and the 24 hours (SPEC-039 §Operational §1.7 and §2).
// The bound is over the whole installation, so each test ends what it left waiting.

let kit: Kit;
beforeAll(async () => {
  kit = await Kit.start(inject("stores"));
});
afterAll(async () => {
  await kit?.stop();
});

test("triage_ac_008: with 100 waiting and the bound at 50, the oldest 50 read no_room", async () => {
  const org = newOrg();
  await kit.switch(org, kit.clock - HOUR);
  const rows = Array.from({ length: 100 }, (_, i) =>
    processRow({
      org,
      agent: randomUUID(),
      line: `notepad.exe ${i}.txt`,
      arrived: kit.clock - 600 * SECOND + i * SECOND,
    }),
  );
  await kit.store(rows);
  // In batches of 30: what no longer fits goes as the new ones come.
  const reads = await kit.read(org, { limit: 30, maxWaiting: 50 });
  expect(reads.map((r) => r.noRoom)).toEqual([0, 10, 30, 10]);
  const marks = await kit.marks(org);
  expect(marks.map((m) => m.event_id)).toEqual(rows.map((r) => r.event_id));
  expect(marks.map((m) => m.reason ?? m.state)).toEqual([
    ...Array(50).fill("no_room"),
    ...Array(50).fill("waiting"),
  ]);
  // One that had no room is asked when its act comes again.
  const again = processRow({
    org,
    agent: randomUUID(),
    line: "notepad.exe 0.txt",
    arrived: kit.clock - 60 * SECOND,
  });
  await kit.store([again]);
  await kit.read(org);
  expect((await kit.mark(org, again)).state).toBe("waiting");
  expect((await kit.marks(org))[0]?.reason).toBe("no_room");
  await kit.rate(org);
});

test("triage_ac_008: a text of 25 hours reads waited_too_long, and one of 23 waits", async () => {
  const org = newOrg();
  await kit.switch(org, kit.clock - 2 * HOUR);
  const [old, young] = [HOUR, HOUR - 10 * 60 * SECOND].map((ago, i) =>
    processRow({
      org,
      agent: randomUUID(),
      line: `notepad.exe ${i}.txt`,
      arrived: kit.clock - ago,
    }),
  );
  if (!old || !young) throw new Error("two rows");
  await kit.store([old, young]);
  await kit.read(org);
  await kit.age(org, 24, old.event_id);
  await kit.age(org, 22, young.event_id);
  expect(await endOverdue(kit.deps.pool, new Date(kit.clock))).toBe(1);
  expect((await kit.mark(org, old)).reason).toBe("waited_too_long");
  expect((await kit.mark(org, young)).state).toBe("waiting");
  await kit.rate(org);
});

test("triage_ac_008: after a stop of 30 hours each event has its mark, and nothing older than 24 hours is asked", async () => {
  const org = newOrg();
  await kit.switch(org, kit.clock - 3 * DAY);
  const agent = randomUUID();
  const rated = "notepad.exe rated.txt";
  const refused = "notepad.exe refused.txt";
  await kit.store([processRow({ org, agent, line: rated, arrived: kit.clock - 31 * HOUR })]);
  // Read and rated before the stop.
  const now = kit.clock;
  kit.clock = now - 30 * HOUR;
  await kit.read(org);
  await kit.rate(org, "low");
  await kit.store([processRow({ org, agent, line: refused, arrived: now - 30.5 * HOUR })]);
  await kit.read(org);
  // The vendor refused another act within the last day.
  await kit.refuse(org, "vendor_refused", now - 23 * HOUR);
  kit.clock = now;

  const row = (arrived: number, line: string, more = {}) =>
    processRow({ org, agent, line, arrived: now - arrived, ...more });
  const oldRated = row(29 * HOUR, rated);
  const oldNew = row(28 * HOUR, "notepad.exe new.txt");
  const oldCut = row(27 * HOUR, rated, { cut: true });
  const oldUnavailable = row(26 * HOUR, rated, { unavailable: true });
  // Of the same act as one that is too old: asked, since it is not.
  const newer = row(10 * HOUR, "notepad.exe new.txt");
  const newerRated = row(9 * HOUR, rated);
  // An act refused within the day gives its reason to a newer event, and none to one so old.
  const oldRefused = row(25 * HOUR, refused);
  const newerRefused = row(8 * HOUR, refused);
  await kit.store([oldRated, oldNew, oldCut, oldUnavailable, newer, newerRated]);
  await kit.store([oldRefused, newerRefused]);
  await kit.read(org);

  const said = async (r: { agent_id: string; event_id: string }) => {
    const m = await kit.mark(org, r);
    return m.reason ?? m.rating ?? m.state;
  };
  expect(await said(oldRated)).toBe("low");
  expect(await said(oldNew)).toBe("waited_too_long");
  expect(await said(oldCut)).toBe("cut");
  expect(await said(oldUnavailable)).toBe("unavailable");
  expect(await said(newer)).toBe("waiting");
  expect(await said(newerRated)).toBe("low");
  expect(await said(oldRefused)).toBe("waited_too_long");
  expect(await said(newerRefused)).toBe("vendor_refused");
  const texts = await kit.texts(org);
  expect(texts).toHaveLength(3);
  expect(texts.filter((t) => t.state === "waiting").map((t) => t.event_id)).toEqual([
    newer.event_id,
  ]);
});
