import { randomUUID } from "node:crypto";
import type pg from "pg";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, inject, test } from "vitest";
import { whyNotClosed } from "../../src/closed/index.js";
import { partOfDay } from "../../src/reader/part-of-day.js";
import { endOverdue } from "../../src/reader/waiting.js";
import {
  DAY,
  type EventRow,
  HOUR,
  Kit,
  SECOND,
  connectionRow,
  logonRow,
  newOrg,
  processRow,
  testReadEvent,
} from "./reader-kit.js";

// SPEC-039 §Operational §1.3 to §1.7 and triage_ac_006, but for its requests: a text is what a
// request asks, and here the texts are counted.

let kit: Kit;
beforeAll(async () => {
  kit = await Kit.start(inject("stores"));
});
afterAll(async () => {
  await kit?.stop();
});

/** An org whose function went on an hour ago. */
async function orgOn(timeZone = "UTC"): Promise<string> {
  const org = newOrg();
  await kit.switch(org, kit.clock - HOUR, { timeZone });
  return org;
}

/** `n` starts of `acts` acts on the computers given, one each 10 ms. */
const starts = (org: string, agents: string[], n: number, acts: number, from: number): EventRow[] =>
  Array.from({ length: n }, (_, i) =>
    processRow({
      org,
      agent: agents[i % agents.length] as string,
      line: `notepad.exe file-${i % acts}.txt`,
      arrived: from + i * 10,
    }),
  );

const three = () => [randomUUID(), randomUUID(), randomUUID()];
const arrivedAgain = (rows: EventRow[], ms: number): EventRow[] =>
  rows.map((r) => ({
    ...r,
    arrived_at: new Date(ms).toISOString().replace("T", " ").slice(0, 23),
  }));

describe("triage_ac_006 (once)", () => {
  test("triage_ac_006: 1,000 events of 10 acts on 3 computers give 10 texts and 1,000 marks, and sent again no text more", async () => {
    const org = await orgOn();
    const rows = starts(org, three(), 1000, 10, kit.clock - 10 * 60 * SECOND);
    await kit.store(rows);
    await kit.read(org);
    expect(await kit.texts(org)).toHaveLength(10);
    let marks = await kit.marks(org);
    expect(marks).toHaveLength(1000);
    expect(marks.every((m) => m.state === "waiting" && m.text_id !== null)).toBe(true);
    // Each act's marks have its one text.
    expect(new Set(marks.map((m) => m.text_id)).size).toBe(10);

    // Again while they wait, and again once they are rated.
    await kit.store(arrivedAgain(rows, kit.clock - 60 * SECOND));
    await kit.read(org);
    expect(await kit.rate(org)).toBe(10);
    await kit.store(arrivedAgain(rows, kit.clock - 30 * SECOND));
    const reads = await kit.read(org);
    expect(reads.reduce((n, r) => n + r.events, 0)).toBe(1000);
    expect(await kit.texts(org)).toHaveLength(10);
    marks = await kit.marks(org);
    expect(marks).toHaveLength(1000);
    expect(marks.every((m) => m.state === "rated" && m.rating === "low")).toBe(true);
  });

  test("triage_ac_006: a batch whose write fails at its end leaves nothing, and the next try neither loses nor doubles a mark", async () => {
    const org = await orgOn();
    await kit.store(starts(org, three(), 120, 6, kit.clock - 10 * 60 * SECOND));
    const before = await kit.on(org);
    // The process that dies between the marks and the cursor.
    const dying = {
      async connect() {
        const client = await kit.deps.pool.connect();
        return new Proxy(client, {
          get(target, name) {
            if (name === "query") {
              return (text: string, values?: unknown[]) => {
                if (/UPDATE ai\.cursors SET arrived_at/.test(text)) throw new Error("the end");
                return target.query(text, values);
              };
            }
            const value = Reflect.get(target, name);
            return typeof value === "function" ? value.bind(target) : value;
          },
        });
      },
      query: kit.deps.pool.query.bind(kit.deps.pool),
    } as unknown as pg.Pool;
    await expect(kit.read(org, { pool: dying })).rejects.toThrow("the end");
    expect(await kit.marks(org)).toHaveLength(0);
    expect(await kit.texts(org)).toHaveLength(0);
    expect((await kit.on(org)).cursor).toEqual(before.cursor);

    await kit.read(org);
    expect(await kit.marks(org)).toHaveLength(120);
    expect(await kit.texts(org)).toHaveLength(6);
  });

  test("triage_ac_006: a late event, with an old time and a new arrival, has its mark", async () => {
    const org = await orgOn();
    const first = processRow({ org, agent: randomUUID(), arrived: kit.clock - 60 * SECOND });
    await kit.store([first]);
    await kit.read(org);
    const late = processRow({
      org,
      agent: randomUUID(),
      line: "notepad.exe late.txt",
      arrived: kit.clock - 30 * SECOND,
      time: kit.clock - 9 * DAY,
    });
    await kit.store([late]);
    await kit.read(org);
    expect((await kit.mark(org, late)).state).toBe("waiting");
  });

  test("triage_ac_006: another agent's event with the same id has a mark of its own", async () => {
    const org = await orgOn();
    const id = randomUUID();
    const arrived = kit.clock - 60 * SECOND;
    const own = processRow({ org, id, agent: randomUUID(), line: "notepad.exe a.txt", arrived });
    const other = processRow({
      org,
      id,
      agent: randomUUID(),
      cut: true,
      arrived,
      time: arrived + 1,
    });
    await kit.store([own, other]);
    await kit.read(org);
    expect((await kit.mark(org, own)).state).toBe("waiting");
    expect(await kit.mark(org, other)).toMatchObject({ state: "not_rated", reason: "cut" });
  });

  test("triage_ac_006: an act rated 31 days ago is asked again, and one of 29 days is not", async () => {
    for (const [days, texts] of [
      [31, 2],
      [29, 1],
    ] as const) {
      for (const rating of ["low", "high"]) {
        const org = await orgOn();
        const agent = randomUUID();
        await kit.store([processRow({ org, agent, arrived: kit.clock - 120 * SECOND })]);
        await kit.read(org);
        await kit.rate(org, rating);
        await kit.age(org, days * 24);
        await kit.super.query(
          `UPDATE ai.texts SET answered_at = answered_at - $2 * interval '24 hours'
           WHERE org_id = $1`,
          [org, days],
        );
        const again = processRow({ org, agent, arrived: kit.clock - 60 * SECOND });
        await kit.store([again]);
        await kit.read(org);
        const found = await kit.texts(org);
        expect(found, `${days} days, ${rating}`).toHaveLength(texts);
        expect(found.map((t) => t.in_use)).toEqual(texts === 2 ? [false, true] : [true]);
        expect((await kit.mark(org, again)).state).toBe(texts === 2 ? "waiting" : "rated");
      }
    }
  });
});

describe("triage_ac_006 (§Operational §1.3 to §1.5: which events get a mark, and which)", () => {
  test("triage_ac_006: an end of a process is passed over with no mark, and the cursor passes it", async () => {
    const org = await orgOn();
    const agent = randomUUID();
    const end = processRow({ org, agent, activity: 2, arrived: kit.clock - 60 * SECOND });
    await kit.store([end]);
    const [read] = await kit.read(org);
    expect(read).toMatchObject({ written: true, events: 1, marks: 0, texts: 0 });
    expect(await kit.marks(org)).toHaveLength(0);
    expect((await kit.cursor(org))?.event_id).toBe(end.event_id);
    expect((await kit.read(org))[0]?.events).toBe(0);
    // Nor has a connection or a logon of another activity than its class's first: a close, a logoff.
    const e = { org, agent, arrived: kit.clock - 30 * SECOND };
    await kit.store([
      { ...connectionRow(e), activity_id: 2 },
      { ...logonRow(e), activity_id: 2 },
    ]);
    expect((await kit.read(org))[0]).toMatchObject({
      written: true,
      events: 2,
      marks: 0,
      texts: 0,
    });
    expect(await kit.marks(org)).toHaveLength(0);
  });

  test("triage_ac_006: a start, a connection and a logon each have their mark, with the class", async () => {
    const org = await orgOn();
    const e = { org, agent: randomUUID(), arrived: kit.clock - 60 * SECOND };
    await kit.store([processRow(e), connectionRow(e), logonRow(e)]);
    await kit.read(org);
    expect((await kit.marks(org)).map((m) => m.class_uid).sort()).toEqual([1007, 3002, 4001]);
    expect(await kit.texts(org)).toHaveLength(3);
  });

  test("triage_ac_006: an event that the filter does not send has its reason, and never its act's rating", async () => {
    const org = await orgOn();
    const agent = randomUUID();
    await kit.store([processRow({ org, agent, arrived: kit.clock - 120 * SECOND })]);
    await kit.read(org);
    await kit.rate(org, "low");
    const arrived = kit.clock - 60 * SECOND;
    const cut = processRow({ org, agent, cut: true, arrived });
    const unavailable = processRow({ org, agent, unavailable: true, arrived });
    await kit.store([cut, unavailable]);
    const [read] = await kit.read(org);
    expect(read?.notRated).toEqual({ cut: 1, unavailable: 1 });
    expect(await kit.mark(org, cut)).toMatchObject({ state: "not_rated", reason: "cut" });
    expect(await kit.mark(org, unavailable)).toMatchObject({
      state: "not_rated",
      reason: "unavailable",
      text_id: null,
    });
    expect(await kit.texts(org)).toHaveLength(1);
  });

  test("triage_ac_006: a filter that fails, before the act or once it writes, marks its event alone", async () => {
    const org = await orgOn();
    const e = { org, agent: randomUUID(), arrived: kit.clock - 60 * SECOND };
    const bad = processRow({ ...e, line: "bad" });
    const worse = processRow({ ...e, line: "worse" });
    const closed = processRow({ ...e, line: "closed" });
    const good = processRow({ ...e, line: "good" });
    await kit.store([bad, worse, closed, good]);
    await kit.read(org, {
      readEvent: (o, event) => {
        const line = event.process_command_line;
        if (line === "bad") throw new Error("the filter's");
        const read = testReadEvent(o, event);
        if (!read.sent || line === "good") return read;
        return {
          ...read,
          write: () => {
            if (line === "worse") throw new Error("the filter's");
            return { sent: false, reason: "not_closed" };
          },
        };
      },
    });
    expect((await kit.mark(org, bad)).reason).toBe("filter_failed");
    expect((await kit.mark(org, worse)).reason).toBe("filter_failed");
    expect((await kit.mark(org, closed)).reason).toBe("not_closed");
    expect((await kit.mark(org, good)).state).toBe("waiting");
  });

  test("triage_ac_006: a filter that is slow over a batch gives the reader's other works their turn", async () => {
    const org = await orgOn();
    await kit.store(starts(org, three(), 40, 1, kit.clock - 60 * SECOND));
    // 40 events of 30 ms each: 1.2 seconds in which nothing else would run.
    let longest = 0;
    let last = performance.now();
    const others = setInterval(() => {
      longest = Math.max(longest, performance.now() - last);
      last = performance.now();
    }, 5);
    try {
      await kit.read(org, {
        readEvent: (o, event) => {
          const until = performance.now() + 30;
          while (performance.now() < until);
          return testReadEvent(o, event);
        },
      });
    } finally {
      clearInterval(others);
    }
    expect(await kit.marks(org)).toHaveLength(40);
    expect(longest).toBeLessThan(600);
  });

  test("triage_ac_006: an event read again takes the mark of what it says now", async () => {
    const org = await orgOn();
    const agent = randomUUID();
    const arrived = kit.clock - 120 * SECOND;
    const event = processRow({ org, agent, line: "notepad.exe one.txt", arrived });
    await kit.store([event]);
    await kit.read(org);
    await kit.rate(org, "low");
    const again = { ...event, arrived_at: arrivedAgain([event], arrived + SECOND)[0]?.arrived_at };
    await kit.store([{ ...again, process_command_line: "notepad.exe two.txt" } as EventRow]);
    await kit.read(org);
    expect(await kit.marks(org)).toHaveLength(1);
    expect((await kit.mark(org, event)).state).toBe("waiting");
    await kit.store([
      {
        ...again,
        arrived_at: arrivedAgain([event], arrived + 2 * SECOND)[0]?.arrived_at,
        process_cmd_line_possibly_truncated: true,
      } as EventRow,
    ]);
    await kit.read(org);
    expect(await kit.mark(org, event)).toMatchObject({ state: "not_rated", reason: "cut" });
    // And back to a rated act: its reason goes.
    await kit.store([
      { ...event, arrived_at: arrivedAgain([event], arrived + 3 * SECOND)[0]?.arrived_at ?? "" },
    ]);
    await kit.read(org);
    expect(await kit.mark(org, event)).toMatchObject({ state: "rated", reason: null });
    // It is one event: its first arrival stands, from which a mark with no text counts its end.
    expect((await kit.mark(org, event)).arrived_at.getTime()).toBe(arrived);
  });

  test("triage_ac_006: an event twice in one batch has one mark, that says what the last copy says and when the first arrived", async () => {
    const org = await orgOn();
    const arrived = kit.clock - 120 * SECOND;
    const event = processRow({ org, agent: randomUUID(), arrived });
    const between = processRow({ org, agent: randomUUID(), arrived: arrived + SECOND });
    const [again] = arrivedAgain([event], kit.clock - 60 * SECOND);
    // Two inserts: ClickHouse brings together the copies of one.
    await kit.store([event, between]);
    await kit.store([{ ...again, process_cmd_line_possibly_truncated: true } as EventRow]);
    const [read] = await kit.read(org);
    expect(read).toMatchObject({ events: 3, marks: 2, texts: 1 });
    expect(await kit.mark(org, event)).toMatchObject({ state: "not_rated", reason: "cut" });
    expect((await kit.mark(org, event)).arrived_at.getTime()).toBe(arrived);
    expect((await kit.mark(org, event)).kept_until.getTime()).toBe(arrived + 30 * DAY);
  });

  describe("an event sent again that says the same", () => {
    const line = "notepad.exe same.txt";
    let org: string;
    let now: number;
    beforeEach(async () => {
      org = newOrg();
      now = kit.clock;
      await kit.switch(org, now - 40 * DAY);
    });
    afterEach(() => {
      kit.clock = now;
    });
    /** A start of the act that arrived `ago` before now, read as it came. */
    const comes = async (ago: number): Promise<EventRow> => {
      const row = processRow({ org, agent: randomUUID(), line, arrived: now - ago });
      await kit.store([row]);
      kit.clock = now - ago + SECOND;
      await kit.read(org);
      kit.clock = now;
      return row;
    };
    /** It is sent again unchanged: nothing of its mark is another, and no text. Its act is seen. */
    const stands = async (row: EventRow, mark: object) => {
      const before = [await kit.mark(org, row), await kit.texts(org)];
      expect(before[0]).toMatchObject(mark);
      const at = now - 30 * SECOND;
      await kit.store(arrivedAgain([row], at));
      const [read] = await kit.read(org);
      expect([await kit.mark(org, row), await kit.texts(org)]).toEqual(before);
      expect(read).toMatchObject({ written: true, events: 1, marks: 0, texts: 0, notRated: {} });
      const { rows } = await kit.super.query(
        "SELECT last_seen FROM ai.acts WHERE org_id = $1 AND agent_id = $2",
        [org, row.agent_id],
      );
      expect(rows.map((r) => r.last_seen.getTime())).toEqual([at]);
    };
    /** The act is asked and rated high, 31 days ago. */
    const ratedLongAgo = async (): Promise<EventRow> => {
      const row = await comes(31 * DAY);
      await kit.rate(org, "high", now - 31 * DAY + 2 * SECOND);
      return row;
    };

    test("triage_ac_006 (sent again, and rated high 31 days ago): it keeps its rating", async () => {
      await stands(await ratedLongAgo(), { state: "rated", rating: "high" });
    });

    test("triage_ac_006 (sent again past the act's 30 days, which was rated 29 days before it): it keeps its rating", async () => {
      await ratedLongAgo();
      await stands(await comes(2 * DAY), { state: "rated", rating: "high" });
    });

    test("triage_ac_006 (sent again while a newer text of its act waits): it keeps its rating", async () => {
      const row = await ratedLongAgo();
      const newer = await comes(10 * 60 * SECOND);
      expect(await kit.mark(org, newer)).toMatchObject({ state: "waiting" });
      expect(await kit.texts(org)).toHaveLength(2);
      await stands(row, { state: "rated", rating: "high" });
    });

    test("triage_ac_006 (sent again, and its text ended with no rating): it keeps its reason, and nothing is asked", async () => {
      const row = await comes(10 * 60 * SECOND);
      await kit.super.query(
        `UPDATE ai.texts SET state = 'not_rated', reason = 'no_room', ended_at = now(), in_use = false
         WHERE org_id = $1`,
        [org],
      );
      await stands(row, { state: "not_rated", reason: "no_room" });
    });
  });

  test("triage_ac_015: a text made from an event that was sent again counts from the event's first arrival, in one batch or in two", async () => {
    const org = await orgOn();
    const arrived = kit.clock - 50 * 60 * SECOND;
    const says = (event: EventRow, line: string, at: number): EventRow => ({
      ...event,
      process_command_line: line,
      arrived_at: arrivedAgain([event], at)[0]?.arrived_at ?? "",
    });
    const both = processRow({ org, agent: randomUUID(), line: "notepad.exe one.txt", arrived });
    const later = processRow({ org, agent: randomUUID(), line: "notepad.exe two.txt", arrived });
    // Two copies in one batch, and the last says another act.
    await kit.store([both, later]);
    await kit.store([says(both, "notepad.exe three.txt", kit.clock - 40 * 60 * SECOND)]);
    await kit.read(org);
    // And a copy in a later batch.
    await kit.store([says(later, "notepad.exe four.txt", kit.clock - 60 * SECOND)]);
    await kit.read(org);
    for (const event of [both, later]) {
      const mark = await kit.mark(org, event);
      const text = (await kit.texts(org)).find((t) => t.text_id === mark.text_id);
      expect(text).toMatchObject({ state: "waiting", event_id: event.event_id });
      expect(text?.arrived_at.getTime()).toBe(arrived);
      expect(text?.kept_until.getTime()).toBe(arrived + 30 * DAY);
      expect(mark.arrived_at.getTime()).toBe(arrived);
    }
    expect(await kit.texts(org)).toHaveLength(3);
    // The act was seen when the copy came, all the same.
    const { rows } = await kit.super.query(
      "SELECT max(last_seen) AS last FROM ai.acts WHERE org_id = $1",
      [org],
    );
    expect(rows[0].last.getTime()).toBe(kit.clock - 60 * SECOND);
  });

  test("triage_ac_008: an event that first arrived more than 24 hours ago asks nothing when it is sent again", async () => {
    const [org, stopped] = [newOrg(), newOrg()];
    for (const each of [org, stopped]) await kit.switch(each, kit.clock - 3 * DAY);
    const now = kit.clock;
    const cut = (of: string, ago: number) =>
      processRow({ org: of, agent: randomUUID(), arrived: now - ago, cut: true });
    /** The same event sent again a minute ago, whole this time. */
    const whole = (event: EventRow): EventRow => ({
      ...event,
      process_command_line: `notepad.exe whole-${event.event_id}.txt`,
      process_cmd_line_possibly_truncated: false,
      arrived_at: arrivedAgain([event], now - 60 * SECOND)[0]?.arrived_at ?? "",
    });
    // Read when they came, and then sent again.
    const [old, young] = [cut(org, 25 * HOUR), cut(org, 23 * HOUR)];
    await kit.store([old, young]);
    kit.clock = now - 22 * HOUR;
    await kit.read(org);
    kit.clock = now;
    await kit.store([whole(old), whole(young)]);
    await kit.read(org);
    expect(await kit.mark(org, old)).toMatchObject({
      state: "not_rated",
      reason: "waited_too_long",
    });
    expect(await kit.mark(org, young)).toMatchObject({ state: "waiting" });
    expect(await kit.texts(org)).toHaveLength(1);

    // After a stop, both copies come in one batch.
    const both = cut(stopped, 25 * HOUR);
    await kit.store([both]);
    await kit.store([whole(both)]);
    await kit.read(stopped);
    expect(await kit.mark(stopped, both)).toMatchObject({ reason: "waited_too_long" });
    expect(await kit.texts(stopped)).toHaveLength(0);

    // The one that is asked waits until 24 hours after its first arrival, and not after the copy's.
    await endOverdue(kit.deps.pool, new Date(now + 2 * HOUR));
    expect(await kit.mark(org, young)).toMatchObject({ reason: "waited_too_long" });
  });

  test("triage_ac_006: an act that was refused gives its reason for 24 hours and is then asked again", async () => {
    for (const reason of ["vendor_refused", "bad_answer", "refused_by_sender"]) {
      const org = await orgOn();
      const agent = randomUUID();
      await kit.store([processRow({ org, agent, arrived: kit.clock - 120 * SECOND })]);
      await kit.read(org);
      await kit.refuse(org, reason, kit.clock - 23 * HOUR);
      const next = processRow({ org, agent, arrived: kit.clock - 60 * SECOND });
      await kit.store([next]);
      await kit.read(org);
      expect(await kit.mark(org, next)).toMatchObject({ state: "not_rated", reason });
      expect(await kit.texts(org)).toHaveLength(1);

      await kit.super.query(
        "UPDATE ai.texts SET ended_at = ended_at - interval '2 hours' WHERE org_id = $1",
        [org],
      );
      const later = processRow({ org, agent, arrived: kit.clock - 30 * SECOND });
      await kit.store([later]);
      await kit.read(org);
      expect((await kit.mark(org, later)).state).toBe("waiting");
      expect((await kit.mark(org, next)).reason).toBe(reason);
      expect(await kit.texts(org)).toHaveLength(2);
    }
  });

  test("triage_ac_006: an act that another set of questions rated is not asked again before its 30 days", async () => {
    const org = await orgOn();
    const agent = randomUUID();
    await kit.store([processRow({ org, agent, arrived: kit.clock - 120 * SECOND })]);
    await kit.read(org);
    await kit.rate(org, "medium");
    await kit.super.query("UPDATE ai.texts SET question_set = 'triage-0' WHERE org_id = $1", [org]);
    const next = processRow({ org, agent, arrived: kit.clock - 60 * SECOND });
    await kit.store([next]);
    await kit.read(org);
    expect(await kit.mark(org, next)).toMatchObject({ state: "rated", rating: "medium" });
    expect(await kit.texts(org)).toHaveLength(1);
  });

  test("triage_ac_006: the same act of two orgs is two texts", async () => {
    const [one, two] = [await orgOn(), await orgOn()];
    const e = { agent: randomUUID(), arrived: kit.clock - 60 * SECOND };
    await kit.store([processRow({ ...e, org: one }), processRow({ ...e, org: two })]);
    await kit.read(one);
    await kit.read(two);
    expect(await kit.texts(one)).toHaveLength(1);
    expect(await kit.texts(two)).toHaveLength(1);
  });
});

describe("triage_ac_006 (§Operational §1.6 and the map)", () => {
  const seenIn = (text: string | undefined) => /^seen: (.+)$/m.exec(text ?? "")?.[1];

  test("triage_ac_006: seen counts the org's computers that had the act before, and keeps 6 at most", async () => {
    const org = await orgOn();
    const agents = Array.from({ length: 8 }, () => randomUUID());
    let at = kit.clock - 600 * SECOND;
    // What a new text of the act says when each computer runs it, the one before being ended.
    const seen = async (agent: string) => {
      at += SECOND;
      await kit.store([processRow({ org, agent, arrived: at })]);
      await kit.read(org);
      const said = seenIn((await kit.texts(org)).at(-1)?.text);
      await kit.super.query(
        `UPDATE ai.texts SET state = 'not_rated', reason = 'no_room', ended_at = now(), in_use = false
         WHERE org_id = $1 AND state = 'waiting'`,
        [org],
      );
      return said;
    };
    expect(await seen(agents[0] as string)).toBe("never");
    expect(await seen(agents[0] as string)).toBe("here");
    expect(await seen(agents[1] as string)).toBe("few");
    expect(await seen(agents[0] as string)).toBe("few");
    for (const i of [2, 3, 4]) expect(await seen(agents[i] as string)).toBe("few");
    // Five had it; the sixth computer is the last to read `few`.
    expect(await seen(agents[5] as string)).toBe("few");
    expect(await seen(agents[6] as string)).toBe("many");
    expect(await seen(agents[7] as string)).toBe("many");
    expect(await seen(agents[0] as string)).toBe("many");
    const { rows } = await kit.super.query(
      "SELECT last_seen FROM ai.acts WHERE org_id = $1 ORDER BY last_seen DESC",
      [org],
    );
    expect(rows).toHaveLength(6);
    // The last time, and not the first.
    expect(rows[0].last_seen.getTime()).toBe(at);
  });

  test("triage_ac_006: part_of_day is of the event's time, in the switch's time zone", async () => {
    // Madrid is an hour ahead of UTC in winter. 2026-12-21 is a Monday.
    const at = (utc: string) => partOfDay(`${utc}.000000000`, "Europe/Madrid");
    expect(at("2026-12-21 05:59:59")).toBe("night");
    expect(at("2026-12-21 06:00:00")).toBe("working-hours");
    expect(at("2026-12-21 18:59:59")).toBe("working-hours");
    expect(at("2026-12-21 19:00:00")).toBe("night");
    expect(at("2026-12-25 22:59:59")).toBe("night");
    expect(at("2026-12-25 23:00:00")).toBe("weekend");
    expect(at("2026-12-27 12:00:00")).toBe("weekend");
    expect(at("2026-12-27 23:00:00")).toBe("night");
    // Summer time: two hours.
    expect(at("2026-07-06 05:00:00")).toBe("working-hours");
    expect(partOfDay("2026-12-21 12:00:00.000000000", "Nowhere/None")).toBeNull();

    const org = await orgOn("Asia/Tokyo");
    // Monday 23:30 UTC is Tuesday 08:30 in Tokyo.
    await kit.store([
      processRow({
        org,
        agent: randomUUID(),
        arrived: kit.clock - 60 * SECOND,
        time: Date.parse("2026-12-21T23:30:00Z"),
      }),
    ]);
    await kit.read(org);
    expect((await kit.texts(org))[0]?.text).toContain("part_of_day: working-hours");
  });

  test("triage_ac_006: a text keeps the event it was made from, and its map the originals", async () => {
    const org = await orgOn();
    const agent = randomUUID();
    await kit.super.query(
      `INSERT INTO ingest.agents (agent_id, org_id, hostname, pubkey, cert_pem, expires_at)
       VALUES ($1, $2, 'WS-EXAMPLE', '\\x00', 'none', now() + interval '1 day')`,
      [agent, org],
    );
    const arrived = kit.clock - 60 * SECOND;
    // A NUL and half of a pair, which PostgreSQL's jsonb takes neither of.
    const odd = `notepad.exe a${String.fromCharCode(0)}b`;
    const first = processRow({ org, agent, line: odd, arrived, time: arrived - 5 * SECOND });
    const second = processRow({ org, agent, line: odd, arrived: arrived + SECOND });
    await kit.store([first, second]);
    await kit.read(org);
    const [text] = await kit.texts(org);
    expect(text).toMatchObject({ agent_id: agent, event_id: first.event_id });
    expect(text?.arrived_at.getTime()).toBe(arrived);
    const { rows } = await kit.super.query(
      "SELECT org_id, entries FROM ai.maps WHERE text_id = $1",
      [text?.text_id],
    );
    expect(rows).toEqual([
      {
        org_id: org,
        entries: [
          { field: "computer", placeholder: "<host-1>", original: "WS-EXAMPLE" },
          { field: "line", placeholder: "<text>", original: "notepad.exe a\u{FFFD}b" },
        ],
      },
    ]);
  });
});

describe("triage_ac_006 (with the filter of SPEC-038)", () => {
  test("triage_ac_006: a start, a connection and a logon give closed texts that hold no name, one for each act", async () => {
    const org = await orgOn();
    const [one, two] = [randomUUID(), randomUUID()];
    for (const [agent, name] of [
      [one, "WS-EXAMPLE-1"],
      [two, "WS-EXAMPLE-2"],
    ]) {
      await kit.super.query(
        `INSERT INTO ingest.agents (agent_id, org_id, hostname, pubkey, cert_pem, expires_at)
         VALUES ($1, $2, $3, '\\x00', 'none', now() + interval '1 day')`,
        [agent, org, name],
      );
    }
    const arrived = kit.clock - 60 * SECOND;
    const parent = processRow({
      org,
      agent: one,
      pid: 10,
      uid: "p",
      arrived,
      line: "explorer.exe",
    });
    const rows = [parent];
    for (const [i, agent] of [one, two].entries()) {
      const e = { org, agent, arrived: arrived + 100 + i };
      rows.push(
        processRow({ ...e, line: `notepad.exe \\\\WS-EXAMPLE-${i + 1}\\share\\a.txt` }),
        connectionRow(e),
        logonRow({ ...e, user: `person-${i}` }),
      );
    }
    await kit.store(rows);
    await kit.read(org, { readEvent: undefined });
    const marks = await kit.marks(org);
    expect(marks.map((m) => m.reason ?? m.state)).toEqual(Array(7).fill("waiting"));
    // The two computers' own names are left out of the act, so each pair is one.
    const texts = await kit.texts(org);
    expect(texts).toHaveLength(4);
    for (const { text } of texts) {
      expect(whyNotClosed(text)).toBeNull();
      expect(text).not.toMatch(/WS-EXAMPLE|person-/);
      expect(text).toContain("seen: never");
    }
    const { rows: maps } = await kit.super.query(
      "SELECT entries FROM ai.maps WHERE org_id = $1 ORDER BY text_id",
      [org],
    );
    expect(JSON.stringify(maps)).toContain("WS-EXAMPLE-1");
  });
});

describe("triage_ac_015 (the ends that the reader's rows have)", () => {
  test("triage_ac_015: a waiting text and a mark with none end 30 days after the arrival, or with the class's period, and no mark takes a text past its end", async () => {
    try {
      for (const days of [30, 7]) {
        // The one-shot writes the periods; the database works each end out.
        await kit.super.query("UPDATE ai.installation SET process_days = $1", [
          days === 30 ? 365 : days,
        ]);
        const org = await orgOn();
        const agent = randomUUID();
        const arrived = kit.clock - 120 * SECOND;
        const sent = processRow({ org, agent, arrived });
        const cut = processRow({ org, agent, cut: true, arrived });
        await kit.store([sent, cut]);
        await kit.read(org);
        for (const row of [sent, cut]) {
          expect((await kit.mark(org, row)).kept_until.getTime()).toBe(arrived + days * DAY);
        }
        // Rated a minute ago, of an event that arrived as long ago as it is kept: nobody has
        // deleted it yet.
        await kit.rate(org, "low", kit.clock - 60 * SECOND);
        await kit.age(org, days * 24);
        const again = processRow({ org, agent, arrived: kit.clock - 30 * SECOND });
        await kit.store([again]);
        await kit.read(org);
        expect((await kit.mark(org, again)).state).toBe("waiting");
        expect(await kit.texts(org)).toHaveLength(2);
      }
    } finally {
      await kit.super.query("UPDATE ai.installation SET process_days = 365");
    }
  });
});
