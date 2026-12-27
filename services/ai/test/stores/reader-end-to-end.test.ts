import { randomUUID } from "node:crypto";
import { afterEach, beforeEach, describe, expect, inject, it } from "vitest";
import { TEST_MODEL } from "../helpers/sender.js";
import { Whole, sleep } from "./program-kit.js";
import { DAY, type EventRow, HOUR, SECOND, chTime, newOrg, processRow } from "./reader-kit.js";

// The whole reader against the real sender and the vendor of the tests: triage_ac_006 with its
// requests, the first events that triage_ac_005 lets out, and triage_ac_019's and triage_ac_020's parts
// about its start.

let whole: Whole;
beforeEach(async () => {
  whole = await Whole.start(inject("stores"));
});
afterEach(async () => {
  await whole?.stop();
});

const agents = [randomUUID(), randomUUID(), randomUUID()] as const;

/** 1,000 starts of 10 acts on the 3 computers, that arrived in the last half minute. */
const thousand = (org: string): EventRow[] =>
  Array.from({ length: 1000 }, (_, i) =>
    processRow({
      org,
      agent: agents[i % 3] as string,
      arrived: Date.now() - 30 * SECOND + i * 10,
      image: "C:\\Windows\\System32\\ping.exe",
      line: `ping.exe -n ${(i % 10) + 1} localhost`,
    }),
  );

/** The same events, sent again: they arrive now. */
const again = (rows: EventRow[]): EventRow[] =>
  rows.map((row) => ({ ...row, arrived_at: chTime(Date.now() - SECOND) }));

/** The reader has read all that arrived before `at`: its cursor passes an event stored for it. */
const readUpTo = async (org: string) => {
  const last = processRow({ org, agent: randomUUID(), activity: 2, arrived: Date.now() });
  await whole.kit.store([last]);
  await whole.until(async () => (await whole.kit.cursor(org))?.event_id === last.event_id);
};

describe("triage_ac_006 (once)", () => {
  it("triage_ac_006 (end to end): 1,000 events of 10 acts on 3 computers are 10 requests and 1,000 marks; sent again none; and what comes late, with another's id, or after 29 and 31 days", async () => {
    const org = await whole.org();
    const rows = thousand(org);
    await whole.kit.store(rows);
    whole.vendor.answer(() => ({ takes_secrets: 0.9 }));
    const reader = await whole.run();
    await whole.until(async () => (await whole.rated(org)) === 1000);
    expect(whole.asked()).toHaveLength(10);
    expect(new Set(whole.asked()).size).toBe(10);
    for (const mark of await whole.kit.marks(org)) expect(mark).toMatchObject({ rating: "high" });

    // The same events sent again: no request, and no mark more.
    await whole.kit.store(again(rows));
    await readUpTo(org);
    expect(await whole.kit.marks(org)).toHaveLength(1000);
    expect(await whole.rated(org)).toBe(1000);

    // A late event has its mark, and so has another agent's event with an id that is taken.
    const [first, second] = rows as [EventRow, EventRow];
    const late = processRow({
      org,
      agent: agents[0],
      line: String(first.process_command_line),
      image: String(first.image_file_name),
      arrived: Date.now() - SECOND,
      time: Date.now() - 9 * DAY,
    });
    const other = { ...second, agent_id: randomUUID(), arrived_at: chTime(Date.now() - SECOND) };
    await whole.kit.store([late, other]);
    await readUpTo(org);
    for (const row of [late, other, second]) {
      expect(await whole.kit.mark(org, row)).toMatchObject({ state: "rated", rating: "high" });
    }
    expect(await whole.kit.marks(org)).toHaveLength(1002);
    expect(whole.asked()).toHaveLength(10);

    // An act rated 31 days ago is asked again, and one of 29 days is not.
    for (const [row, days] of [
      [first, 31],
      [second, 29],
    ] as const) {
      await whole.kit.age(org, days * 24, row.event_id);
      await whole.kit.super.query(
        "UPDATE ai.texts SET answered_at = answered_at - $2 * interval '24 hours' WHERE event_id = $1",
        [row.event_id, days],
      );
    }
    const next = [first, second].map((row) => ({
      ...row,
      event_id: randomUUID(),
      arrived_at: chTime(Date.now() - SECOND),
    }));
    await whole.kit.store(next);
    await readUpTo(org);
    await whole.until(async () => (await whole.rated(org)) === 1004);
    expect(whole.asked()).toHaveLength(11);
    const texts = (await whole.kit.texts(org)).filter((t) => t.in_use);
    expect(texts).toHaveLength(10);

    // The container's own check, on the loopback, and what the page reads.
    const health = await fetch(`http://127.0.0.1:${reader.healthPort}/health`);
    expect(health.status).toBe(200);
    const row = await whole.functionRow();
    expect(row).toMatchObject({ state: "working", address: whole.vendor.url, model: TEST_MODEL });
    expect(row.read_at).not.toBeNull();
    await whole.until(
      async () => (await whole.kit.super.query("SELECT 1 FROM ai.daily_checks")).rowCount === 1,
    );
  });

  it("triage_ac_006 (the reader ended between an answer and its write): at most 8 acts are asked twice, and no mark is lost or doubled", async () => {
    const org = await whole.org();
    await whole.kit.store(thousand(org));
    whole.vendor.fail({ kind: "slow_answer", ms: 4000 });
    whole.spawn();
    // The day's check has one of the 8 places, or none.
    await whole.until(() => whole.asked().length >= 7);

    // The answers come, and the write of each waits for a row that another holds.
    const holder = await whole.kit.super.connect();
    const written = `SELECT 1 FROM pg_stat_activity
      WHERE datname = current_database() AND usename = 'cg_ai' AND wait_event_type = 'Lock'
        AND query LIKE 'UPDATE ai.texts t%rated%'`;
    let waiting = 0;
    try {
      await holder.query("BEGIN");
      await holder.query("SELECT 1 FROM ai.texts WHERE org_id = $1 FOR UPDATE", [org]);
      await whole.until(async () => {
        waiting = (await whole.kit.super.query(written)).rowCount ?? 0;
        return waiting >= 7;
      });
      await whole.kill();
    } finally {
      await holder.query("ROLLBACK");
      holder.release();
    }
    await whole.until(
      async () =>
        (await whole.kit.super.query("SELECT 1 FROM pg_stat_activity WHERE usename = 'cg_ai'"))
          .rowCount === 0,
    );
    expect(await whole.rated(org)).toBe(0);

    whole.vendor.heal();
    const program = whole.spawn();
    await whole.until(async () => (await whole.rated(org)) === 1000);
    const times = new Map<string, number>();
    for (const text of whole.asked()) times.set(text, (times.get(text) ?? 0) + 1);
    expect(times.size).toBe(10);
    expect(Math.max(...times.values())).toBe(2);
    const twice = [...times.values()].filter((n) => n === 2).length;
    expect(twice).toBeGreaterThanOrEqual(waiting);
    expect(twice).toBeLessThanOrEqual(8);
    expect(await whole.kit.marks(org)).toHaveLength(1000);

    // A clean stop, and a log that holds no line of an event and no text.
    program.stop();
    expect(await program.ended()).toBe(0);
    expect(program.err).toBe("");
    expect(program.out).not.toContain("ping");
    expect(program.out).not.toContain("class: ");
  });
});

describe("triage_ac_005 (two keys)", () => {
  it("triage_ac_005 (the first events sent): those that arrived after the switch, with 1,000 older ones in the store, to a model that is not the evaluated one", async () => {
    const org = newOrg();
    const start = (i: number, arrived: number) =>
      processRow({ org, agent: agents[0], arrived, line: `ping.exe -n ${i} localhost` });
    await whole.kit.store(
      Array.from({ length: 1000 }, (_, i) => start(i, Date.now() - HOUR - i * SECOND)),
    );
    await whole.run();
    // With no switch, nothing: neither an event nor the day's check.
    await whole.until(async () => (await whole.functionRow()).state === "working");
    await sleep(2 * SECOND);
    expect(await whole.kit.marks(org)).toEqual([]);
    expect(whole.vendor.requests).toEqual([]);

    await whole.org(60 * SECOND, org);
    const after = [1, 2, 3].map((i) => start(i, Date.now() - 30 * SECOND + i));
    await whole.kit.store(after);
    await whole.until(async () => (await whole.rated(org)) === 3);
    await readUpTo(org);
    expect(whole.asked()).toHaveLength(3);
    const ids = (rows: { event_id: string }[]) => rows.map((r) => r.event_id).sort();
    expect(ids(await whole.kit.marks(org))).toEqual(ids(after));

    // The page has the evaluated model's name to compare. Nothing is refused for it.
    for (const request of whole.vendor.requests) expect(request.model).toBe(TEST_MODEL);
    const { evaluation } = (await whole.functionRow()) as { evaluation: { model: string } };
    expect(evaluation.model).toBe("the-evaluated-model");
  });
});

describe("triage_ac_005 (a change ends the admin's confirmation)", () => {
  it("triage_ac_005 (the sender starts with another model, and then with the one before): nothing is read or sent until an admin confirms again", async () => {
    const org = await whole.org();
    const start = (i: number) =>
      processRow({
        org,
        agent: agents[0],
        arrived: Date.now(),
        line: `ping.exe -n ${i} localhost`,
      });
    const [first, between] = [start(1), start(2)];
    await whole.kit.store([first]);
    await whole.run();
    await whole.until(async () => (await whole.rated(org)) === 1);

    await whole.startSenderAgain({ CG_AI_TRIAGE_MODEL: "another-model" });
    await whole.until(async () => (await whole.kit.cursor(org))?.active === false);
    await whole.startSenderAgain();
    await whole.until(async () => {
      const row = await whole.functionRow();
      return row.model === TEST_MODEL && row.state === "working";
    });
    // Some looks at the switches, each of which finds the confirmed three. An event that comes after them
    // would be read if one of them had put the function on again.
    await sleep(2 * SECOND);
    const asked = whole.vendor.requests.length;
    await whole.kit.store([{ ...between, arrived_at: chTime(Date.now()) }]);
    // Past the 5 seconds that the reading stays behind, and some looks.
    await sleep(8 * SECOND);
    expect(await whole.kit.marks(org)).toHaveLength(1);
    expect(whole.vendor.requests).toHaveLength(asked);

    await whole.kit.switch(org, Date.now(), { recipient: whole.recipient });
    const after = start(3);
    await whole.kit.store([after]);
    await whole.until(async () => (await whole.rated(org)) === 2);
    const marked = (await whole.kit.marks(org)).map((m) => m.event_id).sort();
    expect(marked).toEqual([first.event_id, after.event_id].sort());
    for (const request of whole.vendor.requests) expect(request.model).toBe(TEST_MODEL);
  });
});

describe("triage_ac_020 (a version whose AI has not passed)", () => {
  it("triage_ac_020 (the reader alone): it reads no event and asks nothing", async () => {
    const org = await whole.org();
    await whole.kit.store(thousand(org));
    whole.spawn({ TEST_NOT_PASSED: "1" });
    await whole.until(async () => (await whole.functionRow()).state === "not_passed");
    await sleep(2 * SECOND);
    expect(await whole.kit.marks(org)).toEqual([]);
    expect(whole.vendor.requests).toEqual([]);
  });
});

describe("triage_ac_019 (a right that the account lacks)", () => {
  it.each([
    ["REVOKE SELECT (hostname) ON ingest.agents FROM cg_ai", "SELECT (hostname) on ingest.agents"],
    ["REVOKE UPDATE ON ai.texts FROM cg_ai", "UPDATE on ai.texts"],
    ["REVOKE USAGE ON SCHEMA ai FROM cg_ai", "USAGE on the schema ai"],
  ])("triage_ac_019 (the reader's start): after %s it ends with one line", async (sql, right) => {
    await whole.kit.super.query(sql);
    const program = whole.spawn();
    expect(await program.ended()).toBe(1);
    expect(program.err).toBe(`cg-ai: fatal: the account of AI_PG_URL lacks ${right}\n`);
    expect(whole.vendor.requests).toEqual([]);
  });

  it("triage_ac_019 (the reader's start): a refused account, and a view that ClickHouse does not have, end it too", async () => {
    let program = whole.spawn({
      AI_PG_URL: whole.config().AI_PG_URL.replace("stores-ai", "not-it"),
    });
    expect(await program.ended()).toBe(1);
    expect(program.err).toBe("cg-ai: fatal: PostgreSQL refused the account of AI_PG_URL (28P01)\n");
    program = whole.spawn({ AI_CH_DB: "no_such" });
    expect(await program.ended()).toBe(1);
    expect(program.err).toMatch(
      /^cg-ai: fatal: the account of AI_CH_USER lacks SELECT on the view cges_events of AI_CH_DB \(\d+\)\n$/,
    );
  });
});
