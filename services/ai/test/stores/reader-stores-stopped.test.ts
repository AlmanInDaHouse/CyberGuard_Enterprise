import { randomUUID } from "node:crypto";
import pino from "pino";
import { type StartedTestContainer, getContainerRuntimeClient } from "testcontainers";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { type StartedStores, startStores } from "./helpers/backends.js";
import { Whole, freePort, sleep } from "./program-kit.js";
import { SECOND, processRow } from "./reader-kit.js";

// SPEC-039 §Operational §5's row for the stores, with the stores really stopped and started again, and
// the reader's own waits: PostgreSQL and then ClickHouse. The pair is this file's own.

let own: StartedStores;
let whole: Whole;
const lines: Record<string, unknown>[] = [];
beforeAll(async () => {
  own = await startStores({ pg: await freePort(), ch: await freePort() });
  whole = await Whole.start(own.stores);
});
afterAll(async () => {
  await whole?.stop();
  await own?.stop();
});

const container = async (of: StartedTestContainer) =>
  (await getContainerRuntimeClient()).container.getById(of.getId());
/**
 * How long a step waits that a store's going or coming ends. A query to a store that has gone fails at
 * once, or, where Docker's relay keeps the host's side of its connection open, with the client's own
 * limit: 65 seconds for ClickHouse and 35 for PostgreSQL. Both were seen.
 */
const GONE_SECONDS = 120;

/** As `docker stop` and `docker start` do. */
const halt = async (of: StartedTestContainer) => (await container(of)).stop({ t: 10 });
const resume = async (of: StartedTestContainer) => (await container(of)).start();

let acts = 0;
/** `n` starts, each of an act of its own, that have just arrived. */
const starts = (org: string, n: number) =>
  Array.from({ length: n }, () => {
    acts += 1;
    return processRow({
      org,
      agent: randomUUID(),
      arrived: Date.now(),
      image: "C:\\Windows\\System32\\ping.exe",
      line: `ping.exe -n ${acts} localhost`,
    });
  });
/** The works that a line of the log says of. */
const said = (event: string, from = 0): string[] =>
  lines
    .slice(from)
    .filter((l) => l.event === event)
    .map((l) => String(l.work));

/** What the reader holds of the tables that are not the AI's, but the reading of a computer's name. */
const held = async () =>
  (
    await whole.kit.super.query(
      `SELECT DISTINCT c.relname, l.mode FROM pg_locks l
       JOIN pg_stat_activity a USING (pid) JOIN pg_class c ON c.oid = l.relation
       JOIN pg_namespace n ON n.oid = c.relnamespace
       WHERE a.usename = 'cg_ai' AND n.nspname IN ('ingest', 'api') AND l.mode <> 'AccessShareLock'`,
    )
  ).rows;

describe("triage_ac_011 (a store that does not answer)", () => {
  it(
    "triage_ac_011 (PostgreSQL and then ClickHouse stopped and started again): the cursor stays, the marks come once it is back, and nothing else waits for them",
    { timeout: 600_000 },
    async () => {
      const org = await whole.org();
      const { kit, vendor } = whole;
      vendor.fail({ kind: "slow_answer", ms: 1000 });
      const log = pino(
        { level: "info", base: { service: "cg-ai" } },
        { write: (line: string) => void lines.push(JSON.parse(line)) },
      );
      // The product's own waits: 5 seconds between two looks, and between two tries.
      const waits = { lookMs: undefined, askMs: undefined, againMs: undefined };
      const reader = await whole.run({ log, ...waits });
      const healthy = async () =>
        (await fetch(`http://127.0.0.1:${reader.healthPort}/health`)).status;
      await whole.until(async () => (await whole.functionRow()).state === "working");

      // N1: an event has its mark within 60 seconds of its arrival, with a vendor that takes one.
      const arrived = Date.now();
      await kit.store(starts(org, 3));
      await whole.until(async () => (await whole.rated(org)) === 3);
      const delay = Date.now() - arrived;
      console.log(`N1: an event had its mark ${(delay / SECOND).toFixed(1)} s after its arrival`);
      expect(delay).toBeLessThan(60 * SECOND);

      // PostgreSQL goes. The events go on being stored.
      let from = lines.length;
      await halt(own.postgres);
      const asked = vendor.requests.length;
      const storing = Date.now();
      await kit.store(starts(org, 20));
      expect(Date.now() - storing).toBeLessThan(5 * SECOND);
      const works = ["asking", "copies", "daily", "queue", "reading", "state"];
      await whole.until(
        () => works.every((work) => said("failed", from).includes(work)),
        GONE_SECONDS,
      );
      await sleep(12 * SECOND);
      expect(await healthy()).toBe(200);
      // One line for each work, and not one for each try.
      const failed = said("failed", from);
      expect(new Set(failed).size).toBe(failed.length);
      // Nothing more is asked: at most the text of the day's check that was on its way.
      expect(vendor.requests.length - asked).toBeLessThanOrEqual(1);

      await resume(own.postgres);
      await whole.until(async () => {
        const rated = await whole.rated(org).catch(() => 0);
        if (rated > 0) expect(await held()).toEqual([]);
        return rated === 23;
      }, GONE_SECONDS);
      // Each act once, whatever was on its way.
      expect(whole.asked()).toHaveLength(23);
      expect(new Set(whole.asked()).size).toBe(23);
      await whole.until(() => failed.every((work) => said("works_again", from).includes(work)));
      await whole.until(async () => (await whole.functionRow()).state === "working");

      // The vendor goes silent, and texts wait. Then ClickHouse goes.
      vendor.fail({ kind: "status", status: 503, retryAfter: "3" });
      await kit.store(starts(org, 5));
      await whole.until(async () => (await kit.marks(org)).length === 28);
      from = lines.length;
      const before = Date.now();
      await halt(own.clickhouse);
      const cursor = await kit.cursor(org);
      await whole.until(
        async () => (await whole.functionRow()).state === "stores_silent",
        GONE_SECONDS,
      );
      const row = await whole.functionRow();
      const since = (row.state_since as Date).getTime();
      expect(since).toBeGreaterThanOrEqual(before);
      expect((row.read_at as Date).getTime()).toBeLessThanOrEqual(since);
      // The two halves do not wait for each other: what waits is asked with ClickHouse away.
      vendor.heal();
      await whole.until(async () => (await whole.rated(org)) === 28);
      await sleep(7 * SECOND);
      expect(await healthy()).toBe(200);
      expect(await kit.cursor(org)).toEqual(cursor);
      expect(await whole.functionRow()).toMatchObject({
        state: "stores_silent",
        state_since: row.state_since,
      });
      expect(said("failed", from)).toEqual(["reading"]);

      await resume(own.clickhouse);
      // It takes some seconds to listen again.
      await whole.until(() =>
        fetch(`${own.stores.ch.url}/ping`).then(
          (answered) => answered.ok,
          () => false,
        ),
      );
      await kit.store(starts(org, 4));
      await whole.until(async () => (await whole.rated(org)) === 32, GONE_SECONDS);
      expect(await kit.marks(org)).toHaveLength(32);
      expect(new Set(whole.asked()).size).toBe(32);
      await whole.until(async () => (await whole.functionRow()).state === "working");
      expect(said("works_again", from)).toEqual(["reading"]);

      // No line of the log holds an event, a text or a store's words.
      const log_ = JSON.stringify(lines);
      for (const word of ["ping", "class: ", "stores-ai", "SELECT", "localhost"]) {
        expect(log_).not.toContain(word);
      }
      await reader.stop();
    },
  );
});

describe("triage_ac_005 (a change that comes while a store is away)", () => {
  it(
    "triage_ac_005 (PostgreSQL stopped while the sender is another's, and then the confirmed one again): the function is off until an admin confirms again",
    { timeout: 420_000 },
    async () => {
      const { kit, vendor } = whole;
      vendor.heal();
      const org = await whole.org();
      await whole.run();
      const cursor = () => kit.cursor(org).catch(() => undefined);
      await whole.until(async () => (await cursor())?.active === true);

      await halt(own.postgres);
      // The reader hears that the sender is another's, and then the confirmed one again, while
      // PostgreSQL takes no look at the switches.
      await whole.startSenderAgain({ CG_AI_TRIAGE_MODEL: "another-model" });
      await whole.heard();
      await whole.startSenderAgain();
      await whole.heard();
      await resume(own.postgres);

      await whole.until(
        async () => typeof (await cursor())?.ended_switch === "string",
        GONE_SECONDS,
      );
      expect((await cursor())?.active).toBe(false);
      await sleep(2 * SECOND);
      const asked = vendor.requests.length;
      await kit.store(starts(org, 1));
      await sleep(7 * SECOND);
      expect(await kit.marks(org)).toHaveLength(0);
      expect(vendor.requests).toHaveLength(asked);

      await kit.switch(org, Date.now(), { recipient: whole.recipient });
      await kit.store(starts(org, 1));
      await whole.until(async () => (await whole.rated(org)) === 1);
    },
  );
});
