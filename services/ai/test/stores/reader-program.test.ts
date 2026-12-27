import { randomUUID } from "node:crypto";
import { afterEach, beforeEach, describe, expect, inject, it } from "vitest";
import { Whole, sleep } from "./program-kit.js";
import { SECOND, newOrg, processRow } from "./reader-kit.js";

// How the program puts the reader's works together: what one of them, or one org, must not hold up.

let whole: Whole;
beforeEach(async () => {
  whole = await Whole.start(inject("stores"));
});
afterEach(async () => {
  await whole?.stop();
});

/** `n` starts of 5 acts, that arrived in the last half minute. */
const starts = (org: string, n: number) =>
  Array.from({ length: n }, (_, i) =>
    processRow({
      org,
      agent: randomUUID(),
      arrived: Date.now() - 30 * SECOND + Math.floor((i * 20 * SECOND) / n),
      line: `ping.exe -n ${(i % 5) + 1} localhost`,
    }),
  );
const marks = async (org: string) => (await whole.kit.marks(org)).length;

describe("triage_ac_005 (the switches are looked at every 5 seconds)", () => {
  it("triage_ac_005 (while an org has a long way to go): another goes off and a third goes on before its reading ends", async () => {
    // Nothing is rated, so what is read waits.
    whole.vendor.fail({ kind: "status", status: 503 });
    const long = await whole.org();
    const off = await whole.org();
    await whole.kit.store(starts(off, 1));
    await whole.run({ lookMs: 200, reading: { limit: 2 } });
    await whole.until(async () => (await marks(off)) === 1);

    // Batches of 2: some hundreds of them.
    await whole.kit.store(starts(long, 1000));
    await whole.until(async () => (await marks(long)) > 0);
    await whole.kit.switch(off, Date.now(), { on: false });
    const on = await whole.org();
    await whole.kit.store(starts(on, 1));
    await whole.until(async () => {
      const [text] = await whole.kit.texts(off);
      return text?.reason === "turned_off" && (await marks(on)) === 1;
    });
    expect(await marks(long)).toBeLessThan(1000);
  });
});

describe("triage_ac_011 (a batch that fails each time)", () => {
  it("triage_ac_011 (of one org): the others are read to their end, the page says since when, and it is read once it can be", async () => {
    const [broken, well] = [newOrg(), newOrg()].sort() as [string, string];
    await whole.kit.super.query(
      `CREATE FUNCTION ai.of_the_test() RETURNS trigger LANGUAGE plpgsql AS
         $$ BEGIN RAISE EXCEPTION 'the test says no'; END $$`,
    );
    await whole.kit.super.query(
      `CREATE TRIGGER of_the_test BEFORE INSERT ON ai.event_marks FOR EACH ROW
         WHEN (NEW.org_id = '${broken}') EXECUTE FUNCTION ai.of_the_test()`,
    );
    for (const org of [broken, well]) {
      await whole.org(60 * SECOND, org);
      await whole.kit.store(starts(org, 30));
    }
    const from = Date.now();
    await whole.run({ reading: { limit: 10 } });
    await whole.until(async () => (await marks(well)) === 30, 20);
    expect(await marks(broken)).toBe(0);

    await whole.until(async () => (await whole.functionRow()).state === "stores_silent", 20);
    const since = (await whole.functionRow()).state_since as Date;
    expect(since.getTime()).toBeGreaterThanOrEqual(from);
    await sleep(3 * SECOND);
    expect(await whole.functionRow()).toMatchObject({ state: "stores_silent", state_since: since });

    await whole.kit.super.query("DROP TRIGGER of_the_test ON ai.event_marks");
    await whole.until(async () => (await marks(broken)) === 30, 20);
    await whole.until(async () => (await whole.functionRow()).state === "working", 20);
  });
});
