import { readFileSync } from "node:fs";
import { afterEach, beforeEach, describe, expect, test } from "vitest";
import { Carrier } from "../../evaluate/carrier.js";
import { Ledger } from "../../evaluate/ledger.js";
import { RunResults } from "../../evaluate/results.js";
import { QUESTION_SET, buildMessage, loadQuestionSet } from "../../src/message/index.js";
import { type SenderSettings, readSettings } from "../../src/sender/config.js";
import { type VendorOutcome, createVendorClient } from "../../src/sender/vendor.js";
import { TEST_KEY, TEST_MODEL, TEXT, startSender } from "../helpers/sender.js";
import { Bench } from "./kit.js";

// triage_ac_024, the client that carries every request (SPEC-039 Amendment 2026-12-29, points 1, 5 and
// 6), against the vendor of the tests and with no store.

let bench: Bench;
let ledger: Ledger;
let results: RunResults;
let carrier: Carrier;
let settings: SenderSettings;
beforeEach(async () => {
  bench = await Bench.start();
  const { vendor } = bench;
  settings = readSettings(
    {
      CG_AI_TRIAGE_URL: vendor.url,
      CG_AI_TRIAGE_MODEL: TEST_MODEL,
      CG_AI_TRIAGE_KEY: TEST_KEY,
      CG_AI_TRIAGE_CA_FILE: vendor.caFile,
    },
    vendor.caDir,
  );
  ledger = Ledger.open(bench.ledger, { create: true });
  results = RunResults.open(bench.out, "tune", settings, {});
  carrier = new Carrier(createVendorClient(settings), ledger);
});
afterEach(async () => {
  ledger.close();
  await bench.stop();
});

const set = loadQuestionSet(QUESTION_SET);
const text = (n: number): string => `${TEXT}\ncommand_line: ping.exe -n ${n}`;
const post = (n: number): Promise<VendorOutcome> =>
  carrier.post(
    buildMessage({ set, class: "process", model: TEST_MODEL, text: text(n) }),
    new AbortController().signal,
  );

describe("triage_ac_024 (what carries the requests)", () => {
  test("triage_ac_024: the sender's requests go by the client it is given, and with none by its own", async () => {
    const asked: string[] = [];
    const sender = await startSender(bench.vendor, {
      client: {
        async post(body) {
          asked.push(JSON.parse(body).state);
          return { word: "unavailable", wait_seconds: 7 };
        },
      },
    });
    expect(await sender.rate()).toEqual({ word: "unavailable", wait_seconds: 7 });
    await sender.stop();
    expect(asked).toEqual([TEXT]);
    expect(bench.vendor.connections).toBe(0);
    const own = await startSender(bench.vendor);
    expect(await own.rate()).toMatchObject({ model: TEST_MODEL });
    await own.stop();
    expect(bench.vendor.connections).toBe(1);
  });

  test("triage_ac_024: a text that nobody has read stops all that would come after it", async () => {
    carrier.errand = { kind: "ordinary", results, read: new Set([text(1), text(3)]) };
    expect(await post(1)).toMatchObject({ status: 200 });
    expect(await post(2)).toMatchObject({ word: "unavailable" });
    expect(carrier.stopped).toContain("nobody has read it");
    expect(await post(3)).toMatchObject({ word: "unavailable" });
    expect(bench.vendor.texts).toEqual([text(1)]);
    expect(ledger.spent.requests).toBe(1);
  });

  test("triage_ac_024: with no errand nothing leaves", async () => {
    expect(await post(1)).toMatchObject({ word: "unavailable" });
    expect(bench.vendor.connections).toBe(0);
  });

  test("triage_ac_024: two acts with one text are asked once, and a recorded hour leaves no text among the results", async () => {
    carrier.errand = { kind: "ordinary", results };
    bench.vendor.fail({ kind: "slow_answer", ms: 100 });
    const [a, b] = await Promise.all([post(1), post(1)]);
    expect(a).toEqual(b);
    expect(bench.vendor.requests).toHaveLength(1);
    expect(results.texts()).toEqual([]);
    expect(results.answers("ordinary")).toHaveLength(1);
    expect(bench.everything()).not.toContain("ping.exe");
    carrier.errand = { kind: "attacks", results };
    await post(2);
    expect(results.texts()).toEqual([{ text: text(2) }]);
  });

  test("triage_ac_024: its own limit holds over every kind: at most eight at once", async () => {
    carrier.errand = { kind: "attacks", results };
    bench.vendor.fail({ kind: "slow_answer", ms: 200 });
    const all = await Promise.all(Array.from({ length: 12 }, (_, i) => post(i)));
    expect(all.filter((o) => "word" in o && o.word === "busy")).toHaveLength(4);
    expect(bench.vendor.mostAtOnce).toBe(8);
    expect(carrier.stopped).toBeNull();
  });

  test("triage_ac_024: with a limit of a minute, no more than that leave in it, and those that wait are in no line of the ledger", async () => {
    carrier = new Carrier(createVendorClient(settings), ledger, 3);
    carrier.errand = { kind: "attacks", results };
    const all = await Promise.all(Array.from({ length: 5 }, (_, i) => post(i)));
    const waiting = all.flatMap((o) => ("word" in o ? [o] : []));
    expect(waiting.map(({ word }) => word)).toEqual(["rate", "rate"]);
    for (const { wait_seconds } of waiting) {
      expect(wait_seconds).toBeGreaterThan(50);
      expect(wait_seconds).toBeLessThanOrEqual(60);
    }
    expect(bench.vendor.requests).toHaveLength(3);
    expect(ledger.spent.requests).toBe(3);
    expect(readFileSync(bench.ledger, "utf8").match(/"estimate"/g)).toHaveLength(3);
    expect(carrier.stopped).toBeNull();
  });

  test("triage_ac_024: twenty requests in a row with no answer that rates end the run, and an answer between them does not", async () => {
    carrier.errand = { kind: "attacks", results };
    bench.vendor.fail({ kind: "status", status: 422 }, 19);
    for (let i = 0; i < 20; i += 1) await post(i);
    expect(carrier.stopped).toBeNull();
    bench.vendor.fail({ kind: "not_json" });
    for (let i = 20; i < 39; i += 1) await post(i);
    expect(carrier.stopped).toBeNull();
    await post(39);
    expect(carrier.stopped).toContain("20 requests in a row");
    // Each was written down, though none was answered but one.
    expect(ledger.spent.requests).toBe(40);
  });

  test("triage_ac_024: what is asked again because it failed before ends nothing by failing again", async () => {
    carrier.errand = { kind: "attacks", results, again: true };
    bench.vendor.fail({ kind: "status", status: 422 });
    for (let i = 0; i < 25; i += 1) await post(i);
    expect(carrier.stopped).toBeNull();
    bench.vendor.fail({ kind: "status", status: 401 });
    await post(30);
    expect(carrier.stopped).toContain("the key");
  });

  test("triage_ac_024: an address that does not exist ends it at once", async () => {
    carrier.errand = { kind: "attacks", results };
    bench.vendor.fail({ kind: "redirect" });
    await post(1);
    expect(carrier.stopped).toContain("does not exist");
  });
});
