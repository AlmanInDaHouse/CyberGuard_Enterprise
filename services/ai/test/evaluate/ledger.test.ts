import { spawnSync } from "node:child_process";
import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { afterEach, beforeEach, describe, expect, test } from "vitest";
import { Carrier } from "../../evaluate/carrier.js";
import {
  Ledger,
  MOST_REQUESTS,
  MOST_TOKENS,
  estimateOf,
  readLedger,
} from "../../evaluate/ledger.js";
import { RunResults } from "../../evaluate/results.js";
import { QUESTION_SET, buildMessage, loadQuestionSet } from "../../src/message/index.js";
import type { VendorClient } from "../../src/sender/vendor.js";
import { TEXT } from "../helpers/sender.js";
import { Bench } from "./kit.js";

// triage_ac_024, the ceiling (SPEC-039 Amendment 2026-12-29, point 6), with no store.

let bench: Bench;
beforeEach(async () => {
  bench = await Bench.start();
});
afterEach(async () => {
  await bench.stop();
});

const open = (options = {}) => Ledger.open(bench.ledger, { create: true, ...options });
const lines = (): Record<string, unknown>[] =>
  readFileSync(bench.ledger, "utf8")
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => JSON.parse(line));

describe("triage_ac_024 (the ceiling)", () => {
  test("triage_ac_024: it is 15,000 requests and 30 million tokens, and no argument raises it", async () => {
    expect([MOST_REQUESTS, MOST_TOKENS]).toEqual([15_000, 30_000_000]);
    const least = { at: "2026-12-29T00:00:00.000Z", kind: "tune attacks", bytes: 3, estimate: 1 };
    const taken = (n: number): string => `${JSON.stringify({ n, ...least })}\n`;
    writeFileSync(
      bench.ledger,
      Array.from({ length: MOST_REQUESTS - 1 }, (_, i) => taken(i + 1)).join(""),
    );
    let ledger = open({ mostRequests: 20_000, mostTokens: 40_000_000 });
    expect(ledger.take("tune attacks", 3)).not.toBeNull();
    expect(ledger.take("tune attacks", 3)).toBeNull();
    ledger.close();

    rmSync(bench.ledger);
    ledger = open({ mostRequests: 20_000, mostTokens: 40_000_000 });
    // All the tokens but those of one more request of that size.
    const bytes = 3 * 10_000_000;
    for (let i = 0; i < 3; i += 1) expect(ledger.take("tune attacks", bytes)).not.toBeNull();
    expect(ledger.take("tune attacks", 1)).toBeNull();
    ledger.close();
    for (const more of [
      ["--most-requests", "15001"],
      ["--most-tokens", "30000001"],
    ]) {
      const said = await bench.say(["first-call", ...bench.recipient, ...more]);
      expect(said).toMatchObject({ code: 2 });
    }
    expect(bench.vendor.connections).toBe(0);
  });

  test("triage_ac_024: the request that would pass either is not taken, also once the ledger is opened again", () => {
    let ledger = open({ mostRequests: 2 });
    expect(ledger.take("tune attacks", 300)).not.toBeNull();
    expect(ledger.take("tune attacks", 300)).not.toBeNull();
    expect(ledger.take("tune attacks", 300)).toBeNull();
    ledger.close();
    ledger = open({ mostRequests: 2 });
    expect(ledger.take("exam ordinary", 300)).toBeNull();
    ledger.close();

    ledger = open({ mostTokens: 301 });
    expect(ledger.spent).toMatchObject({ requests: 2, tokens: 200 });
    // 300 bytes are 100 tokens, and one byte more is one too many.
    expect(ledger.take("tune attacks", 304)).toBeNull();
    expect(ledger.take("tune attacks", 303)).not.toBeNull();
    ledger.close();
  });

  test("triage_ac_024: a request is on the disk before it leaves, and the vendor's count takes the estimate's place", async () => {
    const ledger = open();
    const seen: Record<string, unknown>[][] = [];
    const client: VendorClient = {
      async post() {
        seen.push(lines());
        const answers = Object.fromEntries(
          loadQuestionSet(QUESTION_SET).classes.process.map((q) => [
            q.id,
            { type: "noul", noul: 0 },
          ]),
        );
        const usage = { input_tokens: 1234, output_tokens: 6 };
        const body = JSON.stringify({ model: "m", answers, usage });
        return { status: 200, body: Buffer.from(body) };
      },
    };
    const carrier = new Carrier(client, ledger);
    const to = { address: bench.vendor.url, model: "m" };
    const results = RunResults.open(bench.out, "tune", to, {});
    carrier.errand = { kind: "attacks", results };
    const set = loadQuestionSet(QUESTION_SET);
    const message = buildMessage({ set, class: "process", model: "m", text: TEXT });
    await carrier.post(message, new AbortController().signal);
    const bytes = Buffer.byteLength(message);
    expect(seen).toEqual([
      [
        {
          n: 1,
          at: expect.any(String),
          kind: "tune attacks",
          bytes,
          estimate: estimateOf(bytes),
        },
      ],
    ]);
    expect(lines()[1]).toEqual({
      n: 1,
      at: expect.any(String),
      outcome: "answered",
      input: 1234,
      output: 6,
    });
    expect(ledger.spent).toMatchObject({ requests: 1, tokens: 1240 });
    ledger.close();
    // Asked again, it does not leave: neither from the same tool nor from another.
    const again = Ledger.open(bench.ledger);
    const other = new Carrier(client, again);
    other.errand = { kind: "attacks", results: RunResults.open(bench.out, "tune", to, {}) };
    await other.post(message, new AbortController().signal);
    expect(seen).toHaveLength(1);
    expect(again.spent).toMatchObject({ requests: 1 });
    again.close();
  });

  test("triage_ac_024: half a last line is what a computer that stopped leaves, and any other line that cannot be read refuses the ledger", () => {
    const ledger = open();
    ledger.take("tune attacks", 300)?.settle("answered", { input: 40, output: 10 });
    ledger.take("tune attacks", 300);
    ledger.close();
    const good = readFileSync(bench.ledger, "utf8");
    writeFileSync(bench.ledger, `${good}{"n":3,"at":"20`);
    const again = open();
    // The second has no count of the vendor's, so its estimate stands.
    expect(again.spent).toMatchObject({ requests: 2, tokens: 150 });
    again.take("tune attacks", 300);
    again.close();
    expect(readLedger(readFileSync(bench.ledger, "utf8")).account.spent.requests).toBe(3);
    for (const bad of ["{}\n", "not a line\n", '{"n":1}\n']) {
      writeFileSync(bench.ledger, bad + good);
      expect(() => open()).toThrow(/cannot be read/);
    }
  });

  test("triage_ac_024: two runs do not count at once, and a lock whose process has ended is taken over", () => {
    const ledger = open();
    expect(() => open()).toThrow(/another run/);
    ledger.close();
    open().close();

    const lock = `${bench.ledger}.lock`;
    writeFileSync(lock, String(process.ppid));
    expect(() => open()).toThrow(/another run/);
    const { pid } = spawnSync(process.execPath, ["--version"]);
    writeFileSync(lock, String(pid));
    open().close();
    expect(existsSync(lock)).toBe(false);
    expect(existsSync(`${lock}.taking`)).toBe(false);
  });

  test("triage_ac_024: only the first call begins a ledger, and without its answer no run sends anything", async () => {
    bench.writeForms("tune", []);
    const none = await bench.run("tune", "attacks");
    expect(none).toMatchObject({ code: 1 });
    expect(none.out).toContain("no such ledger");
    bench.vendor.fail({ kind: "not_json" });
    expect(await bench.say(["first-call", ...bench.recipient])).toMatchObject({ code: 1 });
    const early = await bench.run("tune", "attacks");
    expect(early).toMatchObject({ code: 1 });
    expect(early.out).toContain("first call");
    expect(bench.vendor.requests).toHaveLength(1);
  });
});
