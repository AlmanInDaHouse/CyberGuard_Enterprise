import dns from "node:dns";
import { afterAll, afterEach, beforeAll, describe, expect, test, vi } from "vitest";
import { QUESTION_SET } from "../../src/message/index.js";
import { STOP_MS } from "../../src/sender/server.js";
import { CONNECT_MS, TOTAL_MS } from "../../src/sender/vendor.js";
import { runProgram } from "../helpers/run-program.js";
import { TEST_KEY, TEST_MODEL, TEXT, type TestSender, startSender } from "../helpers/sender.js";
import { type Vendor, type VendorFailure, startVendor } from "../helpers/vendor.js";

// SPEC-039 triage_ac_011, the sender's part: each failure of §Operational §5 gives its word, with
// the seconds to wait when the vendor said them.

let vendor: Vendor;
let sender: TestSender;
beforeAll(async () => {
  vendor = await startVendor();
  sender = await startSender(vendor, { vendor: { connectMs: 400, totalMs: 1_000 } });
});
afterEach(() => vendor.heal());
afterAll(async () => {
  await sender.stop();
  await vendor.close();
});

const status = (code: number, retryAfter?: string): VendorFailure => ({
  kind: "status",
  status: code,
  ...(retryAfter === undefined ? {} : { retryAfter }),
});

describe("triage_ac_011 (each failure's word)", () => {
  test.each<[string, VendorFailure, string]>([
    ["no answer", { kind: "silent" }, "unavailable"],
    ["a connection that TLS never completes", { kind: "slow_connect" }, "unavailable"],
    ["an answer that stops half way", { kind: "half_answer" }, "unavailable"],
    ["an answer after its time", { kind: "slow_answer", ms: 1_500 }, "unavailable"],
    ["a connection cut", { kind: "reset" }, "unavailable"],
    ["a connection cut in the answer", { kind: "reset", during: "answer" }, "unavailable"],
    ...[408, 425, 429, 500, 502, 503, 504, 529].map((code): [string, VendorFailure, string] => [
      `status ${code}`,
      status(code),
      "unavailable",
    ]),
    ...[401, 402, 403].map((code): [string, VendorFailure, string] => [
      `status ${code}`,
      status(code),
      "key",
    ]),
    ["status 404", status(404), "not_found"],
    ["a redirect", { kind: "redirect" }, "not_found"],
    ...[400, 413, 422].map((code): [string, VendorFailure, string] => [
      `status ${code}`,
      status(code),
      "vendor_refused",
    ]),
    ["another refusal, status 405", status(405), "unavailable"],
    ["another refusal, status 410", status(410), "unavailable"],
    ["another success, status 201", status(201), "bad_answer"],
    ["a body that is not JSON", { kind: "not_json" }, "bad_answer"],
    ["a body over its bound", { kind: "too_large" }, "bad_answer"],
    ["an answer to a question not asked", { kind: "extra_answer" }, "bad_answer"],
    ["an answer that is missing", { kind: "missing_answer" }, "bad_answer"],
  ])("triage_ac_011: %s", async (_name, failure, word) => {
    const lines = sender.lines.length;
    const connections = vendor.connections;
    vendor.fail(failure);
    expect(await sender.rate()).toEqual({ word, wait_seconds: null });
    expect(vendor.connections, "it is not repeated").toBe(connections + 1);
    expect(sender.lines.slice(lines).map(({ time, ...rest }) => rest)).toEqual([
      { function: "triage", size: TEXT.length, outcome: word },
    ]);
    vendor.heal();
    expect(await sender.rate(), "and the next one is rated").toHaveProperty("answers");
  });

  test("triage_ac_011: nobody listens at the address", async () => {
    const gone = await startVendor();
    const own = await startSender(gone);
    await gone.close();
    expect(await own.rate()).toEqual({ word: "unavailable", wait_seconds: null });
    await own.stop();
  });

  test("triage_ac_011: an answer that comes late but in time is taken", async () => {
    vendor.fail({ kind: "slow_connect", ms: 150 }, 1);
    expect(await sender.rate()).toHaveProperty("answers");
    vendor.fail({ kind: "slow_answer", ms: 500 }, 1);
    expect(await sender.rate()).toHaveProperty("answers");
  });

  test("triage_ac_011: the answer's numbers, model and count reach the reader", async () => {
    vendor.answer(() => ({ takes_secrets: 0.87 }), { model: "clef-of-today" });
    expect(await sender.rate()).toMatchObject({
      model: "clef-of-today",
      answers: { takes_secrets: 0.87, runs_hidden_code: 0.1 },
      usage: { input_tokens: 700, output_tokens: 9 },
    });
    vendor.answer(() => ({}), { usage: null });
    expect(await sender.rate()).toMatchObject({ model: TEST_MODEL, usage: null });
  });
});

describe("triage_ac_011 (the seconds to wait)", () => {
  const inSeconds = (seconds: number) => new Date(Date.now() + seconds * 1000).toUTCString();

  test.each<[string, number, string, number | null]>([
    ["seconds", 429, "7", 7],
    ["none", 503, "0", 0],
    ["five minutes", 503, "300", 300],
    ["more than five minutes", 503, "86400", 300],
    ["a number past any clock", 429, "9".repeat(400), 300],
    ["a date that has passed", 429, "Sun, 06 Nov 1994 08:49:37 GMT", 0],
    ["a date far ahead", 503, "Fri, 31 Dec 2099 23:59:59 GMT", 300],
    ["words", 429, "soon", null],
    ["a negative number", 429, "-5", null],
    ["a fraction", 429, "1.5", null],
    ["a number that is a year", 429, "2030", 300],
    ["on a refused key", 401, "30", 30],
    ["on a refused text", 422, "30", 30],
  ])("triage_ac_011: Retry-After: %s", async (_name, code, retryAfter, wait) => {
    vendor.fail(status(code, retryAfter));
    expect(await sender.rate()).toMatchObject({ wait_seconds: wait });
  });

  test("triage_ac_011: Retry-After: a date ahead", async () => {
    vendor.fail(status(429, inSeconds(60)));
    const reply = await sender.rate();
    expect(reply).toMatchObject({ word: "unavailable" });
    const wait = "word" in reply ? reply.wait_seconds : null;
    expect(wait).toBeGreaterThanOrEqual(55);
    expect(wait).toBeLessThanOrEqual(61);
  });
});

describe("triage_ac_011 (its times)", () => {
  test("triage_ac_011: 5 seconds to connect and 20 in all", () => {
    expect({ CONNECT_MS, TOTAL_MS }).toEqual({ CONNECT_MS: 5_000, TOTAL_MS: 20_000 });
  });

  test("triage_ac_011: with nothing said, a text has 20 seconds in all", async () => {
    const own = await startVendor();
    const byDefault = await startSender(own);
    own.fail({ kind: "silent" });
    // The sender's own timers alone: the connection to the vendor is a real one.
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      let said: unknown = null;
      const asked = byDefault.rateInside().then((reply) => {
        said = reply;
      });
      const turn = () => new Promise((r) => setImmediate(r));
      for (let n = 0; own.requests.length === 0 && n < 100_000; n += 1) await turn();
      expect(own.requests).toHaveLength(1);
      vi.advanceTimersByTime(19_999);
      for (let n = 0; n < 100; n += 1) await turn();
      expect(said).toBeNull();
      vi.advanceTimersByTime(1);
      await asked;
      expect(said).toEqual({ word: "unavailable", wait_seconds: null });
    } finally {
      vi.useRealTimers();
    }
    await byDefault.stop();
    await own.close();
  });

  test("triage_ac_011: with nothing said, the connection has 5 seconds", async () => {
    const own = await startVendor();
    const byDefault = await startSender(own);
    own.fail({ kind: "slow_connect" });
    const begun = performance.now();
    expect(await byDefault.rate()).toEqual({ word: "unavailable", wait_seconds: null });
    const took = performance.now() - begun;
    expect(took).toBeGreaterThanOrEqual(4_900);
    expect(took).toBeLessThan(8_000);
    await byDefault.stop();
    await own.close();
  });

  test("triage_ac_011: a name that is never found counts as time to connect, and is asked once", async () => {
    const own = await startSender(vendor, {
      env: { CG_AI_TRIAGE_URL: "https://vendor.test/v1" },
      vendor: { connectMs: 300 },
    });
    // No name is looked up: what would do it never answers.
    const lookup = vi.spyOn(dns, "lookup").mockImplementation((() => {}) as never);
    try {
      const begun = performance.now();
      // From inside: a connection to the sender would ask for its address too.
      expect(await own.rateInside()).toEqual({ word: "unavailable", wait_seconds: null });
      expect(performance.now() - begun).toBeLessThan(2_000);
      expect(lookup.mock.calls.map(([name]) => name)).toEqual(["vendor.test"]);
    } finally {
      lookup.mockRestore();
    }
    await own.stop();
  });

  test("triage_ac_011: the time of the whole counts the answer's body, and the connection's only the connection", async () => {
    // Longer than `connectMs` and shorter than `totalMs`, then the other way round.
    vendor.fail({ kind: "slow_answer", ms: 700 }, 1);
    expect(await sender.rate()).toHaveProperty("answers");
    vendor.fail({ kind: "half_answer" }, 1);
    const begun = performance.now();
    expect(await sender.rate()).toEqual({ word: "unavailable", wait_seconds: null });
    expect(performance.now() - begun).toBeGreaterThanOrEqual(950);
  });
});

describe("triage_ac_011 (the sender stops)", () => {
  test("triage_ac_011: what is in flight has 7 seconds, and Docker ends a container at 10", () => {
    expect(STOP_MS).toBe(7_000);
  });

  test("triage_ac_011: a stop ends the text in flight, then the program, with 0", async () => {
    const own = await startVendor();
    own.fail({ kind: "slow_answer", ms: 1_000 });
    const program = runProgram("test/helpers/program.ts", {
      CG_AI_TRIAGE_URL: own.url,
      CG_AI_TRIAGE_MODEL: TEST_MODEL,
      CG_AI_TRIAGE_KEY: TEST_KEY,
      CG_AI_TRIAGE_CA_FILE: own.caFile,
      TEST_CA_DIR: own.caDir,
    });
    const url = await program.listening();
    const { address, data_version } = (await (await fetch(`${url}/config`)).json()) as {
      address: string;
      data_version: number;
    };
    const asked = fetch(`${url}/rate`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        set: QUESTION_SET,
        class: "process",
        address,
        model: TEST_MODEL,
        data_version,
        text: TEXT,
      }),
    }).then((res) => res.json());
    await expect.poll(() => own.requests.length, { timeout: 5_000 }).toBe(1);
    const begun = performance.now();
    program.stop();
    expect(await asked).toHaveProperty("answers");
    expect(await program.ended()).toBe(0);
    expect(performance.now() - begun).toBeLessThan(5_000);
    expect(program.err).toMatch(/SIGTERM received, stopping\n$/);
    await own.close();
  });

  test("triage_ac_011: a vendor that says nothing does not hold the stop past its time", async () => {
    const own = await startVendor();
    own.fail({ kind: "silent" });
    const stopping = await startSender(own, { stopMs: 500 });
    const asked = stopping.rate();
    await expect.poll(() => own.requests.length, { timeout: 5_000 }).toBe(1);
    const begun = performance.now();
    await stopping.stop();
    expect(performance.now() - begun).toBeLessThan(2_500);
    expect(await asked).toEqual({ word: "unavailable", wait_seconds: null });
    await own.close();
  });
});
