import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, test } from "vitest";
import { shapeOf, whatIsOther } from "../../evaluate/first-call.js";
import { SENDER_KEY_MAX, mayTakeRecorded } from "../../evaluate/recipient.js";
import { RefusedVariable, readSettings } from "../../src/sender/config.js";
import { TEST_KEY, TEST_MODEL } from "../helpers/sender.js";
import { VENDOR_WORDS } from "../helpers/vendor.js";
import { Bench, recordedPing, sayYes, writeRecording } from "./kit.js";

// triage_ac_024, whom the tool asks and with what key (SPEC-039 Amendment 2026-12-29, points 5, 8 and 10).

let bench: Bench;
beforeEach(async () => {
  bench = await Bench.start();
});
afterEach(async () => {
  await bench.stop();
});
const call = (more: string[] = []) => bench.say(["first-call", ...bench.recipient, ...more]);
const without = (name: string, value: string): string[] => {
  const args = [...bench.recipient];
  args[args.indexOf(name) + 1] = value;
  return args;
};

describe("triage_ac_024 (the first call)", () => {
  test("triage_ac_024: one invented event in one request, and what its answer says", async () => {
    bench.vendor.answer(() => ({}), { model: "clef-test-2" });
    const { code, out } = await call();
    expect(code).toBe(0);
    expect(bench.vendor.requests).toHaveLength(1);
    expect(bench.vendor.texts[0]).toContain("notepad.exe");
    expect(out).toContain("the ledger is new");
    expect(out).toContain("status 200");
    expect(out).toContain(`as it was asked: ${TEST_MODEL}`);
    expect(out).toContain("as it answered: clef-test-2");
    expect(out).toContain("700 in and 9 out");
    expect(out).toMatch(/in \d+ ms/);
    expect((await call()).out).not.toContain("the ledger is new");
    expect(bench.everything()).not.toContain(TEST_KEY);
  });

  test("triage_ac_024: another form is told by its names and types, and no text of the vendor's is said", async () => {
    bench.vendor.fail({ kind: "extra_answer" }, 1);
    const extra = await call();
    expect(extra.code).toBe(1);
    expect(extra.out).toContain("`answers` holds 1 that were not asked");
    expect(extra.out).toContain("answer.answers.not_asked.noul: number 0.5");
    bench.vendor.fail({ kind: "missing_answer" }, 1);
    expect((await call()).out).toContain("`answers` lacks runs_hidden_code");
    bench.vendor.fail({ kind: "not_json" }, 1);
    expect((await call()).out).toContain("it is not JSON");
    expect(bench.printed).not.toContain(VENDOR_WORDS);
  });

  test("triage_ac_024: a list in the place of the answers, other names and a long answer are described within 2 KB", () => {
    const asked = ["takes_secrets"];
    const other = {
      model: "m",
      results: [{ id: "takes_secrets", probability: 0.5, why: VENDOR_WORDS }],
      usage: { prompt_tokens: 3 },
    };
    expect(shapeOf(other).split("\n")).toEqual([
      "answer: object",
      "answer.model: string of 1 characters",
      "answer.results: list of 1",
      "answer.results[0]: object",
      "answer.results[0].id: string of 13 characters",
      "answer.results[0].probability: number 0.5",
      `answer.results[0].why: string of ${VENDOR_WORDS.length} characters`,
      "answer.usage: object",
      "answer.usage.prompt_tokens: number 3",
    ]);
    const said = (value: unknown) => whatIsOther(Buffer.from(JSON.stringify(value)), asked);
    expect(said(other)).toEqual([
      "`answers` is not an object",
      "`usage` has no `input_tokens` and `output_tokens` that are whole numbers",
    ]);
    expect(said({ model: "m", answers: { takes_secrets: { type: "bool", bool: true } } })).toEqual([
      'the `type` of takes_secrets is not "noul"',
      "the `noul` of takes_secrets is not a number from 0 to 1",
    ]);
    expect(said({ model: "m", answers: { takes_secrets: { type: "noul", noul: 1 } } })).toEqual([]);
    const long = Object.fromEntries(
      Array.from({ length: 500 }, (_, i) => [`${i} ${"x".repeat(99)}`, i]),
    );
    expect(shapeOf(long).length).toBeLessThanOrEqual(2048);
  });

  test("triage_ac_024: a status that is no answer is told by its number and by the sender's word", async () => {
    for (const [status, word] of [
      [401, "key"],
      [404, "not_found"],
      [422, "vendor_refused"],
      [429, "unavailable"],
      [503, "unavailable"],
    ] as const) {
      bench.vendor.fail({ kind: "status", status }, 1);
      const { code, out } = await call();
      expect(code).toBe(1);
      expect(out).toContain(`no answer: status ${status}, ${word}`);
      expect(out).not.toContain(VENDOR_WORDS);
    }
    bench.vendor.fail({ kind: "reset" }, 1);
    expect((await call()).out).toContain("no answer: no status, unavailable");
  });
});

describe("triage_ac_024 (the key and the recipient)", () => {
  test("triage_ac_024: a key longer than the sender takes is said plainly, and nothing is sent", async () => {
    // The bound is the sender's: this fails when it moves there and not here.
    const env = { CG_AI_TRIAGE_URL: "https://a.test/", CG_AI_TRIAGE_MODEL: "m" };
    const settings = (n: number) => readSettings({ ...env, CG_AI_TRIAGE_KEY: "k".repeat(n) });
    expect(settings(SENDER_KEY_MAX).key).toHaveLength(SENDER_KEY_MAX);
    expect(() => settings(SENDER_KEY_MAX + 1)).toThrow(RefusedVariable);

    const key = "k".repeat(SENDER_KEY_MAX + 1);
    writeFileSync(bench.keyFile, key);
    const { code, out } = await call();
    expect(code).toBe(1);
    expect(out).toContain("longer than the 512 characters that the sender takes");
    expect(out).not.toContain(key);
    expect(bench.vendor.connections).toBe(0);
  });

  test("triage_ac_024: the sender's refusals hold, Jev's among them, and name the argument and never its value", async () => {
    for (const [name, value] of [
      ["--address", "https://api.typesafe.ai/v1/decide"],
      ["--address", "http://plain.test/v1"],
      ["--model", "Jev-2"],
      ["--ca-file", join(bench.dir, "none.pem")],
    ] as const) {
      const said = await bench.say(["first-call", ...without(name, value)]);
      expect(said.code).toBe(1);
      expect(said.out).toContain(name);
      expect(said.out).not.toContain(value);
    }
    writeFileSync(bench.keyFile, "a key in two");
    expect(await call()).toMatchObject({ code: 1 });
    expect(bench.printed).not.toContain("a key in two");
    expect(bench.vendor.connections).toBe(0);
  });

  test("triage_ac_024: a key's file, a folder of results or a ledger inside a repository is refused", async () => {
    const here = mkdtempSync(fileURLToPath(new URL("./in-the-repository-", import.meta.url)));
    try {
      writeFileSync(join(here, "key.txt"), TEST_KEY);
      const said = await bench.say(["first-call", ...without("--key-file", join(here, "key.txt"))]);
      expect(said).toMatchObject({ code: 1 });
      expect(said.out).toContain("inside a repository");
      expect(bench.vendor.connections).toBe(0);
      await bench.firstCall();
      bench.writeForms("tune", []);
      const args = ["run", "--part", "tune", "--of", "attacks", "--events", bench.events];
      const ran = await bench.say([...args, "--out", join(here, "out"), ...bench.recipient]);
      expect(ran).toMatchObject({ code: 1 });
      expect(ran.out).toContain("inside a repository");
      const connections = bench.vendor.connections;
      const ledger = await bench.say(["first-call", ...without("--ledger", join(here, "l.jsonl"))]);
      expect(ledger).toMatchObject({ code: 1 });
      expect(ledger.out).toContain("the ledger is inside a repository");
      expect(existsSync(join(here, "l.jsonl"))).toBe(false);
      expect(bench.vendor.connections).toBe(connections);
    } finally {
      rmSync(here, { recursive: true, force: true });
    }
  });

  test("triage_ac_024: a recorded hour goes to OVHcloud's hosted models, to TensorX and to nobody else, and to this computer only when a test says so", async () => {
    const ovh = "endpoints.kepler.ai.cloud.ovh.net";
    expect(mayTakeRecorded(`https://clef-flash.${ovh}/v1`)).toBe(true);
    expect(mayTakeRecorded("https://api.tensorx.ai/v1/decisions")).toBe(true);
    expect(mayTakeRecorded(bench.vendor.url)).toBe(false);
    expect(mayTakeRecorded(bench.vendor.url, ["127.0.0.1"])).toBe(true);
    for (const address of [
      `https://${ovh}/`,
      `https://clef.${ovh}.example.org/`,
      `https://clef${ovh}/`,
      "https://tensorx.ai/v1/decisions",
      "https://eu.api.tensorx.ai/v1/decisions",
      "https://not-api.tensorx.ai/v1/decisions",
      "https://api.tensorx.ai.example.org/v1/decisions",
      "https://another-vendor.example.org/v1",
      "https://localhost/v1",
      "https://[::1]:8/v1",
      "https://127.0.0.1.example.org/",
    ])
      expect(mayTakeRecorded(address, ["127.0.0.1"]), address).toBe(false);

    await bench.firstCall();
    const hour = writeRecording(join(bench.dir, "hour"), [recordedPing(1, 1000, 500, 11)], [], []);
    writeFileSync(join(hour, "would-leave.json"), '{"texts":[]}');
    sayYes(hour);
    const args = ["run", "--part", "tune", "--of", "ordinary", "--out", bench.out];
    const said = await bench.say([
      ...args,
      ...without("--address", "https://another-vendor.example.org/v1"),
      ...["--recording", hour],
    ]);
    expect(said).toMatchObject({ code: 1 });
    expect(said.out).toContain("OVHcloud");
    expect(said.out).toContain("TensorX");
    expect(said.out).not.toContain(hour);
    // As the program is run, the vendor of the tests is nobody either.
    const program = await bench.say(
      ["run", "--part", "tune", "--of", "ordinary", "--out", bench.out, ...bench.recipient].concat(
        ...["--recording", hour],
      ),
      { recordedHosts: undefined },
    );
    expect(program).toMatchObject({ code: 1 });
    expect(program.out).toContain("OVHcloud");
    expect(bench.vendor.requests).toEqual([]);
  });

  test("triage_ac_024: nothing goes to TensorX without the filter, whose terms forbid code that does harm", async () => {
    bench.writeForms("tune", []);
    const args = ["run", "--part", "tune", "--of", "attacks,unfiltered", "--out", bench.out];
    const said = await bench.say([
      ...[...args, "--events", bench.events],
      ...without("--address", "https://api.tensorx.ai/v1/decisions"),
    ]);
    expect(said).toMatchObject({ code: 1 });
    expect(said.out).toContain("nothing goes to TensorX without the filter");
    expect(existsSync(bench.out)).toBe(false);
  });
});
