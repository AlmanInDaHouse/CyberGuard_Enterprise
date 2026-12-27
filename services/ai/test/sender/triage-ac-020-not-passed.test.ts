import { fileURLToPath } from "node:url";
import { afterAll, afterEach, beforeAll, describe, expect, test } from "vitest";
import { type RecordFile, passingRecord, recordFile } from "../helpers/evaluation.js";
import { type Program, runProgram } from "../helpers/run-program.js";
import { TEST_KEY, TEST_MODEL } from "../helpers/sender.js";
import { type Vendor, startVendor } from "../helpers/vendor.js";

const HELPER = fileURLToPath(new URL("../helpers/program.ts", import.meta.url));
const SENDER = fileURLToPath(new URL("../../src/sender/index.ts", import.meta.url));

let vendor: Vendor;
let program: Program | undefined;
let written: RecordFile | undefined;

beforeAll(async () => {
  vendor = await startVendor();
});
afterEach(() => {
  program?.child.kill("SIGKILL");
  written?.remove();
});
afterAll(() => vendor.close());

/** Every variable of §Data contracts §1, the triage's with values that pass. */
const everyVariable = () => ({
  CG_AI_TRIAGE_URL: vendor.url,
  CG_AI_TRIAGE_MODEL: TEST_MODEL,
  CG_AI_TRIAGE_KEY: TEST_KEY,
  CG_AI_TRIAGE_CA_FILE: vendor.caFile,
  CG_AI_INVESTIGATOR_URL: vendor.url,
  CG_AI_INVESTIGATOR_MODEL: TEST_MODEL,
  CG_AI_INVESTIGATOR_KEY: TEST_KEY,
});

const LINE = /^cg-ai-out: fatal: this version's AI has not passed its evaluation: [^\n]+\n$/;

async function endsWithItsLine(started: Program, why: string): Promise<void> {
  expect(await started.ended()).toBe(1);
  expect(started.err).toMatch(LINE);
  expect(started.err).toContain(why);
  expect(started.out).toBe("");
  expect(vendor.connections).toBe(0);
}

describe("triage_ac_020 (a version whose AI has not passed): the sender", () => {
  test("triage_ac_020: with no record it ends with its one line, and the vendor gets nothing", async () => {
    written = recordFile();
    written.remove();
    program = runProgram(HELPER, {
      ...everyVariable(),
      TEST_CA_DIR: vendor.caDir,
      TEST_EVALUATION_FILE: written.file,
    });
    await endsWithItsLine(program, "it has no record");
  });

  test.each([
    [
      "a figure that misses the bar",
      () => {
        const { figures } = passingRecord();
        return passingRecord({
          figures: { ...figures, attacks: { ...figures.attacks, marked: 8 } },
        });
      },
      "it misses the bar",
    ],
    [
      "another set's digest",
      () => passingRecord({ question_set_digest: "1".repeat(64) }),
      "question set",
    ],
    [
      "the digest of another filter, list, message or rating",
      () => passingRecord({ code_digest: "1".repeat(64) }),
      "filter, list, message or rating",
    ],
  ])(
    "triage_ac_020: with %s it ends with its one line, and the vendor gets nothing",
    async (_what, record, why) => {
      written = recordFile(record());
      program = runProgram(HELPER, {
        ...everyVariable(),
        TEST_CA_DIR: vendor.caDir,
        TEST_EVALUATION_FILE: written.file,
      });
      await endsWithItsLine(program, why);
    },
  );

  test("triage_ac_020: no variable names another record or skips the check", async () => {
    // The program as the image runs it, from the tree, which has no record, with a passing one
    // named in every way that comes to mind.
    written = recordFile();
    const named = Object.fromEntries(
      [
        "TEST_EVALUATION_FILE",
        "CG_AI_EVALUATION_FILE",
        "AI_EVALUATION_FILE",
        "EVALUATION_FILE",
      ].map((name) => [name, written?.file ?? ""]),
    );
    program = runProgram(SENDER, { ...everyVariable(), ...named, CG_AI_EVALUATION_PASSED: "true" });
    await endsWithItsLine(program, "it has no record");
  });

  test("triage_ac_020: with a passing record again it listens", async () => {
    written = recordFile();
    program = runProgram(HELPER, {
      ...everyVariable(),
      TEST_CA_DIR: vendor.caDir,
      TEST_EVALUATION_FILE: written.file,
    });
    await program.listening();
    program.stop();
    expect(await program.ended()).toBe(0);
  });
});
