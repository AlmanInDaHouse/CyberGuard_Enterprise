import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { runProgram } from "../helpers/run-program.js";

// The reader's program when it cannot begin, before it calls anybody.

const PROGRAM = join(import.meta.dirname, "..", "helpers", "reader-program.ts");
const ENV = {
  AI_PG_URL: "postgres://cg_ai:pass-word@127.0.0.1:1/cyberguard",
  AI_CH_URL: "http://127.0.0.1:1",
  AI_CH_PASSWORD: "pass-word",
  AI_SENDER_URL: "http://127.0.0.1:1",
};

describe("triage_ac_004 (the reader's configuration)", () => {
  it.each([
    [
      "AI_PG_URL",
      "pass-word",
      "invalid configuration: AI_PG_URL: must be a URL (postgres:, postgresql:)",
    ],
    [
      "AI_SENDER_URL",
      "https://pass-word",
      "invalid configuration: AI_SENDER_URL: must be a URL (http:)",
    ],
    // The client's own refusal, whose message quotes the address.
    ["AI_CH_URL", "http://127.0.0.1:1/?pass-word=1", "Error"],
  ])(
    "triage_ac_004 (the reader's program): a %s that is refused ends it with one line that does not quote it",
    async (name, value, line) => {
      const program = runProgram(PROGRAM, { ...ENV, [name]: value });
      expect(await program.ended()).toBe(1);
      expect(program.err).toBe(`cg-ai: fatal: ${line}\n`);
      expect(program.out).toBe("");
    },
  );
});
