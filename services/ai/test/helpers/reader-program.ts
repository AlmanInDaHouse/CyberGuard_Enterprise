import { readEvaluation } from "../../src/evaluation/index.js";
import { runReader } from "../../src/reader/program.js";

// The reader's program as index.ts runs it, for a test to start as a process of its own: with an
// evaluation's record of the test's, or as with no record at all when the test says so, whatever this
// tree has, and the health's answer on a free port of the loopback.

// Windows has no SIGTERM to send: the test says it by a message.
process.on("message", () => process.emit("SIGTERM"));
process.channel?.unref();

await runReader({
  evaluation: process.env.TEST_NOT_PASSED
    ? readEvaluation(new URL("no-record.json", import.meta.url))
    : { passed: true, record: {} },
  healthPort: 0,
  lookMs: 500,
  askMs: 100,
  againMs: 500,
});
