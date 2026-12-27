import dns from "node:dns";
import { isIP } from "node:net";
import { runSender } from "../../src/sender/program.js";
import { recordFile } from "./evaluation.js";

// The sender's program as index.ts runs it, for a test to start as a process of its own: with the
// directory of the test's authority, on a free port of the loopback. No name is looked up from
// here: a lookup is said and refused, so that no fault of the code can leave this computer.

const lookup = dns.lookup as (...all: unknown[]) => void;
dns.lookup = ((name: string, ...rest: unknown[]) => {
  // Node passes an address here too, and looks nothing up for it.
  if (isIP(name) !== 0) return lookup(name, ...rest);
  process.stderr.write("LOOKUP\n");
  const done = rest.at(-1) as (err: Error) => void;
  done(Object.assign(new Error("refused by the test"), { code: "ENOTFOUND", hostname: name }));
}) as unknown as typeof dns.lookup;

// Windows has no SIGTERM to send: the test says it by a message.
process.on("message", () => process.emit("SIGTERM"));
process.channel?.unref();
// It does not outlive the test that started it.
process.on("disconnect", () => process.exit(3));

// Without a file of the test's, a record that passes.
const passing = process.env.TEST_EVALUATION_FILE === undefined ? recordFile() : null;
await runSender({
  evaluationFile: passing?.file ?? process.env.TEST_EVALUATION_FILE,
  caDir: process.env.TEST_CA_DIR,
  host: "127.0.0.1",
  port: 0,
});
passing?.remove();
