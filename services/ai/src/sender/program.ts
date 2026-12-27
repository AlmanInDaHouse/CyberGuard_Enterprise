import type { AddressInfo } from "node:net";
import { notPassedLine, readEvaluation } from "../evaluation/index.js";
import { RefusedVariable, readSettings } from "./config.js";
import { type SenderOptions, buildSender } from "./server.js";

/** The port on `ai-link` where the reader finds the sender. */
export const SENDER_PORT = 8080;

/** What a test gives: the image's program gives nothing. */
export interface ProgramOptions extends Omit<SenderOptions, "settings"> {
  caDir?: string;
  /** A record of the test's own (SPEC-039 §Operational §13). */
  evaluationFile?: string;
  host?: string;
  port?: number;
}

const say = (line: string): void => void process.stderr.write(`cg-ai-out: ${line}\n`);

/** This version's AI has not passed its evaluation: nothing that the operator writes changes it. */
class NotPassed extends Error {}

/**
 * The sender's program, `ai-out`: it reads its configuration, listens, and stops on a signal. A
 * refusal is one line and a code that is not 0, before anything listens or connects
 * (SPEC-039 §Data contracts §1).
 */
export async function runSender(options: ProgramOptions = {}): Promise<void> {
  const { caDir, evaluationFile, host = "0.0.0.0", port = SENDER_PORT, ...rest } = options;
  try {
    // First, so that the line is the same whatever the variables say (SPEC-039 §Operational §13).
    const evaluation = readEvaluation(evaluationFile);
    if (!evaluation.passed) throw new NotPassed(notPassedLine(evaluation));
    const settings = readSettings(process.env, caDir);
    const sender = buildSender({ settings, ...rest });

    // In its container the sender is PID 1, which a signal without a handler does not end.
    const stop = async (signal: string): Promise<void> => {
      say(`${signal} received, stopping`);
      try {
        await sender.stop();
        process.exit(0);
      } catch (e) {
        say(`the stop failed: ${nameOf(e)}`);
        process.exit(1);
      }
    };
    for (const signal of ["SIGINT", "SIGTERM"] as const) {
      process.once(signal, () => void stop(signal));
    }
    await sender.app.listen({ host, port });
    say(`listening on port ${(sender.app.server.address() as AddressInfo).port}`);
  } catch (e) {
    say(`fatal: ${e instanceof RefusedVariable || e instanceof NotPassed ? e.message : nameOf(e)}`);
    process.exitCode = 1;
  }
}

/** An error's name and code. Its message can quote what it failed on, so it is not written. */
function nameOf(e: unknown): string {
  if (!(e instanceof Error)) return "unknown error";
  const { code } = e as { code?: unknown };
  return typeof code === "string" ? `${e.name} ${code}` : e.name;
}
