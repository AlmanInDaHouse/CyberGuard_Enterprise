import type { RateWord } from "../link/index.js";

/**
 * The sender's log (SPEC-039 §Operational §3): for each text sent, the time, the function, the size
 * in characters and the outcome. The line is built here from those four and from nothing it is
 * handed whole, so that a text, the key or a vendor's words have no way into it.
 */
export interface SentLog {
  sent(text: { size: number; outcome: "answered" | RateWord }): void;
}

export function createSentLog(out: { write(line: string): unknown } = process.stdout): SentLog {
  return {
    sent: ({ size, outcome }) => {
      const line = { time: new Date().toISOString(), function: "triage", size, outcome };
      out.write(`${JSON.stringify(line)}\n`);
    },
  };
}
