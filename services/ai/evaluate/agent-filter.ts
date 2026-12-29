/**
 * The agent's own first filter (SPEC-021 §Data contracts §1), over lines that somebody else recorded: what
 * the agent would send of each. It is the agent's code and no copy of it, so it runs as a program, which
 * `agent/cg-agent/examples/render_lines.rs` makes of this tree's sources. Before any line is given to it, it is
 * tried over the vectors that the agent's own tests hold it to.
 */
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

export const VECTORS = fileURLToPath(
  new URL("../../../agent/cg-agent/tests/fixtures/redaction_vectors.json", import.meta.url),
);

export interface Rendered {
  text: string;
  /** Whether something was hidden, which the event says too. */
  redacted: boolean;
}
export type AgentFilter = (lines: readonly string[]) => Rendered[];

const hexOf = (text: string): string => Buffer.from(text, "utf8").toString("hex");

/** The filter that `program` is. An error says how many or what, and nothing of a line. */
export function agentFilter(program: string, args: readonly string[] = []): AgentFilter {
  const run: AgentFilter = (lines) => {
    if (lines.length === 0) return [];
    const input = lines.map((line) => `${hexOf(line)}\n`).join("");
    const options = { input, encoding: "utf8", maxBuffer: 1 << 28, windowsHide: true } as const;
    const { error, status, stdout } = spawnSync(program, args, options);
    if (error !== undefined) throw new Error("the agent's filter did not run");
    if (status !== 0) throw new Error(`the agent's filter ended with ${status}`);
    const answers = stdout.split("\n").slice(0, -1);
    if (answers.length !== lines.length)
      throw new Error(`the agent's filter answered ${answers.length} of ${lines.length} lines`);
    return answers.map((answer) => {
      const [, redacted, hex] = /^([01]) ((?:[0-9a-f]{2})*)\r?$/.exec(answer) ?? [];
      if (hex === undefined) throw new Error("an answer of the agent's filter has not its form");
      return { text: Buffer.from(hex, "hex").toString("utf8"), redacted: redacted === "1" };
    });
  };

  const vectors = JSON.parse(readFileSync(VECTORS, "utf8")) as {
    line: string;
    expected: string;
    redacted: boolean;
  }[];
  const tried = run(vectors.map((v) => v.line));
  const wrong = vectors.filter(
    (v, i) => tried[i]?.text !== v.expected || tried[i]?.redacted !== v.redacted,
  ).length;
  if (wrong > 0)
    throw new Error(`the agent's filter is wrong over ${wrong} of ${vectors.length} vectors`);
  return run;
}
