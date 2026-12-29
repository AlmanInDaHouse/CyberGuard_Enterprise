import { spawn } from "node:child_process";
import { copyFileSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { z } from "zod";

// SPEC-040 cmdrule_ac_013 — the probe of a rule over the command line in detect_ac_001's run: a
// copy of hostname.exe, whose arguments hold the words of one rule. The program ends at once
// whatever they say, so nothing the line names is done. The line lives in the fixture file alone,
// and no message of a test quotes it.

export const LINE_PROBE = z
  .object({
    description: z.string(),
    rule_id: z.string().regex(/^rule\./),
    program: z.string().regex(/^[a-z-]+\.exe$/),
    arguments: z.string().min(1),
  })
  .strict()
  .parse(
    JSON.parse(
      readFileSync(new URL("../fixtures/cmdrule-ac-013-probe.json", import.meta.url), "utf-8"),
    ),
  );

export interface LineProbeRun {
  pid: number | undefined;
  /** The end of the probe's own image: its name in the directory this run created. */
  imageEnd: string;
}

/** Start the probe and wait for its end; an error of its start rejects. */
export async function runLineProbe(): Promise<LineProbeRun> {
  const dir = mkdtempSync(join(tmpdir(), "cg-line-probe-"));
  const program = join(dir, LINE_PROBE.program);
  copyFileSync(`${process.env.SystemRoot ?? "C:\\Windows"}\\System32\\hostname.exe`, program);
  // Verbatim: the arguments reach the program's line as the file writes them.
  const probe = spawn(program, [LINE_PROBE.arguments], {
    stdio: "ignore",
    windowsVerbatimArguments: true,
  });
  await new Promise<void>((resolve, reject) => {
    probe.on("exit", () => resolve());
    probe.on("error", reject);
  });
  return { pid: probe.pid, imageEnd: `\\${basename(dir)}\\${LINE_PROBE.program}`.toLowerCase() };
}
