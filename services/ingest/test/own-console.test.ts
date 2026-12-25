import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, onTestFinished, test } from "vitest";
import { startInOwnConsole } from "./helpers/own-console.js";

// The harness of silent_ac_018, seen without an agent: a program in a console of its own runs its own
// stop at a Ctrl+C, and the test run, which shares neither the console nor the event, goes on.

/** A program that ends with `code` when `on` says so. */
function program(source: string): string {
  const dir = mkdtempSync(join(tmpdir(), "cg own console "));
  onTestFinished(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, "program.cjs");
  writeFileSync(file, source);
  return file;
}

test.skipIf(process.platform !== "win32")(
  "a Ctrl+C reaches the program, which ends as it chooses",
  async () => {
    const file = program("process.on('SIGINT', () => process.exit(7)); setInterval(() => {}, 50);");
    const console = startInOwnConsole(process.execPath, [file]);
    const early = await Promise.race([
      console.exited,
      new Promise((r) => setTimeout(r, 4_000, "running")),
    ]);
    expect(early).toBe("running");
    console.ctrlC();
    expect(await console.exited).toBe(7);
  },
  60_000,
);

test.skipIf(process.platform !== "win32")(
  "a program that ends by itself is told by its own exit code",
  async () => {
    const console = startInOwnConsole(process.execPath, [program("process.exit(9);")]);
    expect(await console.exited).toBe(9);
  },
  60_000,
);
