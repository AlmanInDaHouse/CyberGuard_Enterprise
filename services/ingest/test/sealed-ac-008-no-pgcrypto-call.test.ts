import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "vitest";

// sealed_ac_008 — SPEC-028 §Operational §1: no file under services/ingest/src/ contains
// `pgp_sym_`, comments included: a plain search of the text.

const SRC = join(dirname(fileURLToPath(import.meta.url)), "..", "src");

function filesUnder(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) =>
    entry.isDirectory() ? filesUnder(join(dir, entry.name)) : [join(dir, entry.name)],
  );
}

test("sealed_ac_008: no file of ingest's source names pgp_sym_", () => {
  const files = filesUnder(SRC);
  expect(files.length).toBeGreaterThan(10);
  const naming = files.filter((f) => readFileSync(f, "utf8").includes("pgp_sym_"));
  expect(naming).toEqual([]);
});
