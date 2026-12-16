import { readFileSync, readdirSync } from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "vitest";

// Debt #6 (docs/handoff-session-26.md): the api tests read the `cges_events` that
// ingest's own bootstrap creates (helpers/events-schema.ts), and keep no DDL of
// their own, so the table they read cannot drift from the one ingest writes.

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
// A definition: a CREATE TABLE, or an ALTER TABLE but a mutation of rows (DELETE or UPDATE),
// which a test may run on the rows it seeded (SPEC-010 Amendment 2026-12-15, drill_ac_005).
const DDL =
  /\bCREATE\s+TABLE\b[^;`]*\b(?:cges_events|heartbeats)\b|\bALTER\s+TABLE\b[^;`]*\b(?:cges_events|heartbeats)\b(?!\s+(?:DELETE|UPDATE)\b)/i;

test("the guard tells a definition from a mutation of rows", () => {
  expect(DDL.test("CREATE TABLE IF NOT EXISTS cges_events (x UInt8)")).toBe(true);
  expect(DDL.test("ALTER TABLE cges_events ADD COLUMN IF NOT EXISTS y UInt8")).toBe(true);
  expect(DDL.test("ALTER TABLE heartbeats MODIFY TTL t")).toBe(true);
  expect(DDL.test("ALTER TABLE cges_events DELETE WHERE event_id = {id:UUID}")).toBe(false);
});

function testFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) return testFiles(full);
    return entry.name.endsWith(".ts") ? [full] : [];
  });
}

test("no api test file defines ingest's ClickHouse tables", () => {
  // This file's own examples of the guard aside.
  const self = fileURLToPath(import.meta.url);
  const files = testFiles(TEST_DIR).filter((file) => path.resolve(file) !== path.resolve(self));
  expect(files.length).toBeGreaterThan(20);
  const defining = files
    .filter((file) => DDL.test(readFileSync(file, "utf8")))
    .map((file) => path.relative(TEST_DIR, file).replaceAll("\\", "/"));
  expect(defining).toEqual([]);
});
