import { readFileSync, readdirSync } from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "vitest";

// Debt #6 (docs/handoff-session-26.md): the api tests read the `cges_events` that
// ingest's own bootstrap creates (helpers/events-schema.ts), and keep no DDL of
// their own, so the table they read cannot drift from the one ingest writes.

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
// A definition or a rewrite: a CREATE TABLE, or an ALTER TABLE but the deletion of rows of
// cges_events, which a test may run on the rows it seeded (SPEC-010 Amendment 2026-12-15,
// drill_ac_005). No test updates a stored row, nor alters heartbeats.
const DDL =
  /\bCREATE\s+TABLE\b[^;`]*\b(?:cges_events|heartbeats)\b|\bALTER\s+TABLE\b[^;`]*\bheartbeats\b|\bALTER\s+TABLE\b[^;`]*\bcges_events\b(?!\s+DELETE\b)/i;

test("the guard tells a definition from the deletion of seeded rows", () => {
  expect(DDL.test("CREATE TABLE IF NOT EXISTS cges_events (x UInt8)")).toBe(true);
  expect(DDL.test("ALTER TABLE cges_events ADD COLUMN IF NOT EXISTS y UInt8")).toBe(true);
  expect(DDL.test("ALTER TABLE heartbeats MODIFY TTL t")).toBe(true);
  expect(DDL.test("ALTER TABLE cges_events DELETE WHERE event_id = {id:UUID}")).toBe(false);
  // Only the deletion drill_ac_005 runs is let through: no test rewrites a stored row.
  expect(DDL.test("ALTER TABLE cges_events UPDATE class_uid = 4001 WHERE 1")).toBe(true);
  expect(DDL.test("ALTER TABLE heartbeats UPDATE seq = 0 WHERE 1")).toBe(true);
  expect(DDL.test("ALTER TABLE heartbeats DELETE WHERE 1")).toBe(true);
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
