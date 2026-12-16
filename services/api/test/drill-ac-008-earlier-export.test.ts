import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, expect, test } from "vitest";

// drill_ac_008 — SPEC-010 Amendment 2026-12-15, item 5 (ADR-0016 Amendment 2026-12-15, item
// 4): an earlier export verifies. The fixture is an export of an incident of process events,
// its rows without `class_uid`, written by the export route of the `main` this code's branch
// was cut from (f1015712aa309d0ba69cc5e81425914d7888640b) and committed unchanged, its key's
// fingerprint beside it. `verify-export` with that fingerprint exits 0 and prints the fixture's
// event count and chain head: it hashes each event's members as carried, adding none and
// dropping none. The same file with `class_uid` added to one event, or with one member removed
// from one event, exits 1. SPEC-030's v1det_ac_016 is gated on this test.

const PACKAGE_DIR = join(dirname(fileURLToPath(import.meta.url)), "..");
const FIXTURE = join(PACKAGE_DIR, "test/fixtures/export-before-2026-12-15.json");
const FINGERPRINT = readFileSync(
  join(PACKAGE_DIR, "test/fixtures/export-before-2026-12-15.fingerprint"),
  "utf8",
).trim();

let dir: string;

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "cg-drill-008-"));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function verify(file: string) {
  const r = spawnSync(
    process.execPath,
    ["--import", "tsx", "src/cli/verify-export.ts", "--fingerprint", FINGERPRINT, file],
    { cwd: PACKAGE_DIR, encoding: "utf8", timeout: 60_000 },
  );
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}

const fixture = () =>
  JSON.parse(readFileSync(FIXTURE, "utf8")) as {
    events: Record<string, unknown>[];
    chain_root: string;
  };

test("drill_ac_008: the fixture is an export of process events without class_uid", () => {
  const doc = fixture();
  expect(doc.events.length).toBe(3);
  for (const e of doc.events) {
    expect(Object.keys(e).sort()).toEqual(
      [
        "activity_id",
        "agent_id",
        "event_id",
        "event_time",
        "image_file_name",
        "process_name",
        "process_parent_pid",
        "process_pid",
        "process_uid",
      ].sort(),
    );
  }
  expect(FINGERPRINT).toMatch(/^sha256:[0-9a-f]{64}$/);
});

test("drill_ac_008: verify-export with the recorded fingerprint exits 0 with its count and chain head", () => {
  const r = verify(FIXTURE);
  expect(r.status, r.stderr).toBe(0);
  expect(r.stdout.trim()).toBe(`verified: 3 events, chain head ${fixture().chain_root}`);
});

test("drill_ac_008: with class_uid added to one event, exit 1 on the chain head", () => {
  const doc = fixture();
  doc.events[1] = { ...doc.events[1], class_uid: 1007 };
  const file = join(dir, "class-added.json");
  writeFileSync(file, JSON.stringify(doc));
  const r = verify(file);
  expect(r.status).toBe(1);
  expect(r.stdout.trim()).toBe("the events do not give the export's chain head");
});

test("drill_ac_008: with one member removed from one event, exit 1 on the chain head", () => {
  const doc = fixture();
  const { process_uid: _removed, ...rest } = doc.events[0] as Record<string, unknown>;
  doc.events[0] = rest;
  const file = join(dir, "member-removed.json");
  writeFileSync(file, JSON.stringify(doc));
  const r = verify(file);
  expect(r.status).toBe(1);
  expect(r.stdout.trim()).toBe("the events do not give the export's chain head");
});
