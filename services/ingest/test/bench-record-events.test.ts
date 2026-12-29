import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, expect, inject, test } from "vitest";
import {
  RECORDED_COLUMNS,
  RECORD_FILES,
  recordEvents,
  runningProcesses,
  writeSurroundings,
} from "../bench/measure/events-record.js";
import { enrollTestAgent, insertCgesRows } from "./helpers/db.js";

// What the elevated recording for the triage's evaluation keeps (SPEC-039 Amendment 2026-12-29;
// bench/measure/record-events.test.ts), over stored events. The capture before it needs the real
// agent, elevated.

const dir = mkdtempSync(join(tmpdir(), "cg-record-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

test("record_events: keeps the agent's own rows, in the order they happened, with the reader's columns", async () => {
  const config = inject("ingestConfig");
  const org = `org-record-${globalThis.crypto.randomUUID().slice(0, 8)}`;
  const [agent, other] = [globalThis.crypto.randomUUID(), globalThis.crypto.randomUUID()];
  await enrollTestAgent(config, agent, org);
  await enrollTestAgent(config, other, org);
  const start = (of: string, minute: number, line: string) => ({
    agent_id: of,
    org_id: org,
    event_id: globalThis.crypto.randomUUID(),
    class_uid: 1007,
    activity_id: 1,
    process_pid: 7100 + minute,
    process_uid: `${of}:${7100 + minute}:1`,
    process_name: "notes.exe",
    image_file_name: "C:\\Program Files\\Notes\\notes.exe",
    process_parent_pid: 42,
    process_command_line: line,
    process_kernel_record_unavailable: false,
    time: `2026-12-01 09:0${minute}:00.123456789`,
  });
  const second = start(agent, 2, 'notes.exe "a file with a tab\tand a quote.txt"');
  await insertCgesRows(config, [
    second,
    start(agent, 1, "notes.exe --first"),
    start(other, 1, "of another computer"),
    { ...second },
  ]);

  expect(await recordEvents(config, agent, dir)).toBe(2);
  const rows = readFileSync(join(dir, RECORD_FILES.events), "utf8")
    .trimEnd()
    .split("\n")
    .map((line) => JSON.parse(line) as Record<string, unknown>);
  expect(rows.map((r) => r.process_command_line)).toEqual([
    "notes.exe --first",
    second.process_command_line,
  ]);
  expect(rows[1]).toMatchObject({ time: second.time, process_parent_pid: 42, class_uid: 1007 });
  for (const row of rows) expect(Object.keys(row)).toEqual([...RECORDED_COLUMNS]);
  // A recording never takes the place of another.
  await expect(recordEvents(config, agent, dir)).rejects.toThrow(/EEXIST/);
});

test.skipIf(process.platform !== "win32")(
  "record_events: says which processes ran before it, and no line of theirs",
  () => {
    const running = runningProcesses();
    const mine = running.find((p) => p.pid === process.pid);
    expect(mine).toMatchObject({ parent: process.ppid, image: process.execPath });
    expect(Date.parse(mine?.started ?? "")).toBeLessThan(Date.now());
    expect(new Set(running.flatMap((p) => Object.keys(p)))).toEqual(
      new Set(["pid", "parent", "name", "image", "started"]),
    );
    writeSurroundings(dir, running, { recorder: [process.pid], minutes: 60 });
    expect(JSON.parse(readFileSync(join(dir, RECORD_FILES.facts), "utf8"))).toMatchObject({
      hostname: hostname(),
      recorder: [process.pid],
      minutes: 60,
    });
    expect(readdirSync(dir)).toContain(RECORD_FILES.processes);
  },
);
