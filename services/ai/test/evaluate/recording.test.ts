import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import { overHour } from "../../evaluate/over.js";
import {
  RECORD_FILES,
  ordinaryOf,
  readByItsOwner,
  readRecording,
  sameUnsent,
} from "../../evaluate/recording.js";
import {
  PRIVATE,
  type Running,
  recordedConnection,
  recordedEnd,
  recordedPing,
  recordedStart,
  running,
  sayYes,
  writeRecording,
} from "./kit.js";

// triage_ac_024, what of a recorded hour is a client's kind of use (SPEC-039 Amendment 2026-12-29, point
// 5), with no store.

let dir: string;
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "cg-recording-"));
});
afterAll(() => rmSync(dir, { recursive: true, force: true }));

type Row = Record<string, unknown>;
const EXPLORER = "C:\\Windows\\explorer.exe";
const CMD = "C:\\Windows\\System32\\cmd.exe";
const NODE = "C:\\Program Files\\nodejs\\node.exe";
const CLAUDE = "C:\\Programs\\Claude.exe";

const write = (rows: Row[], before: Running[], recorder: number[] = [], facts: Row = {}) =>
  writeRecording(join(dir, String(++n)), rows, before, recorder, facts);
const hour = (rows: Row[], before: Running[], recorder: number[] = []) =>
  ordinaryOf(readRecording(write(rows, before, recorder), "recording 1 of 1"));
/** The `n` of each ping that stays. */
const pings = (rows: Row[]): number[] =>
  rows.flatMap((r) => {
    const found = / -n (\d+)/.exec(String(r.process_command_line ?? ""))?.[1];
    return found === undefined ? [] : [Number(found)];
  });
const at = (minute: number): string =>
  `2026-12-28T10:${String(minute).padStart(2, "0")}:00.0000000Z`;

describe("triage_ac_024 (what is left out of an hour)", () => {
  test("triage_ac_024: its files have the names that the recorder gives them", async () => {
    const recorder = new URL("../../../ingest/bench/measure/events-record.ts", import.meta.url);
    const { RECORD_FILES: theirs } = (await import(recorder.href)) as {
      RECORD_FILES: object;
    };
    expect(RECORD_FILES).toEqual(theirs);
  });

  test("triage_ac_024: the recorder's and the agent's whole descent goes, with its connections and its ends, and is counted", () => {
    const child = recordedStart(2, 1000, 900, CMD, "cmd.exe");
    const { rows, asked, leftOut } = hour(
      [
        child,
        recordedPing(3, 1001, 1000, 1),
        recordedConnection(3, 1001, "1001-3", 443),
        recordedEnd(4, child),
        // By its name whatever its case, and whoever started it.
        recordedStart(5, 1100, 500, CLAUDE, "claude"),
        recordedStart(5, 1101, 1100, NODE, "node"),
        recordedPing(6, 1102, 1101, 2),
        // A connection of the agent that ran before, which has no id of a start.
        recordedConnection(7, 700, "", 443),
        recordedPing(8, 1200, 500, 3),
        recordedConnection(8, 1200, "1200-8", 443),
      ],
      [running(500, 4, EXPLORER), running(900, 500, NODE), running(700, 500, CLAUDE)],
      [900],
    );
    expect(pings(rows)).toEqual([3]);
    expect(asked.size).toBe(2);
    // An end is not counted: it is no event that would be asked.
    expect(leftOut).toEqual({ recorder: 3, agents: 4 });
  });

  test("triage_ac_024: a number that is used again is another process, before and after", () => {
    const rows = [
      // 900 was the recorder's child; the person's shell has the number from minute 5 on.
      recordedStart(1, 910, 900, CMD, "cmd.exe"),
      recordedPing(2, 1001, 910, 1),
      recordedStart(5, 910, 500, CMD, "cmd.exe"),
      recordedPing(6, 1002, 910, 2),
      // And the other way round.
      recordedStart(7, 920, 500, CMD, "cmd.exe"),
      recordedPing(8, 1003, 920, 3),
      recordedStart(9, 920, 900, CMD, "cmd.exe"),
      recordedPing(10, 1004, 920, 4),
      // A connection that arrives late says by its id which of the two it is of.
      recordedConnection(11, 920, "920-7", 443),
      recordedConnection(11, 920, "920-9", 444),
      recordedConnection(11, 910, "", 445),
    ];
    const before = [running(500, 4, EXPLORER), running(900, 500, NODE)];
    const made = hour(rows, before, [900]);
    expect(pings(made.rows)).toEqual([2, 3]);
    expect(made.rows.filter((r) => r.class_uid === 4001).map((r) => r.dst_port)).toEqual([
      443, 445,
    ]);
    // The recorder's own number, once somebody else has it, is nobody's of the recorder.
    const later = [recordedStart(3, 900, 500, CMD, "cmd.exe"), recordedPing(4, 1001, 900, 5)];
    expect(pings(hour(later, before, [900]).rows)).toEqual([5]);
  });

  test("triage_ac_024: a parent that ran before is a start with no record, at the time it really started, and is not asked", () => {
    const old = { ...running(500, 4, EXPLORER), started: "2026-12-28T09:59:58.1234567Z" };
    const { rows, asked } = hour(
      [recordedPing(1, 1000, 500, 1), recordedPing(2, 1001, 600, 2), recordedPing(3, 1002, 610, 3)],
      [
        old,
        // It says no time, so nobody knows whether it started before its supposed child.
        { ...running(600, 4, CMD), started: null },
        // It started after its supposed child: the number was somebody else's then.
        { ...running(610, 4, CMD), started: at(9) },
        running(620, 4, CMD),
        { ...running(4, 0, null, "System"), started: at(0) },
      ],
    );
    const made = rows.filter((r) => !asked.has(r.event_id));
    expect(made).toHaveLength(1);
    expect(made[0]).toMatchObject({
      image_file_name: EXPLORER,
      process_name: "explorer.exe",
      time: "2026-12-28 09:59:58.123456700",
      process_kernel_record_unavailable: true,
    });
    expect(asked.size).toBe(3);
  });

  test("triage_ac_024: two processes that name each other, and one that names itself, end the search", () => {
    const rows = [
      { ...recordedPing(1, 1000, 1001, 1) },
      { ...recordedPing(1, 1001, 1000, 2) },
      recordedPing(2, 1002, 1002, 3),
    ];
    expect(pings(hour(rows, [], [900]).rows)).toEqual([1, 2, 3]);
  });

  test("triage_ac_024: two events that were not sent are one act when they say the same, whatever their moment and their numbers", () => {
    const { rows } = hour(
      [recordedPing(1, 1000, 500, 1), recordedPing(2, 1001, 501, 1), recordedPing(3, 1002, 500, 2)],
      [],
    );
    const [a, b, c] = rows.map(sameUnsent);
    expect(a).toBe(b);
    expect(a).not.toBe(c);
  });
});

describe("triage_ac_024 (the folder of an hour)", () => {
  const said = (what: () => unknown): string => {
    try {
      what();
    } catch (e) {
      return (e as Error).message;
    }
    return "nothing";
  };

  test("triage_ac_024: what cannot be read is told by the file's name, and no value, path or name", () => {
    const folder = write([recordedPing(1, 1000, 500, 1)], []);
    const reason = (name: string, text: string): string => {
      writeFileSync(join(folder, name), text);
      return said(() => readRecording(folder, "recording 1 of 1"));
    };
    for (const [name, text] of [
      ["events.jsonl", `{"${PRIVATE.file}`],
      ["processes.json", `[{"name":"${PRIVATE.file}"}]`],
      ["facts.json", "{}"],
    ] as const) {
      const why = reason(name, text);
      expect(why).toMatch(/of recording 1 of 1 is missing or cannot be read$/);
      expect(why).not.toContain(PRIVATE.file);
      expect(why).not.toContain(folder);
    }
  });

  test("triage_ac_024: an hour with no event is refused", () => {
    const empty = write([], []);
    expect(said(() => readRecording(empty, "it"))).toBe("events.jsonl of it holds no event");
  });

  test("triage_ac_024: the yes is to one file, and a file that changes needs another", () => {
    const folder = write([recordedPing(1, 1000, 500, 1)], []);
    const recording = readRecording(folder, "it");
    const read = () => readByItsOwner(recording, "it");
    expect(said(read)).toContain("nobody has read");
    writeFileSync(join(folder, "would-leave.json"), '{"texts":["one","two"]}');
    expect(said(read)).toContain("there is no yes");
    sayYes(folder);
    expect([...read()]).toEqual(["one", "two"]);
    writeFileSync(join(folder, "would-leave.json"), '{"texts":["one","two","three"]}');
    expect(said(read)).toContain("to another file");
  });

  test("triage_ac_024: an hour is known by its events: the day of the first, the digest of all, and enough of them to know it with some less", () => {
    const rows = Array.from({ length: 200 }, (_, i) => recordedPing(i % 60, 1000 + i, 500, i));
    const seen = (r: Row[], facts: Row = {}) =>
      overHour(readRecording(write(r, [], [], facts), "it"));
    const all = seen(rows);
    expect(all.day).toBe("2026-12-28");
    expect(all.items).toHaveLength(32);
    // The day is the computer's own.
    expect(seen(rows, { time_zone: "Pacific/Kiritimati" }).day).toBe("2026-12-29");
    expect(seen(rows)).toEqual(all);
    const less = seen(rows.filter((_, i) => i % 5 !== 0));
    expect(less.files.events).not.toBe(all.files.events);
    expect(less.files.processes).toBe(all.files.processes);
    // Each of its three files is known by its own.
    expect(seen(rows, { minutes: 61 }).files).toEqual({
      ...all.files,
      facts: expect.not.stringMatching(all.files.facts),
    });
    expect(less.items.filter((x) => all.items.includes(x)).length).toBeGreaterThan(16);
    const other = seen(rows.map((r, i) => ({ ...r, event_id: recordedPing(1, i, 1, 1).event_id })));
    expect(other.items.filter((x) => all.items.includes(x))).toEqual([]);
  });
});
