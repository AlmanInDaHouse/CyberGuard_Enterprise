/**
 * An hour of ordinary use, as `services/ingest/bench/measure/record-events.test.ts` keeps it, and what of
 * it is a client's kind of use (SPEC-039 Amendment 2026-12-29, point 5). It holds command lines: nothing
 * here prints any of it, and an error names the file and no value.
 */
import { randomUUID } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { basename } from "node:path/win32";
import { z } from "zod";
import { outsideRepositories } from "./places.js";
import { Refusal } from "./refusal.js";
import { digestOf } from "./results.js";
import type { Row } from "./rows.js";

/** The recorder's three files (`events-record.ts`). */
export const RECORD_FILES = {
  events: "events.jsonl",
  processes: "processes.json",
  facts: "facts.json",
} as const;
/** The tool's own, in the same folder. */
export const WOULD_LEAVE = { read: "would-leave.txt", compared: "would-leave.json" } as const;
const YES = "yes.txt";

const pid = z.number().int().min(0);
const TIME = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{9}$/;
/** The columns that are read here. The rest goes to the store as it is. */
const rowSchema = z.looseObject({
  event_id: z.guid(),
  class_uid: z.union([z.literal(1007), z.literal(4001), z.literal(3002)]),
  activity_id: pid,
  time: z.string().regex(TIME),
  process_pid: pid,
  process_uid: z.string(),
  process_name: z.string(),
  image_file_name: z.string(),
  process_parent_pid: pid.nullable(),
});
type RecordedRow = z.infer<typeof rowSchema>;

const processesSchema = z.array(
  z.strictObject({
    pid,
    parent: pid,
    name: z.string(),
    image: z.string().nullable(),
    started: z.string().nullable(),
  }),
);
const factsSchema = z.strictObject({
  hostname: z.string().min(1),
  time_zone: z.string().min(1),
  recorder: z.array(pid),
  minutes: pid,
});

export interface Recording {
  dir: string;
  /** The digest of each of the three files. */
  files: Record<keyof typeof RECORD_FILES, string>;
  rows: RecordedRow[];
  processes: z.infer<typeof processesSchema>;
  facts: z.infer<typeof factsSchema>;
}

/** `which` is how the tool names the folder: by its place among the arguments, and never by its path. */
export function readRecording(dir: string, which: string): Recording {
  outsideRepositories(dir, `the folder of ${which}`);
  const files = { events: "", processes: "", facts: "" };
  const read = <T>(what: keyof typeof RECORD_FILES, parse: (text: string) => T): T => {
    const name = RECORD_FILES[what];
    try {
      const text = readFileSync(join(dir, name), "utf8");
      files[what] = digestOf(text);
      return parse(text);
    } catch {
      throw new Refusal(`${name} of ${which} is missing or cannot be read`);
    }
  };
  const rows = read("events", (text) =>
    text
      .split("\n")
      .filter((line) => line !== "")
      .map((line) => rowSchema.parse(JSON.parse(line))),
  );
  if (rows.length === 0) throw new Refusal(`${RECORD_FILES.events} of ${which} holds no event`);
  const processes = read("processes", (text) => processesSchema.parse(JSON.parse(text)));
  const facts = read("facts", (text) => factsSchema.parse(JSON.parse(text)));
  return { dir, files, rows, processes, facts };
}

/** Why a process is nobody's ordinary use. */
type Reason = "recorder" | "agents";
/** The development's agent. Everything under it is left out with it. */
const AGENT = "claude.exe";

/** One life of a process number. */
interface Life {
  pid: number;
  parent: number | null;
  uid: string;
  name: string;
  image: string | null;
  /** In the form of a row's `time`, so that the two compare as text. */
  time: string;
  /** It ran when the recording began. */
  before: boolean;
}

/** An instant of the list of processes in the form of a row's `time`. */
function asTime(started: string): string {
  const [, day, clock, part = ""] =
    /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z$/.exec(started) ?? [];
  if (day === undefined) throw new Refusal("a process of the list says no time that can be read");
  return `${day} ${clock}.${part.padEnd(9, "0")}`;
}
const BEFORE_ALL = "0000-00-00 00:00:00.000000000";

const isStart = (row: RecordedRow): boolean => row.class_uid === 1007 && row.activity_id === 1;

export interface Ordinary {
  computer: string;
  timeZone: string;
  minutes: number;
  /** What goes to the store, on an agent of the hour's own. */
  agent: string;
  rows: Row[];
  /** The events that are asked: what ran before is no event of the hour. */
  asked: ReadonlySet<string>;
  /** Events left out, by whose they were. */
  leftOut: Record<Reason, number>;
}

/**
 * The hour without what the recorder and the development's agents started, each with all that comes of
 * it. A number of a process is used again, so a child is of the last start of its parent's number at or
 * before its own; and a connection of the start that its id names, or else of the last one before it.
 */
export function ordinaryOf(recording: Recording): Ordinary {
  const { rows, processes, facts } = recording;
  const lives: Life[] = processes.map((p) => ({
    pid: p.pid,
    parent: p.parent,
    uid: "",
    name: p.name,
    image: p.image,
    time: p.started === null ? BEFORE_ALL : asTime(p.started),
    before: true,
  }));
  const ofRow = new Map<RecordedRow, Life>();
  for (const row of rows.filter(isStart)) {
    const life: Life = {
      pid: row.process_pid,
      parent: row.process_parent_pid,
      uid: row.process_uid,
      name: row.process_name === "" ? basename(row.image_file_name) : row.process_name,
      image: row.image_file_name,
      time: row.time,
      before: false,
    };
    lives.push(life);
    ofRow.set(row, life);
  }
  lives.sort((a, b) => (a.time < b.time ? -1 : a.time > b.time ? 1 : 0));
  const byPid = new Map<number, Life[]>();
  for (const life of lives) {
    const same = byPid.get(life.pid);
    if (same === undefined) byPid.set(life.pid, [life]);
    else same.push(life);
  }
  const lastBefore = (number: number | null, time: string, not?: Life): Life | null =>
    number === null
      ? null
      : (byPid.get(number)?.findLast((life) => life !== not && life.time <= time) ?? null);

  const recorder = new Set(facts.recorder);
  const known = new Map<Life, Reason | null>();
  const whoseIs = (life: Life): Reason | null => {
    const said = known.get(life);
    if (said !== undefined) return said;
    // While its line is climbed: two that name each other end there.
    known.set(life, null);
    let reason: Reason | null = null;
    if (life.before && recorder.has(life.pid)) reason = "recorder";
    else if (life.name.toLowerCase() === AGENT) reason = "agents";
    else {
      const parent = lastBefore(life.parent, life.time, life);
      if (parent !== null) reason = whoseIs(parent);
    }
    known.set(life, reason);
    return reason;
  };
  const lifeOf = (row: RecordedRow): Life | null => {
    const own = ofRow.get(row);
    if (own !== undefined) return own;
    if (row.process_pid === 0) return null;
    const named =
      row.process_uid === ""
        ? undefined
        : byPid.get(row.process_pid)?.find((life) => life.uid === row.process_uid);
    return named ?? lastBefore(row.process_pid, row.time);
  };

  const agent = randomUUID();
  const leftOut: Record<Reason, number> = { recorder: 0, agents: 0 };
  const kept: Row[] = [];
  const asked = new Set<string>();
  /** What ran before and started something that stays: it gives its image and nothing else. */
  const parents = new Set<Life>();
  for (const row of rows) {
    const life = lifeOf(row);
    const reason = life === null ? null : whoseIs(life);
    if (reason !== null) {
      // An end is no event of a rating, and is not counted as one.
      if (row.activity_id === 1) leftOut[reason] += 1;
      continue;
    }
    kept.push({ ...row, agent_id: agent });
    if (row.activity_id === 1) asked.add(row.event_id);
    if (!isStart(row)) continue;
    const parent = lastBefore(row.process_parent_pid, row.time, life ?? undefined);
    if (parent?.before === true) parents.add(parent);
  }

  for (const { pid: number, name, image, time } of parents) {
    // One that says no time is not known to those it started: its number may have been another's then.
    if (image === null || time === BEFORE_ALL) continue;
    kept.push({
      agent_id: agent,
      event_id: randomUUID(),
      class_uid: 1007,
      activity_id: 1,
      time,
      process_pid: number,
      process_uid: "",
      process_name: name,
      image_file_name: image,
      // As a start whose record was not available: it is asked of nobody.
      process_kernel_record_unavailable: true,
    });
  }
  return {
    computer: facts.hostname,
    timeZone: facts.time_zone,
    minutes: facts.minutes,
    agent,
    rows: kept,
    asked,
    leftOut,
  };
}

/** What two events that were not sent have in common when they are the same act: all that they say of
 *  what was done, without the moment and the numbers that Windows gives anew each time. */
export function sameUnsent(row: Row): string {
  const {
    agent_id,
    event_id,
    time,
    process_pid,
    process_uid,
    process_parent_pid,
    src_port,
    ...rest
  } = row;
  return JSON.stringify(rest);
}

/** The texts that whoever used the computer has read, once they have said yes to that very file. */
export function readByItsOwner(recording: Recording, which: string): ReadonlySet<string> {
  const file = join(recording.dir, WOULD_LEAVE.compared);
  const yes = join(recording.dir, YES);
  if (!existsSync(file)) {
    throw new Refusal(`nobody has read what would leave of ${which}: \`texts\` writes it`);
  }
  if (!existsSync(yes)) throw new Refusal(`there is no yes to what would leave of ${which}`);
  const written = readFileSync(file, "utf8");
  // As `sha256sum` or PowerShell write it: the digest first.
  const said = /[0-9a-f]{64}/i.exec(readFileSync(yes, "utf8").slice(0, 200))?.[0]?.toLowerCase();
  if (said !== digestOf(written)) {
    throw new Refusal(
      `the yes of ${which} is to another file: what would leave must be read again`,
    );
  }
  const parsed = z.strictObject({ texts: z.array(z.string()) }).safeParse(JSON.parse(written));
  if (!parsed.success) throw new Refusal(`what would leave of ${which} cannot be read`);
  return new Set(parsed.data.texts);
}
