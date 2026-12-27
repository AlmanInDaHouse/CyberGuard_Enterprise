/**
 * What the tests of SPEC-038's list, filter and checker share. A test says its case's name and never its
 * line, on a failure too: so nothing here puts a text into a message, and a test compares through these.
 */
import { readFileSync } from "node:fs";
import {
  type AiEvent,
  type Facts,
  type MapEntry,
  type NotSentReason,
  filterEvent,
  readEvent,
} from "../../src/filter/index.js";

export const REPO = new URL("../../../../", import.meta.url);
export const ORG = "5b0f6a1e-0c6f-4b57-9d3e-2f6f2f1f9a10";
export const FACTS: Facts = { seen: "never", part_of_day: "working-hours" };

export const fixture = <T>(name: string): T =>
  JSON.parse(readFileSync(new URL(`./fixtures/${name}`, import.meta.url), "utf8")) as T;

export interface Vector {
  group: string;
  line: string;
  expected: string;
  redacted: boolean;
}

/** The first filter's vectors (SPEC-021), read where the agent's own tests read them. */
export const vectors = (): Vector[] =>
  JSON.parse(
    readFileSync(new URL("agent/cg-agent/tests/fixtures/redaction_vectors.json", REPO), "utf8"),
  ) as Vector[];

/** A process's start with nothing known of it but its line. */
export const launch = (line: string, over: Partial<AiEvent> = {}): AiEvent => ({
  class_uid: 1007,
  activity_id: 1,
  image_file_name: "",
  process_name: "",
  computer: "SRVX01",
  process_command_line: line,
  ...over,
});

/** The same as an agent sends it: a shell started from the desktop by a user of the domain. */
export const shell = (line: string, over: Partial<AiEvent> = {}): AiEvent => ({
  class_uid: 1007,
  activity_id: 1,
  image_file_name: "C:\\Windows\\System32\\cmd.exe",
  process_name: "cmd.exe",
  parent_image: "C:\\Windows\\explorer.exe",
  computer: "WS-01",
  process_user_uid: "S-1-5-21-1-2-3-1001",
  process_command_line: line,
  ...over,
});

export const connection = (over: Partial<AiEvent> = {}): AiEvent => ({
  class_uid: 4001,
  activity_id: 1,
  computer: "WS-01",
  image_file_name: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
  process_name: "powershell.exe",
  net_direction: "outbound",
  net_protocol: "tcp",
  src_ip: "10.0.0.5",
  src_port: 51515,
  dst_ip: "203.0.113.9",
  dst_port: 443,
  ...over,
});

export const logon = (over: Partial<AiEvent> = {}): AiEvent => ({
  class_uid: 3002,
  activity_id: 1,
  computer: "WS-01",
  logon_type_id: 10,
  status_id: 2,
  status_code: "0xc000006d",
  status_detail: "0xc000006a",
  auth_protocol: "Negotiate",
  src_ip: "198.51.100.7",
  src_hostname: "QZLAP-7",
  user_name: "qzuser",
  user_uid: "S-1-5-21-1-2-3-1001",
  ...over,
});

/** An event that gave no text where the test needs one. */
export class NotSentHere extends Error {
  constructor(readonly reason: NotSentReason) {
    super(`not sent: ${reason}`);
  }
}

export function sent(event: AiEvent, facts: Facts = FACTS): { text: string; map: MapEntry[] } {
  const r = filterEvent(event, facts);
  if (!r.sent) throw new NotSentHere(r.reason);
  return { text: r.text, map: r.map };
}

export const textOf = (event: AiEvent, facts: Facts = FACTS): string => sent(event, facts).text;

export function actOf(event: AiEvent, org: string = ORG): string {
  const r = readEvent(org, event);
  if (!r.sent) throw new NotSentHere(r.reason);
  return r.act;
}

/** The values of one field of a text, or of several, one after another. */
export const field = (text: string, ...names: string[]): string =>
  text
    .split("\n")
    .filter((l) => names.includes(l.slice(0, l.indexOf(": "))))
    .map((l) => l.slice(l.indexOf(": ") + 2))
    .join("\n");

/** A command line as it leaves. */
export const line = (typed: string, over?: Partial<AiEvent>): string =>
  field(textOf(launch(typed, over)), "command_line");

export const PLACEHOLDER = /<[a-z][^<>]*>/g;
/** What of a line leaves as itself: the line and its scripts without the placeholders. */
export const clear = (typed: string, over?: Partial<AiEvent>): string =>
  field(textOf(launch(typed, over)), "command_line", "decoded").replace(PLACEHOLDER, " ");

/** Whether `word` stands in `text` as a word of its own, whatever its case. */
export const says = (text: string, word: string): boolean =>
  new RegExp(
    `(?<![A-Za-z0-9_])${word.replace(/[^A-Za-z0-9_]/g, (c) => `\\${c}`)}(?![A-Za-z0-9_])`,
    "i",
  ).test(text);

/** An error's name, and its words when they are a test's own: a product's could quote a line. */
export const told = (error: unknown): string =>
  error instanceof NotSentHere ? error.message : error instanceof Error ? error.name : "thrown";

/** The names of the cases that `holds` says no to, or that it cannot judge. */
export function wrong<T extends { name: string }>(
  cases: readonly T[],
  holds: (c: T) => boolean,
): string[] {
  const names: string[] = [];
  for (const c of cases) {
    try {
      if (!holds(c)) names.push(c.name);
    } catch (error) {
      names.push(`${c.name} (${told(error)})`);
    }
  }
  return names;
}

/** Fails with the case's name alone. */
export function same(name: string, got: unknown, wanted: unknown): void {
  if (got !== wanted) throw new Error(`${name}: not as written`);
}

/**
 * §3's numbering, read here and not asked of the checker: each kind runs from 1 with no gap in the order
 * of appearance, and a number that comes again says the same. `null`, or the kind that breaks it.
 */
export function misnumbered(text: string): string | null {
  const seen = new Map<string, string[]>();
  for (const m of text.matchAll(/<(user|host|drive|address|sid|name)-(\d+)([^<>]*)>/g)) {
    const [, kind = "", n = "", rest = ""] = m;
    const said = seen.get(kind) ?? [];
    seen.set(kind, said);
    const at = Number(n) - 1;
    if (at === said.length) said.push(rest);
    else if (said[at] !== rest) return kind;
  }
  return null;
}

/** A repeatable source of numbers (mulberry32). */
export function random(from: number): (n: number) => number {
  let seed = from | 0;
  return (n) => {
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return Math.floor((((t ^ (t >>> 14)) >>> 0) / 4294967296) * n);
  };
}
