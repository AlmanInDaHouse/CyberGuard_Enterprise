/**
 * One event of the Security log as a collector writes its message in English, read by hand (SPEC-039
 * Amendment 2026-12-29, point 2): the moment, some `Name=value` lines, and the message with its sections
 * of `Label: value`. The text is anybody's. Only the three events that the agent would send of are read,
 * each by its own first line; a label twice is no event. What it gives has the names that the same event
 * has in its XML (`event-xml.ts`).
 */
import type { LoggedEvent } from "./event-xml.js";

/** Where a record begins: its moment on a line of its own, and then its log's name. */
const BEGINS =
  /^(\d{2})\/(\d{2})\/(\d{4}) (\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})? ([AP]M)\r?\nLogName=/m;

const SECURITY = "Microsoft-Windows-Security-Auditing";
const SOURCE = "Microsoft Windows security auditing.";
/** By the event's number: its message's first line, and where each value of its XML stands in it. */
const READ: Readonly<Record<string, { says: string; labels: Readonly<Record<string, string>> }>> = {
  "4688": {
    says: "A new process has been created.",
    labels: {
      SubjectUserName: "Creator Subject > Account Name",
      NewProcessName: "Process Information > New Process Name",
      ParentProcessName: "Process Information > Creator Process Name",
      CommandLine: "Process Information > Process Command Line",
    },
  },
  "4624": {
    says: "An account was successfully logged on.",
    labels: {
      TargetUserName: "New Logon > Account Name",
      TargetDomainName: "New Logon > Account Domain",
      LogonType: "Logon Information > Logon Type",
      IpAddress: "Network Information > Source Network Address",
      WorkstationName: "Network Information > Workstation Name",
      AuthenticationPackageName: "Detailed Authentication Information > Authentication Package",
    },
  },
  "4625": {
    says: "An account failed to log on.",
    labels: {
      TargetUserName: "Account For Which Logon Failed > Account Name",
      TargetDomainName: "Account For Which Logon Failed > Account Domain",
      LogonType: "Logon Type",
      Status: "Failure Information > Status",
      SubStatus: "Failure Information > Sub Status",
      IpAddress: "Network Information > Source Network Address",
      WorkstationName: "Network Information > Workstation Name",
      AuthenticationPackageName: "Detailed Authentication Information > Authentication Package",
    },
  },
};
/** The label whose value can go on over several lines, and the line that ends it. */
const COMMAND = "Process Information > Process Command Line";
const AFTER_COMMAND = "Token Elevation Type indicates";

const two = (n: number): string => String(n).padStart(2, "0");

/** Whether any record of a file is of this form. */
export function hasRecords(text: string): boolean {
  return BEGINS.test(text);
}

/** The records of a file, each from its moment to the next one's. What stands before the first goes first. */
export function recordsIn(text: string): { before: string; records: string[] } {
  const places = [...text.matchAll(new RegExp(BEGINS, "gm"))].map((m) => m.index);
  return {
    before: text.slice(0, places[0] ?? text.length),
    records: places.map((from, i) => text.slice(from, places[i + 1] ?? text.length)),
  };
}

/** The values of a message by its section and its label, or `null` when a label comes twice. */
function labelsOf(lines: readonly string[]): Map<string, string> | null {
  const values = new Map<string, string>();
  let section = "";
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] as string;
    // Blanks and tabs alone part a label from its value: any other sign is the value's.
    const found = /^([ \t]*)([A-Z][A-Za-z() -]{1,45}):[ \t]*([\s\S]*)$/.exec(line);
    if (found === null) continue;
    const [, indent = "", label = "", first = ""] = found;
    if (indent === "" && first === "") {
      section = label;
      continue;
    }
    const name = indent === "" ? label : `${section} > ${label}`;
    let value = first;
    if (name === COMMAND) {
      const more: string[] = [];
      while (i + 1 < lines.length && !(lines[i + 1] as string).startsWith(AFTER_COMMAND)) {
        i += 1;
        more.push(lines[i] as string);
      }
      value = [first, ...more].join("\n");
    }
    if (values.has(name)) return null;
    values.set(name, value.replace(/[ \t\n]+$/, ""));
  }
  return values;
}

export type Told =
  /** Another event, or another log's. */
  | "other"
  /** One of the three, and not of its form. */
  | "not understood"
  | LoggedEvent;

export function parseRecord(text: string): Told {
  const begins = BEGINS.exec(text);
  if (begins === null || begins.index !== 0) return "other";
  const at = text.search(/^Message=/m);
  const head = new Map(
    text
      .slice(0, at < 0 ? text.length : at)
      .split(/\r?\n/)
      .flatMap((line) => {
        const found = /^([A-Za-z]{1,30})=(.*)$/.exec(line);
        return found === null ? [] : [[found[1], found[2]] as [string, string]];
      }),
  );
  const code = head.get("EventCode") ?? "";
  const read = Object.hasOwn(READ, code) ? READ[code] : undefined;
  if (read === undefined || head.get("LogName") !== "Security" || head.get("SourceName") !== SOURCE)
    return "other";
  const [says = "", ...lines] = text.slice(at + "Message=".length).split(/\r?\n/);
  if (at < 0 || says.trim() !== read.says) return "not understood";
  const values = labelsOf(lines);
  if (values === null) return "not understood";

  const data = new Map<string, string>();
  for (const [name, label] of Object.entries(read.labels)) {
    // Windows 8 and before write a logon's type with no section.
    const value =
      values.get(label) ?? (name === "LogonType" ? values.get("Logon Type") : undefined);
    if (value !== undefined) data.set(name, value);
  }
  const [, month, day, year, hour, minute, second, half] = begins;
  const hours = (Number(hour) % 12) + (half === "PM" ? 12 : 0);
  const written = `${year}-${month}-${day}T${two(hours)}:${minute}:${second}Z`;
  return { provider: SECURITY, id: Number(code), written, data };
}
