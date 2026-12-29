import type { EventRef } from "./ai";

// SPEC-041: the command line of a process's start, as the dashboard asks for it, reads it and words
// it. The api answers states and markers; the words are here, for every page alike. The role shows or
// hides the button; the api's check decides.

/** `line`; `unknown`, when the agent had no record of it; `empty`, when it was empty at the source or
 *  its 365 days have passed, which are not told apart. */
export type LineState = "line" | "unknown" | "empty";

/** An item of the api's answer (§Data contracts §2). */
export interface CommandLine extends EventRef {
  event_time: string;
  state: LineState;
  /** The text exactly as stored when `state` is `line`, else null. */
  command_line: string | null;
  /** Something was hidden in it. */
  redacted: boolean;
  /** Its end may be missing. */
  possibly_truncated: boolean;
}

/** The lines of an alert or of an incident; `more` when there were others. */
export interface CommandLines {
  items: CommandLine[];
  more: boolean;
}

/** The command line is an analyst's and an admin's (§Operational §1). */
export function canReadLines(role: string): boolean {
  return role === "admin" || role === "analyst";
}

/** Whether an alert can have a line, by the class of its rule: a process's, or not known. */
export function mayHaveLines(rule: { class_uid: number } | null): boolean {
  return rule === null || rule.class_uid === 1007;
}

/** Where the browser asks for one event's line: its agent and its time besides its id, since an
 *  enrolled agent can send another's id. They name no person (§Operational §6). */
export function eventLinePath(e: EventRef & { event_time: string }): string {
  const query = new URLSearchParams({ agent_id: e.agent_id, event_time: e.event_time });
  return `/api/events/${e.event_id}/command-line?${query.toString()}`;
}

const STATES: readonly string[] = ["line", "unknown", "empty"] satisfies LineState[];

/** An answer's body as a line, or null when it is not one. */
export function asLine(body: unknown): CommandLine | null {
  if (typeof body !== "object" || body === null) return null;
  const l = body as Partial<Record<keyof CommandLine, unknown>>;
  const ok =
    typeof l.agent_id === "string" &&
    typeof l.event_id === "string" &&
    STATES.includes(l.state as string) &&
    (l.state === "line") === (typeof l.command_line === "string") &&
    typeof l.redacted === "boolean" &&
    typeof l.possibly_truncated === "boolean";
  return ok ? (body as CommandLine) : null;
}

/** An answer's body as a list of lines, or null when it is not one. One item that is no line refuses
 *  them all: left out, its event would be said to have none. */
export function asLines(body: unknown): CommandLines | null {
  if (typeof body !== "object" || body === null) return null;
  const { items, more } = body as { items?: unknown; more?: unknown };
  if (!Array.isArray(items) || typeof more !== "boolean") return null;
  return items.every((i) => asLine(i) !== null) ? { items, more } : null;
}

/** A piece of a line, at its place: text as it is, or the code of one character. */
export interface LinePart {
  at: number;
  text: string;
  coded: boolean;
}

/** The characters shown as their code: Unicode's categories C and Z but the space, which are the
 *  control and bidirectional characters and the odd blanks; those that it says to ignore by default,
 *  invisible whatever their category; and the blank Braille pattern, a symbol that looks like a space. */
const CODED = /(?! )[\p{C}\p{Z}\p{Default_Ignorable_Code_Point}\u2800]/gu;

/** A line in pieces, each such character apart. */
export function lineParts(line: string): LinePart[] {
  const parts: LinePart[] = [];
  let at = 0;
  for (const { 0: found, index } of line.matchAll(CODED)) {
    if (index > at) parts.push({ at, text: line.slice(at, index), coded: false });
    const point = found.codePointAt(0) as number;
    const text = `U+${point.toString(16).toUpperCase().padStart(4, "0")}`;
    parts.push({ at: index, text, coded: true });
    at = index + found.length;
  }
  if (at < line.length) parts.push({ at, text: line.slice(at), coded: false });
  return parts;
}

/** What the page says of an event with no line to show. */
export const NO_LINE = "No command line, or no longer kept.";
export const NO_TEXT: Readonly<Record<Exclude<LineState, "line">, string>> = {
  unknown: "Not known: the agent had no record of it.",
  empty: "Empty when the program started, or its 365 days have passed.",
};

const REFUSALS: Readonly<Record<number, string>> = {
  0: "The dashboard did not answer: try again.",
  400: "The request was refused.",
  401: "Your session has ended: sign in again.",
  403: "The request was refused.",
  404: "The server no longer has it.",
  429: "You asked for command lines 60 times in a minute, the most a person may: wait a minute, then ask again.",
  503: "The command lines cannot be read now: try again later.",
};

/** What the page says of an answer that holds no line it can show. */
export function linesRefusal(status: number): string {
  return REFUSALS[status] ?? "The command lines could not be read.";
}
