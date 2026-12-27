/**
 * The filter (SPEC-038): one event in; a text that can leave, or the reason why it cannot, out.
 */
import { whyNotClosed } from "../closed/index.js";
import { actKey } from "./act.js";
import { readFields } from "./event.js";
import { MAX_TEXT, NotSent, type NotSentReason } from "./not-sent.js";

/** The classes the filter takes, by CGES's number. */
export const EVENT_CLASSES = { 1007: "process", 4001: "network", 3002: "logon" } as const;
export type EventClass = (typeof EVENT_CLASSES)[keyof typeof EVENT_CLASSES];

export { NOT_SENT_REASONS, type NotSentReason } from "./not-sent.js";

export type Seen = "never" | "here" | "few" | "many";
export type PartOfDay = "working-hours" | "night" | "weekend";

/** What the server knows and the event does not say. */
export interface Facts {
  seen: Seen;
  part_of_day: PartOfDay;
}

/**
 * An event as the reader has it: the columns of the view `cyberguard_ai.cges_events` (SPEC-039
 * §Data contracts §3), with what the reader found beside them. A column that says nothing is `''`,
 * `null` or absent.
 */
export interface AiEvent {
  class_uid: number;
  activity_id: number;
  /** The computer's name, `agents.hostname`. */
  computer?: string | null;
  // A process's start. For a connection, `image_file_name` and `process_name` are its process's.
  process_name?: string | null;
  image_file_name?: string | null;
  /** The image of the parent, resolved as detection does. */
  parent_image?: string | null;
  process_command_line?: string | null;
  process_user_uid?: string | null;
  process_cmd_line_redacted?: boolean | null;
  process_cmd_line_possibly_truncated?: boolean | null;
  process_kernel_record_unavailable?: boolean | null;
  // A connection. A logon has `src_ip` alone.
  src_ip?: string | null;
  src_port?: number | null;
  dst_ip?: string | null;
  dst_port?: number | null;
  net_protocol?: string | null;
  net_direction?: string | null;
  // A logon.
  user_uid?: string | null;
  user_name?: string | null;
  user_domain?: string | null;
  logon_type_id?: number | null;
  status_id?: number | null;
  status_code?: string | null;
  status_detail?: string | null;
  auth_protocol?: string | null;
  src_hostname?: string | null;
}

/** One placeholder of a text, in order, with what it stands for (§Data contracts §4). It never leaves. */
export interface MapEntry {
  field: string;
  placeholder: string;
  original: string;
}

export type FilterResult =
  | { sent: true; text: string; map: MapEntry[] }
  | { sent: false; reason: NotSentReason };

/**
 * An event read once. `act` says which events are the same (§Data contracts §5) and is made of the
 * originals alone; it never leaves the schema `ai`. `write` gives the text with the two facts, which
 * the reader knows only once it has looked the act up. An event that gives no text whatever the
 * facts are is told apart here, before any act is looked up.
 */
export type ReadEvent =
  | { sent: true; act: string; write: (facts: Facts) => FilterResult }
  | { sent: false; reason: NotSentReason };

const SEEN: readonly string[] = ["never", "here", "few", "many"] satisfies Seen[];
const PART_OF_DAY: readonly string[] = ["working-hours", "night", "weekend"] satisfies PartOfDay[];
const ACTIVITY: Readonly<Record<EventClass, string>> = {
  process: "launch",
  network: "open",
  logon: "logon",
};
/** The activity of each class that is described: the first of CGES's, a launch, an open and a logon. */
const DESCRIBED = 1;

/** The reason of what the filter raised. Anything it did not mean to raise is a fault of its own. */
const reasonOf = (error: unknown): { sent: false; reason: NotSentReason } => ({
  sent: false,
  reason: error instanceof NotSent ? error.reason : "filter_failed",
});

export function readEvent(orgId: string, event: AiEvent): ReadEvent {
  try {
    const cls = (EVENT_CLASSES as Readonly<Record<number, EventClass | undefined>>)[
      event.class_uid
    ];
    if (cls === undefined) throw new Error("a class the filter does not take");
    // A process's end is the same act as its start and has no text: whoever reads passes it over.
    if (event.activity_id !== DESCRIBED)
      throw new Error("an activity the filter does not describe");
    const { values, body, map } = readFields(cls, event);
    const write = (facts: Facts): FilterResult => {
      if (!SEEN.includes(facts?.seen) || !PART_OF_DAY.includes(facts?.part_of_day))
        return { sent: false, reason: "filter_failed" };
      const text = `class: ${cls}\nactivity: ${ACTIVITY[cls]}\nseen: ${facts.seen}\npart_of_day: ${facts.part_of_day}${body === "" ? "" : `\n${body}`}`;
      if (text.length > MAX_TEXT) return { sent: false, reason: "too_long" };
      if (whyNotClosed(text) !== null) return { sent: false, reason: "not_closed" };
      return { sent: true, text, map: [...map] };
    };
    // With the shortest facts: an event that they do not let through leaves with none.
    const shortest = write({ seen: "few", part_of_day: "night" });
    if (!shortest.sent) return shortest;
    return { sent: true, act: actKey(orgId, cls, values), write };
  } catch (error) {
    return reasonOf(error);
  }
}

/** The text of an event with its facts: `readEvent` and its `write`, for who needs no act. */
export function filterEvent(event: AiEvent, facts: Facts): FilterResult {
  const read = readEvent("", event);
  return read.sent ? read.write(facts) : read;
}
