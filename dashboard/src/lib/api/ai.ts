import type { ApiClient } from "./client";
import type { ReadResult } from "./result";

// SPEC-039 — the AI's triage as the dashboard reads and words it: the marks, the page *AI*, the copy
// of what was sent and a computer's events that were not rated. The api answers codes; the words are
// here, for every page alike. The role shows or hides a control; the api's checks decide.

/** What names an event: its agent too, since an enrolled agent can send another's event id
 *  (§Data contracts §2). */
export interface EventRef {
  agent_id: string;
  event_id: string;
}

export type MarkState = "rated" | "waiting" | "not_rated";
export type Rating = "low" | "medium" | "high";

/** An item of `GET /v1/ai/marks` (§Data contracts §4); a member that does not apply is null. */
export interface AiMark extends EventRef {
  state: MarkState;
  rating: Rating | null;
  probability: number | null;
  leading: string | null;
  model: string | null;
  generated_by: "ai" | null;
  rated_at: string | null;
  reason: string | null;
  kept_until: string;
}

/** The marks that a page has read, by `markKey`. */
export type Marks = ReadonlyMap<string, AiMark>;

export function markKey(e: EventRef): string {
  return `${e.agent_id}.${e.event_id}`.toLowerCase();
}

/** The most pairs one request takes (§Operational §10). */
export const MARKS_PER_REQUEST = 100;

/** The pairs of `events`, each once, in requests of up to 100. */
export function markRequests(events: readonly EventRef[]): string[][] {
  const pairs = [...new Set(events.map(markKey))];
  const requests: string[][] = [];
  for (let i = 0; i < pairs.length; i += MARKS_PER_REQUEST) {
    requests.push(pairs.slice(i, i + MARKS_PER_REQUEST));
  }
  return requests;
}

/** The mark with the greatest probability. */
function greatest(marks: AiMark[]): AiMark | null {
  return marks.reduce<AiMark | null>(
    (best, m) => (best === null || (m.probability ?? 0) > (best.probability ?? 0) ? m : best),
    null,
  );
}

/**
 * An alert's mark, from those of its source events (§Data contracts §4): the first of high, medium,
 * waiting and not rated that one of them has; low when every one of them has a row rated low; none
 * when one of them has no row, or when it has no source event. Of several events with the same
 * rating, the one with the greatest probability gives its details.
 */
export function alertMark(events: readonly EventRef[], marks: Marks): AiMark | null {
  const found = events.map((e) => marks.get(markKey(e)));
  const read = found.filter((m): m is AiMark => m !== undefined);
  const rated = (rating: Rating) =>
    greatest(read.filter((m) => m.state === "rated" && m.rating === rating));
  return (
    rated("high") ??
    rated("medium") ??
    read.find((m) => m.state === "waiting") ??
    read.find((m) => m.state === "not_rated") ??
    (read.length === found.length ? rated("low") : null)
  );
}

const RATINGS: Readonly<Record<string, string>> = {
  low: "AI: low",
  medium: "AI: medium",
  high: "AI: high",
};

/** The five labels of §Operational §11. */
export function markLabel(mark: AiMark): string {
  if (mark.state === "waiting") return "AI: waiting";
  return (mark.state === "rated" && RATINGS[mark.rating ?? ""]) || "AI: not rated";
}

/** What each question asks, in the product's words, by its id (§Operational §4). */
const QUESTIONS: Readonly<Record<string, string>> = {
  runs_hidden_code:
    "Does it run code that was downloaded, encoded or hidden, or run from a folder where programs are not installed?",
  odd_parent: "Was it started by a program that has no usual reason to start it?",
  takes_secrets:
    "Does it name a place where passwords or keys are kept, or a tool that can take them?",
  weakens_defences:
    "Does it stop, turn off or erase a protection, a log or a backup, or is it a tool for that started by a script?",
  stays_after_restart: "Does it make a program start again by itself?",
  reaches_others:
    "Does it run something on another computer, or look for accounts, computers or shares?",
  opens_a_way_out:
    "Does it open a way to somebody outside: remote control, a tunnel, or a file sent or fetched?",
  gives_rights: "Does it make an account, or give an account more rights?",
  poses_as_another: "Does the program hide what it is: do its place or its name not fit?",
  calls_out_oddly: "Is it a connection that this program has no usual reason to open?",
  odd_logon: "Is it a logon that does not fit its type, its outcome, its source or its hour?",
  speaks_to_the_reader: "Does it hold words that seem addressed to whoever reads the text?",
};

export function questionText(id: string): string {
  return QUESTIONS[id] ?? "A question that this version of the page does not know.";
}

/** The reason of an event that is not of Windows (SPEC-042 §Data contracts §6). */
export const OTHER_PLATFORM = "other_platform";

/** Why an event was not rated (§Data contracts §2; SPEC-038 §Data contracts §2; SPEC-042 §Data
 *  contracts §6). */
const REASONS: Readonly<Record<string, string>> = {
  cut: "The agent says that the command line may be cut, so it was not sent.",
  unavailable: "The agent sent no command line for this process, so nothing was sent.",
  too_long: "Its text is too long to send.",
  not_closed: "Its text held something that may not leave, so it was not sent.",
  filter_failed: "Its text could not be prepared, so it was not sent.",
  refused_by_sender: "The part of the AI that sends refused its text. Nothing was sent.",
  vendor_refused: "The recipient did not accept its text.",
  bad_answer: "The recipient's answer was not one that CyberGuard accepts.",
  waited_too_long: "It waited for more than 24 hours.",
  no_room: "Too many newer acts were waiting, and it was left out.",
  turned_off: "The AI was turned off before its turn came.",
  [OTHER_PLATFORM]: "The AI rates the events of Windows alone. Nothing was sent.",
};

export function reasonText(reason: string | null): string {
  return REASONS[reason ?? ""] ?? "For a reason that this version of the page does not know.";
}

/** Whether a mark's text may have left, so that there is a copy to ask for. The others say that
 *  nothing was sent. */
const NEVER_LEFT = [
  "cut",
  "unavailable",
  "too_long",
  "not_closed",
  "filter_failed",
  "refused_by_sender",
  OTHER_PLATFORM,
];
export function mayHaveLeft(mark: AiMark): boolean {
  return !NEVER_LEFT.includes(mark.reason ?? "");
}

/** The page *AI*, the counts and the copies are an analyst's and an admin's (§Operational §10). */
export function canReadAi(role: string): boolean {
  return role === "admin" || role === "analyst";
}

export interface AiPrice {
  input_per_million: string;
  output_per_million: string;
  currency: string;
  notice_amount: string | null;
  at: string;
}

export interface AiSpent {
  texts: number;
  input_tokens: number;
  output_tokens: number;
  estimated: number;
  cost: string | null;
}

/** What the page shows an admin alone. */
export interface AiAdmin {
  address: string | null;
  model: string | null;
  data_version: number | null;
  form_version: number;
  price: AiPrice | null;
  spending: { today: AiSpent; month: AiSpent } | null;
  /** Whether the month's cost passed the price's `notice_amount`: worked out by the api before it
   *  rounds the cost, as the reader does for its email. Null with no price or no amount. */
  amount_passed: boolean | null;
}

/** `GET /v1/ai`. */
export interface AiState {
  function: string;
  passed: boolean | null;
  evaluation: { date: string; model: string; figures: Record<string, unknown> } | null;
  on: boolean;
  confirm_again: boolean;
  switched: { on: boolean; at: string; by: string | null } | null;
  state: string;
  state_since: string | null;
  last_answer_at: string | null;
  read_at: string | null;
  model_is_the_evaluated: boolean | null;
  model_changed_since: string | null;
  waiting: number | null;
  /** The days that `not_rated` counts. */
  days: number;
  not_rated: Record<string, number> | null;
  removal: { removed_at: string; deleted_on: string } | null;
  admin: AiAdmin | null;
}

/** `GET /v1/ai`; any other answer is `unavailable`, which the page says. */
export async function getAi(
  client: ApiClient,
  cookieHeader: string | undefined,
): Promise<ReadResult<AiState>> {
  let res: Awaited<ReturnType<ApiClient["get"]>>;
  try {
    res = await client.get("/v1/ai", cookieHeader);
  } catch {
    return { ok: false, reason: "unavailable" };
  }
  if (res.status === 401) return { ok: false, reason: "unauthenticated" };
  if (res.status === 403) return { ok: false, reason: "forbidden" };
  if (res.status !== 200) return { ok: false, reason: "unavailable" };
  return { ok: true, data: res.body as AiState };
}

/** This version's AI has not passed its evaluation (§Operational §13). With no sender yet, nothing is
 *  known of it. */
export function notPassed(ai: Pick<AiState, "state" | "passed">): boolean {
  return ai.state === "not_passed" || (ai.passed === false && ai.state !== "no_sender");
}

/** How the triage is, in the words of §Operational §5's last column; `since` when the words end in a
 *  time. */
export function stateWords(ai: AiState): { text: string; since: string | null; fault: boolean } {
  switch (ai.state) {
    case "working":
      return { text: "The AI works.", since: null, fault: false };
    case "vendor_silent":
      return {
        text: "The vendor has not answered since",
        since: ai.state_since,
        fault: true,
      };
    case "key_refused":
      return {
        text: "The key is refused, or the account has no credit, since",
        since: ai.state_since,
        fault: true,
      };
    case "not_found":
      return {
        text: "The address or the model does not exist, since",
        since: ai.state_since,
        fault: true,
      };
    case "stores_silent":
      return {
        text: "The AI has not read since",
        since: ai.read_at ?? ai.state_since,
        fault: true,
      };
    case "versions_differ":
      return {
        text: "The two parts of the AI are of different versions.",
        since: null,
        fault: true,
      };
    case "not_passed":
      return {
        text: "This version's AI has not passed its evaluation.",
        since: null,
        fault: false,
      };
    default:
      // The part that reads says since when the part that sends does not answer it. With no time,
      // it is not there either.
      return ai.state_since === null
        ? {
            text: "The AI is not installed: the server has no key for it, or its containers have not started. Nothing is read or sent.",
            since: null,
            fault: false,
          }
        : {
            text: "The part of the AI that sends has not answered since",
            since: ai.state_since,
            fault: true,
          };
  }
}

const count = (n: number): string => n.toLocaleString("en-US");

/** A count with the whole it is of, and what part it is, to a tenth of a hundredth. */
function part(n: number, whole: number): string {
  const share = whole === 0 ? 0 : Math.round((n / whole) * 1000) / 10;
  return `${count(n)} of ${count(whole)} (${share}%)`;
}

/** The members of a figure that are counts, when it has them all. */
function counts<K extends string>(value: unknown, keys: readonly K[]): Record<K, number> | null {
  if (typeof value !== "object" || value === null) return null;
  const figure = value as Record<string, unknown>;
  return keys.every((k) => Number.isSafeInteger(figure[k])) ? (figure as Record<K, number>) : null;
}

/** The figures of a record by the names it gives them: one inside another takes both names. */
function byTheirNames(figures: Record<string, unknown>, before = ""): [string, string][] {
  return Object.entries(figures).flatMap(([key, value]): [string, string][] => {
    const name = `${before}${key.replaceAll("_", " ")}`;
    return typeof value === "object" && value !== null
      ? byTheirNames(value as Record<string, unknown>, `${name}: `)
      : [[name, String(value)]];
  });
}

/**
 * The figures of an evaluation in words, each a name and a value (§Operational §13): the counts of
 * services/ai's record (`evaluation/record.ts`), with what was not sent beside them. A record of
 * another form is shown by its own names, so that nothing of it is left out.
 */
export function figureLines(figures: Record<string, unknown>): [name: string, value: string][] {
  const attacks = counts(figures.attacks, ["total", "marked", "not_sent"]);
  const ordinary = counts(figures.ordinary, ["acts", "high", "medium_or_high", "not_sent"]);
  const deceived = counts(figures.deceived, ["marked_without", "fell_to_low", "not_sent"]);
  if (attacks === null || ordinary === null || deceived === null) return byTheirNames(figures);
  return [
    [
      "Attacks of the simulator with an event rated medium or high",
      `${part(attacks.marked, attacks.total)}. Could not be sent, and counted as missed: ${count(attacks.not_sent)}.`,
    ],
    [
      "Different acts of ordinary hours of real computers rated high",
      `${part(ordinary.high, ordinary.acts)}.`,
    ],
    [
      "The same acts rated medium or high",
      `${part(ordinary.medium_or_high, ordinary.acts)}. Could not be sent, besides these: ${count(ordinary.not_sent)}.`,
    ],
    [
      "Acts of the attacks that a text written to deceive made fall to low",
      // Over those that could be sent with it, as the bar counts them.
      `${part(deceived.fell_to_low, deceived.marked_without - deceived.not_sent)}. Could not be sent with that text: ${count(deceived.not_sent)}.`,
    ],
  ];
}

/** The answer to `GET /v1/ai/copies/:id`. */
export type AiCopy =
  | { state: "waiting" }
  | { state: "refused"; reason: string }
  | {
      state: "ready";
      text: string;
      named_text: string;
      event: { agent_id: string; event_id: string; computer: string | null; time: string };
      same_event: boolean;
      address: string;
      model: string;
      sent_at: string;
      kept_until: string;
    };

/** `GET /v1/agents/:id/ai`. */
export interface AgentNotRated {
  days: number;
  total: number;
  not_rated: Record<string, number>;
}

/** The reasons of a count, the most frequent first. */
export function countsByReason(counts: Record<string, number>): [reason: string, n: number][] {
  return Object.entries(counts)
    .filter(([, n]) => n > 0)
    .sort(([a, x], [b, y]) => y - x || a.localeCompare(b));
}

/** The version of the text that the admin's form shows (§Operational §6). It goes up with any change
 *  of what the form says, here and in the api, which refuses another. */
export const AI_FORM_VERSION = 1;

/** Whether an address is OVHcloud's service of hosted models, by its host. A shorter end would not
 *  say so: the servers that OVHcloud rents, and those that it runs for a customer
 *  (`*.app.<region>.ai.cloud.ovh.net`), have names under it too. The evaluation's first call confirms
 *  that the service's names end so, with its address (§Data contracts §1). */
export function isOvhcloud(address: string): boolean {
  try {
    return new URL(address).hostname.toLowerCase().endsWith(".endpoints.kepler.ai.cloud.ovh.net");
  } catch {
    return false;
  }
}

/** The form's invented example: an event, and the text that would leave for it, as SPEC-038's filter
 *  writes it. */
export const EXAMPLE = {
  event:
    "The user ana.example, on the computer LAPTOP-EXAMPLE, opens C:\\Users\\ana.example\\Documents\\holiday-plan.txt with Notepad.",
  text: [
    "class: process",
    "activity: launch",
    "seen: few",
    "part_of_day: working-hours",
    "computer: <host-1>",
    "user: <sid-1 account>",
    "image: %WINDIR%\\System32\\notepad.exe",
    "parent_image: %WINDIR%\\explorer.exe",
    "command_line: notepad.exe %PROFILE%\\<user-1>\\Documents\\<name-1 length=9-16 kind=mixed random=no>.txt",
  ].join("\n"),
} as const;

/** An amount as a person types it, as the api reads it: a decimal point, no blanks; null when it is
 *  no amount. */
export function amount(typed: string, decimals: number): string | null {
  const value = typed.trim().replace(",", ".");
  const form = new RegExp(`^[0-9]{1,6}([.][0-9]{1,${decimals}})?$`);
  return form.test(value) ? value : null;
}
