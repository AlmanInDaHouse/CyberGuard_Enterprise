/**
 * The first call (SPEC-039 Amendment 2026-12-29, point 8): one invented event of the daily check in one
 * request. It says whether the vendor answers in SPEC-038's form and, when it does not, what is other:
 * the names and the types of what came, and never a text of the vendor's.
 */
import type { EventClass } from "../src/filter/index.js";
import {
  MAX_ANSWER_BYTES,
  QUESTION_SET,
  buildMessage,
  loadQuestionSet,
  readAnswer,
} from "../src/message/index.js";
import { loadDailyEvents } from "../src/reader/daily.js";
import type { SenderSettings } from "../src/sender/config.js";
import { createVendorClient } from "../src/sender/vendor.js";
import { ANSWERED, FIRST_CALL, type Ledger } from "./ledger.js";
import { Refusal } from "./refusal.js";

const MOST_SAID = 2048;
const MOST_NAME = 64;
const MOST_DEEP = 6;

type Members = Record<string, unknown>;
const isObject = (value: unknown): value is Members =>
  value !== null && typeof value === "object" && !Array.isArray(value);

/** A member's name, which is the vendor's too: its printable signs, and not all of a long one. */
const nameOfMember = (name: string): string =>
  name.replace(/[^\x21-\x7e]/g, "?").slice(0, MOST_NAME);

function typeOf(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "string") return `string of ${value.length} characters`;
  if (typeof value === "number") return `number ${value}`;
  if (Array.isArray(value)) return `list of ${value.length}`;
  return typeof value;
}

/** The names and the types of an answer's members, a line each, at most 2 KB. */
export function shapeOf(value: unknown): string {
  const lines: string[] = [];
  const walk = (at: string, x: unknown, deep: number): void => {
    lines.push(`${at}: ${isObject(x) ? "object" : typeOf(x)}`);
    if (deep === MOST_DEEP) return;
    if (isObject(x))
      for (const [k, v] of Object.entries(x)) walk(`${at}.${nameOfMember(k)}`, v, deep + 1);
    // One member of a list says how the others are.
    else if (Array.isArray(x) && x.length > 0) walk(`${at}[0]`, x[0], deep + 1);
  };
  walk("answer", value, 0);
  const whole = lines.join("\n");
  return whole.length <= MOST_SAID ? whole : `${whole.slice(0, MOST_SAID - 4)}\n...`;
}

/** What of SPEC-038 §Data contracts §7 the answer does not hold, in the words of the contract. */
export function whatIsOther(body: Uint8Array, asked: readonly string[]): string[] {
  if (body.length > MAX_ANSWER_BYTES) return [`it is longer than ${MAX_ANSWER_BYTES} bytes`];
  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body));
  } catch {
    return ["it is not JSON"];
  }
  if (!isObject(value)) return ["it is not an object"];
  const out: string[] = [];
  const { model, answers, usage } = value;
  if (typeof model !== "string") out.push("`model` is not a string");
  else if (!/^[\x20-\x7e]{1,100}$/.test(model))
    out.push("`model` is no name of 1 to 100 characters");
  if (!isObject(answers)) out.push("`answers` is not an object");
  else {
    for (const id of asked) {
      const answer = Object.hasOwn(answers, id) ? answers[id] : undefined;
      if (answer === undefined) out.push(`\`answers\` lacks ${id}`);
      else if (!isObject(answer)) out.push(`the answer to ${id} is not an object`);
      else {
        if (answer.type !== "noul") out.push(`the \`type\` of ${id} is not "noul"`);
        const { noul } = answer;
        if (typeof noul !== "number" || !(noul >= 0 && noul <= 1))
          out.push(`the \`noul\` of ${id} is not a number from 0 to 1`);
      }
    }
    const more = Object.keys(answers).filter((id) => !asked.includes(id)).length;
    if (more > 0) out.push(`\`answers\` holds ${more} that were not asked`);
  }
  if (usage !== undefined && usage !== null) {
    const counts = isObject(usage) ? [usage.input_tokens, usage.output_tokens] : [];
    if (counts.length === 0 || !counts.every((n) => Number.isInteger(n) && (n as number) >= 0))
      out.push("`usage` has no `input_tokens` and `output_tokens` that are whole numbers");
  }
  return out;
}

/** Makes the call. Returns whether the answer has the form. */
export async function firstCall(
  settings: SenderSettings,
  ledger: Ledger,
  say: (line: string) => void,
): Promise<boolean> {
  const { address, model } = settings;
  let status: number | null = null;
  const vendor = createVendorClient({
    ...settings,
    said: (number) => {
      status = number;
    },
  });
  const set = loadQuestionSet(QUESTION_SET);
  const event = loadDailyEvents()[0] as { class: EventClass; text: string };
  const message = buildMessage({ set, class: event.class, model, text: event.text });
  const asked = set.classes[event.class].map((q) => q.id);
  const taken = ledger.take(FIRST_CALL, Buffer.byteLength(message), { address, model });
  if (taken === null) throw new Refusal("the next request would pass the ceiling");
  const from = performance.now();
  const outcome = await vendor.post(message, new AbortController().signal);
  const time = `${Math.round(performance.now() - from)} ms`;
  if ("word" in outcome) {
    taken.settle(outcome.word, null);
    const number = status === null ? "no status" : `status ${status}`;
    say(
      `no answer: ${number}, ${outcome.word}, in ${time} (${MEANS[outcome.word] ?? "see src/link"})`,
    );
    if (outcome.wait_seconds !== null) say(`it asks to wait ${outcome.wait_seconds} s`);
    return false;
  }
  const { body } = outcome;
  const answer = readAnswer(outcome.status, body, asked);
  say(`status ${outcome.status}, ${body.length} bytes, in ${time}`);
  if (answer === null) {
    taken.settle("bad_answer", null);
    say("the answer does not have the form of SPEC-038, Data contracts 7:");
    for (const line of whatIsOther(body, asked)) say(`- ${line}`);
    say("what came, by its names and types:");
    let value: unknown;
    try {
      value = JSON.parse(body.toString("utf8"));
    } catch {
      value = body.toString("utf8");
    }
    say(shapeOf(value));
    return false;
  }
  const { usage } = answer;
  taken.settle(ANSWERED, usage && { input: usage.input_tokens, output: usage.output_tokens });
  say("the answer has the form of SPEC-038, Data contracts 7");
  say(`the model, as it was asked: ${model}`);
  say(`the model, as it answered: ${answer.model}`);
  say(
    usage === null
      ? "it says no count of tokens: each will be an estimate"
      : `tokens: ${usage.input_tokens} in and ${usage.output_tokens} out, for ${message.length} characters`,
  );
  return true;
}

/** The groups of §Operational §5, for whoever reads the word. */
const MEANS: Partial<Record<string, string>> = {
  key: "status 401, 402 or 403: the key, its rights or the account's credit",
  not_found: "status 404 or a redirect: the address or the model's name",
  vendor_refused: "status 400, 413 or 422: the message's form or the model's name",
  bad_answer: "a success other than 200, or an answer of more than 64 KiB",
  unavailable:
    "no connection in 5 s, no answer in 20 s, a certificate not trusted, or another status, such as 429 or 5xx",
};
