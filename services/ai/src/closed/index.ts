/**
 * The checker (SPEC-038 §Requirements F2): whether the exact text that would leave holds nothing but
 * what §Data contracts §1 to §3 allow. It imports the list and nothing of the filter.
 */
import { WORDS } from "../words/index.js";
import { has } from "./dictionary.js";
import { type Field, LANGUAGE } from "./language.js";
import { type Spent, tooManyDigits, whyLineNotClosed } from "./line.js";
import { placeholderAt } from "./placeholders.js";

export { LANGUAGE } from "./language.js";

const { fields: FIELDS, bounds: BOUNDS } = LANGUAGE;

/** `null` when a value is closed; otherwise why not. */
type Reader = (value: string, spent: Spent) => string | null;

const port: Reader = (v, spent) => {
  if (!/^(?:0|[1-9][0-9]{0,4})$/.test(v)) return "no port";
  if (v.length > BOUNDS.number)
    return has("number", v) ? null : "a port that the list does not hold";
  spent.digits += v.length;
  return spent.digits > BOUNDS.digits ? tooManyDigits : null;
};

/** The kinds of text that a field may hold, by their names in `LANGUAGE`. */
const READERS: Readonly<Record<string, Reader>> = {
  ":line": (v, spent) => whyLineNotClosed(v, [], spent),
  ":script": (v, spent) => whyLineNotClosed(v, ["powershell"], spent),
  ":port": port,
  ":code": (v) => (has("code", v) ? null : "no code of the list"),
  ":package": (v) => (WORDS.schema.auth.includes(v) ? null : "no package of the list"),
};

/** What a field holds is closed when one of the things it may hold reads it. */
function whyValueNotClosed(field: Field, value: string, spent: Spent): string | null {
  if (field.several) {
    const given = value.split(", ");
    return given.every(
      (v, k) => field.holds.includes(v) && (k === 0 || (given[k - 1] as string) < v),
    )
      ? null
      : "one that is none of its values, out of order or twice";
  }
  if (field.holds.includes(value) && !/^[<:]/.test(value)) return null;
  let why = "none of its values";
  for (const may of field.holds) {
    if (may.startsWith("<")) {
      if (value.startsWith(may) && placeholderAt(value, 0, spent.numbers) === value.length)
        return null;
      continue;
    }
    const said = READERS[may]?.(value, spent);
    if (said === null) return null;
    if (said !== undefined) why = said;
  }
  return why;
}

/** `null` when `text` is closed; otherwise why it is not, in words that quote nothing of it. */
export function whyNotClosed(text: unknown): string | null {
  if (typeof text !== "string" || text === "") return "no text";
  if (text.length > BOUNDS.text) return `more than ${BOUNDS.text} characters`;
  const lines = text.split("\n");
  const first = /^class: ([a-z]+)$/.exec(lines[0] as string)?.[1] ?? "";
  if (!Object.hasOwn(FIELDS, first)) return "the first line names no class";
  const fields = FIELDS[first as keyof typeof FIELDS];
  const spent: Spent = { digits: 0, letters: "", numbers: new Map() };
  let next = 0; // The first field that may still come.
  let decoded = 0;
  for (const [k, line] of lines.entries()) {
    const at = line.indexOf(": ");
    const name = at < 0 ? "" : line.slice(0, at);
    const found = fields.findIndex((f) => f.name === name);
    if (found < 0) return `line ${k + 1} has no field of its class`;
    const again = name === "decoded" && found === next - 1;
    if (found < next && !again) return `line ${k + 1} is a field out of its order, or twice`;
    if (name === "decoded") {
      decoded += 1;
      if (decoded > BOUNDS.decoded) return `more than ${BOUNDS.decoded} scripts`;
    }
    if (fields.slice(next, found).some((f) => f.always))
      return `before line ${k + 1}, a field that every text has is missing`;
    next = found + 1;
    const field = fields[found] as Field;
    const value = line.slice(at + 2);
    if (value === "") return `line ${k + 1} says nothing`;
    if (value.length > field.longest) return `line ${k + 1} is too long`;
    // The filter writes none, and how many there are would be a way to say something (R27).
    if (/^ | {2}| $/.test(value)) return `line ${k + 1} has a blank that separates nothing`;
    const why = whyValueNotClosed(field, value, spent);
    if (why !== null) return `line ${k + 1}: ${why}`;
  }
  if (fields.slice(next).some((f) => f.always)) return "a field that every text has is missing";
  return null;
}

export const isClosed = (text: unknown): boolean => whyNotClosed(text) === null;
