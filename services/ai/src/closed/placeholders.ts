/** The placeholders of SPEC-038 §Data contracts §3, and their numbers. */
import { RESEMBLED, has } from "./dictionary.js";
import { LANGUAGE } from "./language.js";

/** The kinds of the list that a placeholder may name a word of. */
const LISTED: Readonly<Record<string, (word: string) => boolean>> = {
  imitated: (word) => RESEMBLED.has(word),
  tld: (word) => has("tld", word),
  domain: (word) => has("domain", word),
  extension: (word) => has("extension", word),
};

interface Form {
  /** The whole placeholder. A numbered one has its number in the first group. */
  whole: RegExp;
  numbered: boolean;
  /** For each group that may name a word of the list, whether it does. */
  words: ((value: string) => boolean)[];
}

const escaped = (s: string): string => s.replace(/[.+?*^$|\\{}()[\]]/g, (c) => `\\${c}`);

/** Reads one form of `LANGUAGE.placeholders` into what recognises it. */
function compiled(form: string): Form {
  const words: Form["words"] = [];
  const whole = form.replace(/-n(?=[ >])|\(([^)]*)\)|[[\]]|[^-([\]]+|-/g, (piece, values) => {
    if (piece === "-n") return "-([1-9][0-9]*)";
    if (piece === "[") return "(?:";
    if (piece === "]") return ")?";
    if (values === undefined) return escaped(piece);
    const own = (values as string).split("|");
    const kinds = own.filter((v) => v.startsWith(":")).map((v) => LISTED[v.slice(1)]);
    if (kinds.length === 0) return `(?:${own.map(escaped).join("|")})`;
    words.push((value) => own.includes(value) || kinds.some((is) => is?.(value) === true));
    return "([^<>]+)";
  });
  return { whole: new RegExp(whole, "y"), numbered: form.includes("-n"), words };
}

const START = /<[a-z]+-?/y;
/** By their start, which no two share: `<name` and `<name-`. */
const FORMS: ReadonlyMap<string, Form> = new Map(
  LANGUAGE.placeholders.map((form) => {
    START.lastIndex = 0;
    return [START.exec(form)?.[0] ?? "", compiled(form)];
  }),
);

/** The numbers given so far in a text, by the start: what was said of each, in the order they came. */
export type Numbers = Map<string, string[]>;

/**
 * How long the placeholder at `i` is, or 0 when none that is allowed stands there. The numbers of a
 * kind begin at 1 and leave no gap, and a number that comes again says the same.
 */
export function placeholderAt(text: string, i: number, numbers: Numbers): number {
  START.lastIndex = i;
  const start = START.exec(text)?.[0];
  const form = start === undefined ? undefined : FORMS.get(start);
  if (start === undefined || form === undefined) return 0;
  form.whole.lastIndex = i;
  const m = form.whole.exec(text);
  if (m === null) return 0;
  const [all, ...groups] = m;
  const number = form.numbered ? (groups.shift() as string) : "";
  if (groups.some((word, k) => word !== undefined && form.words[k]?.(word) !== true)) return 0;
  if (form.numbered) {
    const says = all.slice(start.length + number.length);
    let given = numbers.get(start);
    if (given === undefined) {
      given = [];
      numbers.set(start, given);
    }
    const n = Number(number);
    if (n > given.length + 1 || n > LANGUAGE.bounds.placeholders) return 0;
    if (n === given.length + 1) given.push(says);
    else if (given[n - 1] !== says) return 0;
  }
  return all.length;
}
