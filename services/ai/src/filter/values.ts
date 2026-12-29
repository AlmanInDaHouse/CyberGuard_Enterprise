/**
 * Where the value of a secret ends (SPEC-038 §Requirements F5). What a line runs is never hidden: no value goes on
 * past what ends it for the shell, as `ends.ts` says, nor past what bash or PowerShell would run in it.
 */
import type { Line } from "./line.js";
import { NOTHING, type Quote, closes, pastBracket, quoteAt, twinOf } from "./quotes.js";

/** What a secret reads, here and in the first filter's lines (SPEC-021). */
export const MARK = "<redacted>";

/** A stretch of a line that is the value of a secret, or a part of it. */
export interface Stretch {
  v: number;
  end: number;
}

/** A number as PowerShell writes one, or several with a sign between. */
export const NUMBER =
  /[-+]?(?:0x[0-9a-f]+|\.?\d(?:[\d.,-]*\d)?(?:e[-+]?\d+)?)[dl]?(?:[kmgtp]b)?(?!\w)/iy;

/** Whether PowerShell runs what begins at `p`, as a statement or in a bracket: a word there is a command. */
export function isCommand(s: string, p: number): boolean {
  let from = p;
  while (s[from] === " ") from += 1;
  NUMBER.lastIndex = from;
  // A path may begin with a backslash, and so may a quote: `\"`.
  const isWord = /^(?:[\p{L}\p{N}_&.%?~]|\\(?!\\{0,2}["']))/u.test(s.slice(from, from + 4));
  return isWord && !NUMBER.test(s);
}

/**
 * Where what a quote holds ends, from `v` on: at the quote that closes it, or a double one of `outer`,
 * which were open before; at what ends a value. An operator that stands in more than `base` quotes ends none: the
 * value's own hold it.
 */
export function quotedEnd(
  r: Line,
  v: number,
  open: Quote,
  outer: readonly Quote[],
  { isTwice = false, base = 255 }: { isTwice?: boolean; base?: number } = {},
): number {
  const { s } = r;
  // Between double quotes PowerShell runs `$(...)`, and so does bash.
  const isRead = open.sign === '"';
  // A single quote that somebody left open before does not hold a text in double ones.
  const ends = [open, ...outer.filter((x) => x.sign === '"')];
  for (let p = v; p < s.length; p += 1) {
    if (s.startsWith(MARK, p)) {
      p += MARK.length - 1;
      continue;
    }
    if (r.ends.isValues(p) && (r.ends.isBreak(p) || r.ends.depth(p) <= base)) return p;
    if (isRead && s.startsWith("$(", p)) return p;
    const q = quoteAt(r, p);
    if (q === null || !ends.some((x) => closes(q, x))) continue;
    // `""x""`: twice is how the quotes of this value are written.
    const twin = isTwice && q.sign === open.sign ? -1 : twinOf(r, p, q);
    if (twin < 0) return p;
    p = twin;
  }
  return s.length;
}

/** Whether a quote like `open` closes at `to`. */
const isClosedAt = (r: Line, to: number, open: Quote): boolean => {
  const last = quoteAt(r, to);
  return last !== null && last.sign === open.sign && last.depth === open.depth;
};
/**
 * The same for the quote at `at`, a value's own or the one that holds it with its name: to where it closes, whatever
 * operator it holds. One that nobody closes holds none.
 */
export function ownQuotedEnd(
  r: Line,
  v: number,
  open: Quote,
  outer: readonly Quote[],
  at: number,
  isTwice = false,
): number {
  const to = quotedEnd(r, v, open, outer, { isTwice, base: r.ends.depth(at) });
  if (isClosedAt(r, to, open) || r.s.startsWith("$(", to)) return to;
  return quotedEnd(r, v, open, outer, { isTwice });
}

/** The end of a value without the quotes and the blanks it ends with. */
export function withoutQuotes(s: string, v: number, end: number): number {
  let to = end;
  while (to > v && /[ \\"']/.test(s[to - 1] as string)) to -= 1;
  return to;
}

/** A text in quotes: what of it is a value, the place past it, and whether its own quote closes it. */
interface Quoted {
  found: Stretch[];
  next: number;
  isClosed: boolean;
}

/** Where the quote stands of a text that begins at `p`, behind an `@` or its backslashes; or -1. */
export function quoteFrom(s: string, p: number): number {
  const before = /^@?\\{0,3}(?=["'])/.exec(s.slice(p, p + 5))?.[0];
  return before === undefined ? -1 : p + before.length;
}

/**
 * The text whose quote stands at `at`. What `$(...)` runs in it ends it, unless it `goesOn`: of an
 * expression of PowerShell's each part goes, and what is run between them stays.
 */
export function quotedText(r: Line, at: number, outer: readonly Quote[], goesOn: boolean): Quoted {
  const { s } = r;
  const q = quoteAt(r, at) as Quote;
  // `""x""`: how a quote is written inside others.
  const isTwice =
    s[at + 1] === q.sign &&
    !/^(?:$|["'\s&|;<>)\]},])/.test(s.slice(at + 2, at + 3)) &&
    s.includes(q.sign, at + 2);
  // PowerShell's text of several lines, whose first is the secret: a quote closes nothing in it.
  const isSeveral = /@\\{0,3}$/.test(s.slice(Math.max(0, at - 4), at));
  const line = isSeveral ? /^ *\n/.exec(s.slice(at + 1, at + 81))?.[0] : undefined;
  const open = line === undefined ? q : { sign: q.sign, depth: -1 };
  const found: Stretch[] = [];
  let v = at + 1 + (line?.length ?? (isTwice ? 1 : 0));
  for (;;) {
    while (s[v] === " ") v += 1;
    const to = ownQuotedEnd(r, v, open, outer, at, isTwice);
    const end = withoutQuotes(s, v, to);
    if (end > v) found.push({ v, end });
    if (goesOn && s.startsWith("$(", to)) {
      v = pastBracket(r, to + 1, outer);
      continue;
    }
    const isClosed = isClosedAt(r, to, open);
    return { found, next: isClosed ? to + (isTwice ? 2 : 1) : to, isClosed };
  }
}

/**
 * Whether a quote inside a value opens a text there. For another program than PowerShell an apostrophe is a
 * letter, `it's`, but after a sign or the letter that SQL and Python put before a text: `N'x'`.
 */
const opens = (r: Line, p: number, q: Quote): boolean =>
  q.sign === '"' || r.isPowerShell || /(?:^|\W)[nbeuxrf]?$/i.test(r.s.slice(Math.max(0, p - 2), p));

/**
 * Where a value ends that has no quote before it: at `stop`. A quote inside it is a part of it, blanks and
 * all, unless it closes one of `outer`.
 */
export function bareEnd(r: Line, v: number, outer: readonly Quote[], stop: RegExp): number {
  const { s } = r;
  const inside = 1 + Math.max(-1, ...outer.filter((x) => x.sign === '"').map((x) => x.depth));
  let p = v;
  for (; p < s.length; p += 1) {
    if (s.startsWith(MARK, p)) {
      p += MARK.length - 1;
      continue;
    }
    if (stop.test(s[p] as string) && !r.ends.isLetter(p)) return p;
    // What is run is no part of a text: `$(...)`, which bash runs too, and WSL and Git bring bash to any line;
    // and for PowerShell a bracket that begins with a command, `x(whoami)`.
    if (s.startsWith("$(", p)) return p;
    if (r.isPowerShell && s[p] === "(" && isCommand(s, p + 1)) return p;
    const q = quoteAt(r, p);
    if (q === null) continue;
    const twin = twinOf(r, p, q);
    if (twin >= 0) {
      p = twin;
      continue;
    }
    if (outer.some((x) => closes(q, x))) return p;
    // One that is deeper than the next that could open is a letter.
    if (q.depth > inside || !opens(r, p, q)) continue;
    const to = ownQuotedEnd(r, p + 1, q, outer, p);
    if (s[to] === q.sign) p = to;
    else if (q.sign === '"' || r.isPowerShell) return to;
  }
  return p;
}

/** The end of a value without what is not its own: a comma, a blank, a bracket that was open before it. */
export function ownEnd(s: string, v: number, end: number): number {
  const text = s.slice(v, end);
  const more = (close: string, open: string): number =>
    text.split(close).length - text.split(open).length;
  const left: Record<string, number> = {
    ")": more(")", "("),
    "]": more("]", "["),
    "}": more("}", "{"),
  };
  let to = end;
  for (; to > v; to -= 1) {
    const c = s[to - 1] as string;
    if (/[,\s]/.test(c)) continue;
    if (!((left[c] ?? 0) > 0)) break;
    left[c] = (left[c] as number) - 1;
  }
  return to;
}

/**
 * Whether what stands at `next`, right after the quote that closes a value, is glued to it and so a part of
 * it: a word, or a text in quotes of either kind. What parts two elements or closes what holds them is not.
 */
export const isGlued = (s: string, next: number): boolean =>
  !NOTHING.test(s.slice(next, next + 1)) && s[next] !== "\\";
