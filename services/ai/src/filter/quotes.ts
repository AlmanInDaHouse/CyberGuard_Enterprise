/** The quotes and the brackets of a line, as the program that gets it reads them (SPEC-038 §Requirements F5). */
import type { Line } from "./line.js";
import { RUNS_NEXT } from "./place.js";

/**
 * A quote, and how deep inside others it is written: `"` is 0 deep, `\"` 1 and `\\\"` 2, since C's runtime
 * reads two backslashes before a quote as one, and an odd one puts the quote inside. PowerShell gives a
 * backslash no meaning of its own, and does the same with a backtick.
 */
export interface Quote {
  sign: string;
  depth: number;
  /** Where it stands, of one that `ends.ts` says is open. */
  p?: number;
}

export function quoteAt(r: Line, p: number): Quote | null {
  const { s, raw, at } = r;
  const sign = s[p];
  if (sign !== '"' && sign !== "'") return null;
  if (sign === "'" && r.isPowerShell) return { sign, depth: 0 };
  let slashes = 0;
  if (!r.isScript) while (s[p - slashes - 1] === "\\") slashes += 1;
  let depth = 0;
  for (let n = slashes; n % 2 === 1; n = (n - 1) / 2) depth += 1;
  if (r.isPowerShell) depth = Math.min(depth, 1);
  if (r.isPowerShell && (r.isScript || depth > 0)) {
    let ticks = 0;
    while (raw[(at[p - slashes] as number) - ticks - 1] === "`") ticks += 1;
    if (ticks % 2 === 1) depth += 1;
  }
  return { sign, depth };
}

/**
 * The quote that a path or an address from `i` stands in, when it is open there and holds nothing before it; ""
 * when a blank may end it. One that holds a command line is not its own, and one that nobody closes holds nothing.
 */
export function ownQuote(r: Line, i: number): string {
  const { s } = r;
  const q = s[i - 1] ?? "";
  if (r.whole || i === 0 || !(q === '"' || (q === "'" && r.isPowerShell))) return "";
  if (r.ends.open(i).at(-1)?.p !== i - 1) return "";
  const close = s.slice(i, i + 300).indexOf(q);
  if (close < 0 || s.slice(i, i + close).includes("\n")) return "";
  return s[i - 2] !== '"' && holdsLine(r) ? "" : q;
}

/** Whether a quote that the reading has just passed holds a command line: after `-c` or `/c`, or PowerShell's name. */
export function holdsLine(r: Line): boolean {
  const before = r.switchBefore();
  return before !== null ? RUNS_NEXT.has(before.toLowerCase()) : r.place.fresh;
}

/** Whether a quote closes another, or one that holds it. A deeper one is a sign of the text. */
export const closes = (q: Quote, open: Quote): boolean =>
  q.sign === open.sign && q.depth <= open.depth;

/** The place of the same quote right after the one at `p`, or -1: twice, it is a sign of the text. */
export function twinOf(r: Line, p: number, q: Quote): number {
  let next = p + 1;
  if (!r.isScript) while (r.s[next] === "\\" && next - p < 2 ** q.depth) next += 1;
  const twin = quoteAt(r, next);
  return twin !== null && twin.sign === q.sign && twin.depth === q.depth ? next : -1;
}

/** The quotes that are open at `to`, the outermost first, when `before` were at `from`. */
export function openBetween(
  r: Line,
  before: readonly Quote[],
  from: number,
  to: number,
): readonly Quote[] {
  let open = before;
  for (let p = from; p < to; p += 1) {
    const q = quoteAt(r, p);
    if (q === null) continue;
    const k = open.findIndex((x) => closes(q, x));
    if (k >= 0) open = open.slice(0, k);
    // `it's`: an apostrophe opens nothing.
    else if (q.sign === '"' || !/\w/.test(r.s[p - 1] ?? "")) open = [...open, q];
  }
  return open;
}

/** The quotes that are open at a place of a line. The places asked for go forward. */
export class OpenQuotes {
  private to = 0;
  private open: readonly Quote[] = [];

  constructor(private readonly r: Line) {}

  at(i: number): readonly Quote[] {
    const isAhead = i >= this.to;
    this.open = openBetween(this.r, isAhead ? this.open : [], isAhead ? this.to : 0, i);
    this.to = i;
    return this.open;
  }
}

/** What ends an argument that nobody quotes, parts it from the next of a row, or closes what holds it. */
export const NOTHING = /^(?:$|[\s&|;<>)\]},])/;

/** Whether the quote at `p` closes one of `outer`, which hold the line, and nothing is said right after it. */
export function isLastQuote(r: Line, p: number, outer: readonly Quote[]): boolean {
  const q = quoteAt(r, p);
  return q !== null && NOTHING.test(r.s.slice(p + 1, p + 2)) && outer.some((x) => closes(q, x));
}

/** The place past the text in quotes of PowerShell's at `p`, operators and all; or past a quote that none closes. */
function pastQuotes(r: Line, p: number, q: Quote): number {
  for (let i = p + 1; i < r.s.length; i += 1) {
    if (q.sign === '"' && r.s.startsWith("$(", i)) {
      i = pastBracket(r, i + 1, []) - 1;
      continue;
    }
    const x = quoteAt(r, i);
    if (x === null || !closes(x, q)) continue;
    const twin = twinOf(r, i, x);
    if (twin < 0) return i + 1;
    i = twin;
  }
  return p + 1;
}

/** The place past the bracket that opens at `p`, whatever is in it; one beyond the line when none closes it. */
export function pastBracket(r: Line, p: number, outer: readonly Quote[]): number {
  const { s, closers } = r;
  const known = closers.get(p);
  if (known !== undefined) return known;
  const open: number[] = [];
  for (let i = p; i < s.length; ) {
    const c = s[i] as string;
    const q = quoteAt(r, i);
    if (q !== null) {
      if (isLastQuote(r, i, outer)) break;
      i = pastQuotes(r, i, q);
      continue;
    }
    i += 1;
    if (/[([{]/.test(c)) open.push(i - 1);
    else if (/[)\]}]/.test(c)) {
      closers.set(open.pop() as number, i);
      if (open.length === 0) return i;
    }
  }
  for (const x of open) closers.set(x, s.length + 1);
  return s.length + 1;
}
