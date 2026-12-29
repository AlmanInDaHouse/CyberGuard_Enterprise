/**
 * What PowerShell gives a variable is a whole expression (SPEC-038 §Requirements F5): each text and each
 * number in it is a part of the secret, wherever it stands, and what is run or read from somewhere stays.
 */
import type { Line } from "./line.js";
import { type Quote, isLastQuote, pastBracket } from "./quotes.js";
import { MARK, NUMBER, type Stretch, isCommand, quoteFrom, quotedText } from "./values.js";

const CALL = /^(?:new +)?[A-Za-z_$][\w$]*(?:\.[\w$]+)* *\(/;
/** Whether a script of another language than PowerShell's calls something where this begins. */
export const isCall = (near: string): boolean => CALL.test(near);

/** The texts and the numbers of such a call and of what hangs from it, up to the end of its statement. */
export function textsOfCall(r: Line, from: number, outer: readonly Quote[]): Stretch[] {
  const { s } = r;
  const found: Stretch[] = [];
  let open = 0;
  for (let p = from; p < s.length; ) {
    if (s.startsWith(MARK, p)) {
      p += MARK.length;
      continue;
    }
    const c = s[p] as string;
    if (r.ends.isValues(p)) break;
    const quote = quoteFrom(s, p);
    if (quote >= 0) {
      if (isLastQuote(r, quote, outer)) break;
      const text = quotedText(r, quote, outer, false);
      found.push(...text.found);
      if (!text.isClosed) break;
      p = text.next;
      continue;
    }
    const number = /\w/.test(s[p - 1] ?? "") ? undefined : at(NUMBER, s, p);
    if (number !== undefined) {
      found.push({ v: p, end: p + number.length });
      p += number.length;
      continue;
    }
    if (c === "(") open += 1;
    if (c === ")") {
      open -= 1;
      if (open < 0) break;
    }
    p += 1;
  }
  return found;
}

/** `[string]`, `[byte[]]`. */
const TYPE = /\[[\w.]+(?:\[[\w.,[\] ]{0,60}\])?\]/.source;
const VARIABLE = /\$(?:\{[^{}\s]{1,64}\}|(?:\w{1,16}:)?[A-Za-z_]\w*)/.source;
/** A variable, what `$(...)` runs, a table, a block, or a type's member. */
const CODE = new RegExp(
  `^(?:${TYPE} *)*(?:${VARIABLE}(?![^\\s"'),;|&<>}.:[\\]])|\\$\\(|@?\\{|${TYPE}::)`,
);
/** Whether PowerShell runs what begins so, or reads it from somewhere, where a parameter's value stands. */
export const isCode = (near: string): boolean => CODE.test(near);

const TYPES = new RegExp(`^(?:${TYPE} *)+(?=@?\\\\{0,3}["']|@?\\(|[-+.]?\\d)`);
/** How long the types are that a text, a number or a bracket is turned into: `[string]'x'`. */
export const typesBefore = (near: string): number => TYPES.exec(near)?.[0].length ?? 0;

/** `param($Token = 'x', [string]$Name = 'y')`: this comma makes no row. */
const NEXT_PARAMETER = /^,\s*(?:\[[^\]]{1,80}\]\s*)*\$\w+\s*=/;
/** What is no text: a type, a variable with what hangs from it, a member, an operator or a word. */
const PART = new RegExp(
  `${TYPE}|${VARIABLE}(?:\\.\\w+|\\[[\\w$-]*\\])*|(?:\\.|::)\\w+|-?[\\p{L}_][\\p{L}\\p{N}_]*|\\w+`,
  "uy",
);
const at = (re: RegExp, s: string, p: number): string | undefined => {
  re.lastIndex = p;
  return re.exec(s)?.[0];
};

/**
 * The texts and the numbers of the expression that begins at `from`. It ends at an operator, a line break, a
 * bracket that was open before it or the next parameter; and, being the value of a parameter, `isArgument`,
 * at a blank outside its brackets.
 */
export function textsOf(
  r: Line,
  from: number,
  outer: readonly Quote[],
  isArgument: boolean,
): Stretch[] {
  const { s } = r;
  const found: Stretch[] = [];
  // A command, whose arguments are its own.
  if (!isArgument && isCommand(s, from)) return found;
  // Of each bracket that is open: how many texts stood before it, and whether it hangs from one.
  const open: { before: number; ofText: boolean }[] = [];
  let texts = 0;
  let ofText = false; // What stands right before is a text, or hangs from one.
  let isMember = false; // It is a member: `.Trim`.
  let p = from;
  for (;;) {
    if (s.startsWith(MARK, p)) {
      p += MARK.length;
      texts += 1;
      ofText = true;
      continue;
    }
    const c = s[p] ?? "";
    if (c === "" || r.ends.isValues(p)) return found;
    if (r.ends.isBlank(p)) {
      if (isArgument && open.length === 0) return found;
      p += 1;
      continue;
    }
    if (/[)\]}]/.test(c)) {
      const last = open.pop();
      if (last === undefined) return found;
      ofText = last.ofText || texts > last.before;
      isMember = false;
      p += 1;
      continue;
    }
    if (open.length === 0 && NEXT_PARAMETER.test(s.slice(p, p + 160))) return found;
    const next = s[p + 1];
    // What is run stays whole, and so do a table and a block.
    if ((c === "$" && next === "(") || (c === "@" && next === "{") || c === "{") {
      p = pastBracket(r, c === "{" ? p : p + 1, outer);
      ofText = false;
      continue;
    }
    const bracket = c === "(" ? p : c === "@" && next === "(" ? p + 1 : -1;
    if (bracket >= 0) {
      // What a command takes is the command's, and so is what a member of anything but a text takes.
      const isTheirs = isMember ? !ofText : isCommand(s, bracket + 1);
      if (isTheirs) p = pastBracket(r, bracket, outer);
      else {
        open.push({ before: texts, ofText: isMember });
        p = bracket + 1;
      }
      ofText = false;
      isMember = false;
      continue;
    }
    const quote = quoteFrom(s, p);
    if (quote >= 0) {
      if (isLastQuote(r, quote, outer)) return found;
      const text = quotedText(r, quote, outer, true);
      found.push(...text.found);
      if (!text.isClosed) return found;
      p = text.next;
      texts += 1;
      ofText = true;
      isMember = false;
      continue;
    }
    const number = at(NUMBER, s, p);
    if (number !== undefined) {
      found.push({ v: p, end: p + number.length });
      p += number.length;
      texts += 1;
      ofText = true;
      isMember = false;
      continue;
    }
    // `$x['a']`, `('a','b')[0]`: a part of what stands right before.
    const isIndex = c === "[" && /[\w)\]}"']/.test(s[p - 1] ?? "");
    const part = isIndex ? undefined : at(PART, s, p);
    if (part === undefined) {
      if (c === "[") open.push({ before: texts, ofText });
      p += 1;
      isMember = false;
      ofText = false;
      continue;
    }
    // No word stands right after a text: it was one with it, before the first filter hid what was between.
    if (ofText && /^\w/.test(part)) {
      found.push({ v: p, end: p + part.length });
      p += part.length;
      continue;
    }
    if (!/^[.:]/.test(part)) ofText = false;
    isMember = /(?:\.|::)\w+$/.test(part);
    p += part.length;
    if (part.startsWith("$")) r.passed.add(p);
  }
}
