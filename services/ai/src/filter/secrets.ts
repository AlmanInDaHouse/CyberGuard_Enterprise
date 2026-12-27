/**
 * The value of a secret: what says that one follows, where it begins, and what stands there and is none
 * (SPEC-038 §Requirements F5). Two rules decide what its cases leave open: a value that is a secret goes, a
 * word of the list as well; and what a line runs is never hidden.
 */
import { isCode, textsOf, typesBefore } from "./expression.js";
import type { Line } from "./line.js";
import {
  NOTHING,
  type Quote,
  closes,
  isLastQuote,
  openBetween,
  pastBracket,
  quoteAt,
} from "./quotes.js";
import {
  ENDS,
  type Stretch,
  bareEnd,
  isGlued,
  ownEnd,
  quoteFrom,
  quotedEnd,
  quotedText,
  withoutQuotes,
} from "./values.js";

/**
 * What says that a secret follows. A switch, after a blank or a sign; a key, after a sign alone; a variable
 * of PowerShell's, which takes what a command gives as well; a command, by the place of its argument.
 */
export type Names = "switch" | "key" | "variable" | "command";

/** Whether the name at `i` is an entry of a table of PowerShell's, `@{Name = ...}`, and not a text's in it. */
function isEntry(r: Line, i: number): boolean {
  const { s } = r;
  const table = s.lastIndexOf("@{", i);
  if (table < 0 || s.lastIndexOf("}", i) > table) return false;
  const from = quoteAt(r, i - 1) === null ? i : i - 1;
  return (
    /[{;\n] *$/.test(s.slice(Math.max(0, from - 20), from)) &&
    openBetween(r, [], table + 2, from).length === 0
  );
}

/** Where a value may begin, past what stands between it and its name. */
interface Start {
  p: number;
  /** A `=` or a `:` was passed. */
  sign: boolean;
  /** A comma was: they are two of a row. */
  comma: boolean;
  /** The quote right before the name, when it holds the value too. */
  holder: Quote | null;
}

export function afterName(r: Line, i: number, b: number, names: Names): Start | null {
  const { s } = r;
  const before = quoteAt(r, i - 1);
  // The quote that closes the name, escaped or twice inside another text.
  const shut = /^(?:\\{0,3}["']){1,2}/.exec(s.slice(b, b + 8))?.[0] ?? "";
  const alone = shut !== "" && before !== null && shut.endsWith(before.sign);
  let p = b + shut.length;
  while (s[p] === " ") p += 1;
  // `${env:NAME} = `, and what is added to one.
  if (names === "variable") p += /^(?:\} *)?(?:\+(?==))?/.exec(s.slice(p, p + 20))?.[0].length ?? 0;
  // One sign or two: `=`, `:=`, `==`.
  let sign = "";
  let comma = false;
  while (s[p] === ":" || s[p] === "=") {
    sign = s[p] as string;
    p += 1;
    while (s[p] === " ") p += 1;
  }
  if (sign === "") {
    if (names === "key" || names === "variable" || (shut !== "" && !alone)) return null;
    if (s[p] === "," && (alone || r.isPowerShell)) {
      comma = true;
      p += 1;
    } else if (p === b + shut.length) return null;
    while (s[p] === " ") p += 1;
  }
  // The value of a variable of PowerShell's may stand on the line after its `=`.
  if (sign === "=" && names === "variable") while (/[ \n]/.test(s[p] ?? "")) p += 1;
  const holds = shut === "" && (names === "switch" || names === "key");
  return { p, sign: sign !== "", comma, holder: holds ? before : null };
}

/** The parameters of `ConvertTo-SecureString`, and of every command, that take a value; the rest are switches. */
const TAKES_A_VALUE =
  /^-(?:k(?:ey?)?|se\w*|(?:error|warning|information)(?:action|variable)|out(?:variable|buffer)|pipelinevariable|e[av]|w[av]|infa|iv|o[vb]|pv)$/i;

/**
 * Where the first argument stands of a command of PowerShell's whose name ends at `b`, past the switches that
 * stand before it; `null` when there is none, or when `-String` names it: that switch says it by itself.
 */
function firstArgument(r: Line, b: number): number | null {
  const { s } = r;
  const past = (from: number): number => {
    let p = from;
    while (s[p] === " ") p += 1;
    if (/^[$@]?[({]/.test(s.slice(p, p + 2)))
      return pastBracket(r, /[$@]/.test(s[p] as string) ? p + 1 : p, []);
    const quote = quoteFrom(s, p);
    if (quote >= 0) return quotedText(r, quote, [], false).next;
    return bareEnd(r, p, [], /[\s&|;<>]/);
  };
  let p = b;
  while (s[p] === " ") {
    while (s[p] === " ") p += 1;
    const name = /^-[A-Za-z]+/.exec(s.slice(p, p + 40))?.[0];
    if (name === undefined) return p;
    if (/^-str?/i.test(name)) return null;
    p += name.length;
    if (s[p] === ":") p = past(p + 1);
    else if (TAKES_A_VALUE.test(name)) p = past(p);
  }
  return null;
}

/** What of the text that begins at a place, behind a name that says it is a secret, is its value. */
function valueAt(r: Line, start: Start, names: Names): Stretch[] {
  const { s } = r;
  let { p, holder } = start;
  const near = s.slice(p, p + 80);
  // After a blank a switch of the list is the next one; after a `=` or a `:` it is the value.
  if (!start.sign && /^(?:--?|\/)[A-Za-z?]/.test(near) && r.listedSwitch(near) !== null) return [];
  let outer = r.quotes.at(p);
  if (r.isPowerShell && holder?.sign !== "'") {
    if (names === "variable") return textsOf(r, p, outer, false);
    // `Pwd={a b}` is a connection's text, and no block.
    if (isCode(near) && !(names === "key" && /^\{\S/.test(near))) return [];
    p += typesBefore(near);
    // A bracket that nobody closes is a letter.
    const bracket = /^@?(?=\()/.exec(s.slice(p, p + 2))?.[0].length;
    if (bracket !== undefined && pastBracket(r, p + bracket, outer) <= s.length)
      return textsOf(r, p, outer, true);
  }

  let v = p;
  // What cmd's `set` takes goes on to the end of the command, past its quotes.
  const stop = r.setting ? ENDS : start.comma ? /[\s,&|;<>]/ : /[\s&|;<>]/;
  const one = (end: number): Stretch[] => {
    // `%NAME%`, and nothing beside it: cmd's own variable.
    const isVariable = /^(?:%[\w()]+%)+$/.test(s.slice(v, end));
    return end <= v || isVariable ? [] : [{ v, end }];
  };
  /** The value whose quote closes right before `next`, with what is glued to it: `'x'"y"z`. */
  const withGlued = (next: number, isClosed: boolean): Stretch[] => {
    const own = withoutQuotes(s, v, next);
    if (!isClosed || !isGlued(s, next) || isLastQuote(r, next, outer)) return one(own);
    const end = ownEnd(s, v, bareEnd(r, next, outer, stop));
    return one(/[^ \\"']/.test(s.slice(next, end)) ? end : own);
  };

  const quote = quoteFrom(s, p);
  const q = quote < 0 ? null : quoteAt(r, quote);
  if (q !== null && holder !== null && closes(q, holder)) {
    // `"--password="x`: the quote before the name closes, and the value goes on outside.
    v = quote + 1;
    if (NOTHING.test(s.slice(v, v + 1))) return [];
    holder = null;
    outer = r.quotes.at(v);
    // Of another program the quote before the name holds the whole argument, other quotes in it too.
  } else if (q !== null && (holder === null ? !r.setting : r.isPowerShell)) {
    // It closes what holds the line, and nothing is said after the name.
    if (isLastQuote(r, quote, outer)) return [];
    // For another program a single quote that nobody closes is a letter.
    if (q.sign === '"' || r.isPowerShell || s.includes("'", quote + 1)) {
      const text = quotedText(r, quote, outer, false);
      v = text.found[0]?.v ?? text.next;
      return withGlued(text.next, text.isClosed);
    }
  }
  if (holder !== null) {
    const to = quotedEnd(r, v, holder, []);
    const last = quoteAt(r, to);
    const isClosed = last !== null && last.sign === holder.sign && last.depth === holder.depth;
    return withGlued(isClosed ? to + 1 : to, isClosed);
  }
  if (s[v] === "{" && s.includes("}", v)) {
    // `PWD={two words; and more}`: a connection's text closes its own bracket.
    const to = bareEnd(r, v, outer, start.sign ? /[}&|<>\n]/ : /[}&|;<>\n]/);
    if (s[to] !== "}") return one(ownEnd(s, v, to));
    const goesOn = isGlued(s, to + 1) && !isLastQuote(r, to + 1, outer);
    return one(goesOn ? ownEnd(s, v, bareEnd(r, to + 1, outer, stop)) : to + 1);
  }
  const end = ownEnd(s, v, bareEnd(r, v, outer, stop));
  // A number somebody parted: `--pin 482 913`.
  const more = /^\d[\d-]*$/.test(s.slice(v, end))
    ? /^(?: \d[\d-]*(?![^\s"'&|;<>])){1,8}/.exec(s.slice(end, end + 80))?.[0].length
    : undefined;
  return one(end + (more ?? 0));
}

/** The value of the name between `i` and `b`: what of it is a secret, in the order of the line. */
export function secretValue(r: Line, i: number, b: number, said: Names): Stretch[] {
  if (said === "command") {
    const p = firstArgument(r, b);
    return p === null ? [] : valueAt(r, { p, sign: false, comma: false, holder: null }, said);
  }
  let names = said;
  if (r.isPowerShell) {
    // A variable inside another secret's expression has its value read with it.
    if (said === "variable" && r.passed.has(b)) return [];
    // An entry of a table takes what a command gives, as a variable does.
    if (said === "key" && isEntry(r, i)) names = "variable";
    // Another program's `$` is a letter.
  } else if (said === "variable") names = "key";
  const start = afterName(r, i, b, names);
  return start === null ? [] : valueAt(r, start, names);
}
