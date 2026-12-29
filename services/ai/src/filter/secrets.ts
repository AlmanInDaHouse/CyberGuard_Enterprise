/**
 * The value of a secret: what says that one follows, where it begins, and what stands there and is none
 * (SPEC-038 §Requirements F5). Two rules decide what its cases leave open: a value that is a secret goes, a
 * word of the list as well; and what a line runs is never hidden.
 */
import { isCall, isCode, textsOf, textsOfCall, typesBefore } from "./expression.js";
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
  type Stretch,
  bareEnd,
  isGlued,
  ownEnd,
  ownQuotedEnd,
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
/** Whether what begins at a place is no secret there, after a sign or without one. */
export type Spared = (v: number, hasSign: boolean) => boolean;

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
  /** Where it stands, when it holds one argument: the value goes to it, whatever operator comes before. */
  holdsAt: number | null;
}

/** Whether the quote at `p` holds a command line: after a shell's switch for one, or among PowerShell's own. */
const holdsLineAt = (r: Line, p: number): boolean =>
  r.command.says("powershell's switches") ||
  /(?:^|[\s"'])(?:\/[ckr]|-[a-z]?c(?:o(?:m(?:m(?:a(?:nd?)?)?)?)?)?)[ :]*\\{0,3}$/i.test(
    r.s.slice(Math.max(0, p - 24), p),
  );

export function afterName(r: Line, i: number, b: number, names: Names): Start | null {
  const { s } = r;
  const before = quoteAt(r, i - 1);
  // The quote that closes the name, escaped or twice inside another text.
  const shut = /^(?:\\{0,3}["']){1,2}/.exec(s.slice(b, b + 8))?.[0] ?? "";
  const last = b + shut.search(/["']/);
  const shuts = shut === "" ? null : quoteAt(r, last);
  // It closes the one right before the name or, of a name and its value, one that holds more than it: `"A;TOKEN" x`.
  const isPair = names === "switch" && !/[-/]/.test(s[i] as string);
  const alone =
    shuts !== null &&
    ((before !== null && shut.endsWith(before.sign)) ||
      (isPair && r.ends.open(last).some((x) => closes(shuts, x))));
  // `-p"a b"`: what a quote holds that is glued to a switch.
  if (names === "switch" && shut !== "" && !alone)
    return { p: b, sign: true, comma: false, holder: null, holdsAt: null };
  let p = b + shut.length;
  while (r.ends.isBlank(p)) p += 1;
  // `${env:NAME} = `, and what is added to one.
  if (names === "variable") p += /^(?:\} *)?(?:\+(?==))?/.exec(s.slice(p, p + 20))?.[0].length ?? 0;
  // One sign or two: `=`, `:=`, `==`.
  let sign = "";
  let comma = false;
  while (s[p] === ":" || s[p] === "=") {
    sign = s[p] as string;
    p += 1;
    while (r.ends.isBlank(p)) p += 1;
  }
  if (sign === "") {
    if (names === "key" || names === "variable" || (shut !== "" && !alone)) return null;
    if (s[p] === "," && (alone || r.isPowerShell)) {
      comma = true;
      p += 1;
    } else if (p === b + shut.length) return null;
    while (r.ends.isBlank(p)) p += 1;
  }
  // `start /d C:\q pwd= x`: what follows a blank there is the program.
  if (names === "key" && r.command.says("launches") && r.ends.isBlank(p - 1)) return null;
  // The value of a variable of PowerShell's may stand on the line after its `=`.
  if (sign === "=" && names === "variable") while (/[ \n]/.test(s[p] ?? "")) p += 1;
  const holds = shut === "" && (names === "switch" || names === "key");
  // Of a key the quotes may hold more than its value, `"password=x&user=y"`, but for cmd's `set "x=a & b"`.
  const isOne = names === "switch" || r.command.says("sets");
  const isWhole = isOne && before !== null && !holdsLineAt(r, i - 1);
  return {
    p,
    sign: sign !== "",
    comma,
    holder: holds ? before : null,
    holdsAt: isWhole ? i - 1 : null,
  };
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

/**
 * What of the text that begins at a place, behind a name that says it is a secret, is its value. Nothing is,
 * when what begins at its first character is `spared`.
 */
function valueAt(r: Line, start: Start, names: Names, spared?: Spared): Stretch[] {
  const { s } = r;
  let { p, holder } = start;
  const near = s.slice(p, p + 80);
  // After a blank a switch of the list is the next one; after a `=` or a `:` it is the value.
  if (!start.sign && /^(?:--?|\/)[A-Za-z?]/.test(near) && r.listedSwitch(near) !== null) return [];
  if (spared?.(quoteFrom(s, p) < 0 ? p : quoteFrom(s, p) + 1, start.sign)) return [];
  let outer = r.quotes.at(p);
  // `token=GetObject("x").Exec()` in a script of the browser's: what it calls is run, and its texts go.
  if (names === "key" && start.sign && r.command.isScripted && isCall(near))
    return textsOfCall(r, p, outer);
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
  const isSetting = r.command.says("sets");
  const stop = isSetting ? /[&|;<>\n]/ : start.comma ? /[\s,&|;<>]/ : /[\s&|;<>]/;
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
  } else if (q !== null && (holder === null ? !isSetting : r.isPowerShell)) {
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
    const { holdsAt } = start;
    const to =
      holdsAt === null ? quotedEnd(r, v, holder, []) : ownQuotedEnd(r, v, holder, [], holdsAt);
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

/** The value that begins at `from`, after a sign, held by the quote `holder` at `at` when one stands before its name. */
export function valueAfter(r: Line, from: number, holder: Quote | null, at: number): Stretch[] {
  let p = from;
  if (holder !== null) while (r.s[p] === " ") p += 1;
  const holdsAt = holder === null ? null : at;
  return valueAt(r, { p, sign: true, comma: false, holder, holdsAt }, "key");
}

/** Whether the name at `i` is an element of the row of cmd's `for`: `for %i in (a b=c)`. */
function isInFor(s: string, i: number): boolean {
  const near = s.slice(Math.max(0, i - 300), i);
  return /\bfor\b[^()]{0,120}\bin\s*\([^()]*$/i.test(near);
}

/**
 * The value of the name between `i` and `b`: what of it is a secret, in the order of the line. cmd's variable
 * and the row of its `for` hold what is then run: a program of the list there is told, whatever they are called.
 */
export function secretValue(
  r: Line,
  i: number,
  b: number,
  said: Names,
  spared?: Spared,
): Stretch[] {
  if (said === "command") {
    const p = firstArgument(r, b);
    const start = { sign: false, comma: false, holder: null, holdsAt: null };
    return p === null ? [] : valueAt(r, { p, ...start }, said);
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
  if (start === null) return [];
  const holds = names === "key" && (r.command.says("sets") || isInFor(r.s, i));
  return valueAt(r, start, names, holds ? (v) => r.runsAt(v) : spared);
}
