/**
 * Where a thing of a line ends: a command, a value, an address (SPEC-038 §Requirements F5). It is answered here
 * for the shells that read the line, and every reader asks it.
 *
 * - An operator ends it: `&` and `|`; `;` where PowerShell or bash reads, and for a value always; for a value and
 *   an address `<` and `>` too.
 * - One inside quotes that the thing opened itself ends nothing. Nor does one that is escaped, nor the `&` of
 *   `2>&1`. Which quotes are open is what the shell says: for cmd each double one opens or closes, whatever stands
 *   before it, and an apostrophe is a letter.
 * - A line break ends it, in quotes too, but for one that a shell's own sign says that the line goes on after.
 */
import type { Line } from "./line.js";
import { type Quote, closes, quoteAt } from "./quotes.js";

/** What stands at a place: nothing that ends, or what of. */
const NONE = 0;
const REDIRECT = 1;
const OPERATOR = 2;
const SEMICOLON = 3;
const BREAK = 4;
/** A sign that is a letter there: escaped, or the `&` of `2>&1`. */
const LETTER = 5;

/** The quotes that are open at a place. */
interface State {
  readonly open: readonly Quote[];
  /** cmd's own: the one after its `/c`, which holds the line it runs, and one that holds a text. */
  readonly held: Quote | null;
  readonly text: Quote | null;
}
const CLOSED: State = { open: [], held: null, text: null };

export class Ends {
  private readonly kinds: Uint8Array;
  /** In how many quotes each sign stands. */
  private readonly depths: Uint8Array;
  /** What is open before each place. */
  private readonly states: State[];
  /** The shells it was read for. */
  private readFor = "";
  /** cmd reads the line itself, and not a text that another program hands it. */
  private isCmdFirst = false;

  constructor(private readonly r: Line) {
    this.kinds = new Uint8Array(r.s.length + 1);
    this.depths = new Uint8Array(r.s.length + 1);
    this.states = new Array(r.s.length + 1).fill(CLOSED);
    this.read(0);
  }

  /** The shells that read the line may be others from `i` on. */
  changed(i: number): void {
    if (this.shells() !== this.readFor) this.read(i);
  }
  private shells(): string {
    const { isCmd, isPowerShell, isBash } = this.r;
    return `${isCmd} ${isPowerShell} ${isBash}`;
  }

  private read(from: number): void {
    const { r, kinds, depths, states } = this;
    const { s } = r;
    this.readFor = this.shells();
    let state = states[from] as State;
    this.isCmdFirst ||= r.isCmd && state.open.length === 0;
    if (this.isCmdFirst && !r.isPowerShell) state = cmds(state.held, state.text);
    for (let p = from; p <= s.length; p += 1) {
      states[p] = state;
      const c = s[p] ?? "";
      kinds[p] = NONE;
      if (c === '"' || c === "'") state = this.pastQuote(p, state);
      else if (/[&|;<>]/.test(c)) {
        kinds[p] = this.signAt(p, c);
        // What cmd takes for an operator is one, whatever the quotes are for the program that gets the text.
        const isCmds = this.isCmdFirst && state.text === null && c !== ";";
        const depth = isCmds ? (state.held === null ? 0 : 1) : state.open.length;
        depths[p] = Math.min(depth, state.open.length);
      } else if (c === "\n" && !this.goesOn(p)) {
        kinds[p] = BREAK;
        state = CLOSED;
      }
    }
  }

  private pastQuote(p: number, state: State): State {
    const { r } = this;
    let { held, text } = state;
    if (this.isCmdFirst && r.s[p] === '"' && (text !== null || this.before(p, "^") % 2 === 0)) {
      const q = { sign: '"', depth: 0, p };
      if (held === null && r.isCmd && this.isLines(p)) held = q;
      else if (text !== null) text = null;
      else if (held !== null && !this.isAnother(p)) held = null;
      else text = q;
    }
    if (this.isCmdFirst && !r.isPowerShell) return cmds(held, text);
    const q = quoteAt(r, p) as Quote;
    const { open } = state;
    // An apostrophe is a letter for cmd, and in a word: `it's`.
    if (q.sign === "'" && r.isCmd && !r.isPowerShell) return state;
    const k = open.findIndex((x) => closes(q, x));
    if (k >= 0) return { open: open.slice(0, k), held, text };
    const opens = q.sign === '"' || !/\w/.test(r.s[p - 1] ?? "");
    return { open: opens ? [...open, { ...q, p }] : open, held, text };
  }

  /** Whether the quote at `p` holds the line that cmd runs: right after the first of its switches for one. */
  private isLines(p: number): boolean {
    const own = /\/[ckr] *$/i.exec(this.r.s.slice(Math.max(0, p - 8), p))?.[0].length;
    return own !== undefined && !/\/[ckr][\s"]/i.test(this.r.s.slice(0, p - own));
  }
  /** Whether another double quote stands in the line after the one at `p`: cmd takes the last one with the first. */
  private isAnother(p: number): boolean {
    const { s } = this.r;
    const next = s.indexOf('"', p + 1);
    const line = s.indexOf("\n", p + 1);
    return next >= 0 && (line < 0 || next < line);
  }

  private signAt(p: number, c: string): number {
    const { s } = this.r;
    if (this.isEscaped(p)) return LETTER;
    if (c === "<" || c === ">") return REDIRECT;
    if (c === ";") return SEMICOLON;
    return c === "&" && s[p - 1] === ">" && /[12]/.test(s[p + 1] ?? "") ? LETTER : OPERATOR;
  }

  /** How many times a sign stands right before the place `p` of the line as it was typed. */
  private before(p: number, sign: string): number {
    const { raw, at } = this.r;
    let to = at[p] as number;
    // A break of two characters is one.
    if (raw[to] === "\n" && raw[to - 1] === "\r") to -= 1;
    let n = 0;
    while (raw[to - 1 - n] === sign) n += 1;
    return n;
  }
  private isEscaped(p: number): boolean {
    const { isCmd, isPowerShell, isBash } = this.r;
    const isNone = !isCmd && !isPowerShell && !isBash;
    return (
      ((isCmd || isNone) && this.before(p, "^") % 2 === 1) ||
      ((isPowerShell || isNone) && this.before(p, "`") % 2 === 1) ||
      (isBash && this.before(p, "\\") % 2 === 1)
    );
  }
  /** Whether the line goes on past the break at `p`. A backslash says so to bash; for cmd it ends a folder. */
  private goesOn(p: number): boolean {
    const { isCmd, isPowerShell, isBash } = this.r;
    const isSlash = isBash || (!isCmd && !isPowerShell);
    return ["^", "`", ...(isSlash ? ["\\"] : [])].some((x) => this.before(p, x) % 2 === 1);
  }

  /** In how many quotes a place is, or the sign that stands there. */
  depth(p: number): number {
    return this.kinds[p] === NONE ? this.open(p).length : (this.depths[p] as number);
  }
  /** The quotes that are open at a place, the outermost first. */
  open(p: number): readonly Quote[] {
    return (this.states[p] as State).open;
  }

  /** Whether a command that is read at `p` ends there, unless it opened the quotes that hold the sign. */
  isCommands(p: number): boolean {
    const kind = this.kinds[p];
    const { isPowerShell, isBash } = this.r;
    return kind === OPERATOR || kind === BREAK || (kind === SEMICOLON && (isPowerShell || isBash));
  }
  /** Whether what stands at `p` ends a value, unless it opened the quotes that hold the sign. */
  isValues(p: number): boolean {
    const kind = this.kinds[p] as number;
    return kind !== NONE && kind !== LETTER;
  }
  isBreak(p: number): boolean {
    return this.kinds[p] === BREAK;
  }
  isOperator(p: number): boolean {
    return this.kinds[p] === OPERATOR;
  }
  /** Whether a sign that would end something stands at `p` as a letter. */
  isLetter(p: number): boolean {
    return this.kinds[p] === LETTER;
  }
  /** Whether a blank stands at `p`, or a break that the line goes on after. */
  isBlank(p: number): boolean {
    const c = this.r.s[p];
    return c === " " || (c === "\n" && this.kinds[p] === NONE);
  }

  /** The command that `i` stands in: from past what ended the last one to what ends it. */
  commandOf(i: number): readonly [from: number, to: number] {
    let from = i;
    for (let least = this.depth(i); from > 0; from -= 1) {
      const p = from - 1;
      if (this.isCommands(p) && (this.isBreak(p) || this.depth(p) <= least)) break;
      least = Math.min(least, this.depth(p));
    }
    let to = i;
    for (let least = this.depth(i); to < this.r.s.length; to += 1) {
      if (this.isCommands(to) && (this.isBreak(to) || this.depth(to) <= least)) break;
      least = Math.min(least, this.depth(to));
    }
    return [from, to];
  }
}

/** What is open for cmd alone. */
const cmds = (held: Quote | null, text: Quote | null): State => ({
  open: [held, text].filter((x) => x !== null),
  held,
  text,
});
