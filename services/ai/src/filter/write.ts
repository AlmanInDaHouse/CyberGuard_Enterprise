/** What is written of a text, once the whole event has been read (SPEC-038 §Data contracts §2, §3). */
import { describe } from "./characters.js";
import type { Line, Token } from "./line.js";
import { NotSent } from "./not-sent.js";
import { NO_WORD, Place, isSwitch } from "./place.js";
import { OpenQuotes, isLastQuote } from "./quotes.js";
import { SPELLED } from "./words.js";

/** Signs side by side, at most. */
export const MAX_PUNCTUATION = 8;
// What one event may let out in its numbers of up to three digits, together, and in its one-letter
// switches. A telephone, an identity number and a card have seven digits or more, however they are typed.
export const MAX_DIGITS = 6;
const MAX_LETTERS = 6;

/** What stands before a share: the computer of a path of the network. */
const COMPUTER = /(?:^|[^\\])\\\\(?:<[^<>]*>|[A-Za-z0-9_.@-])+\\$/;
const isShort = (t: Token): boolean => t.k === "n" && (t.text ?? "").length <= 3;
/** How much of what was written is looked back at: the longest computer of a path. */
const TAIL = 300;
const isLetter = (t: Token | undefined): t is Token =>
  t !== undefined && t.k === "w" && t.kind === "letter";
const unknown = (a: number, b: number): Token => ({ k: "x", text: null, a, b, known: false });

/** Whether a piece is the value of the switch before it. What parts, what closes and a line break are none. */
function isValue(r: Line, t: Token | undefined, quotes: OpenQuotes): boolean {
  if (t === undefined || t.redirect === true || t.k === "b") return false;
  if (t.k === "w") return !isSwitch(t.kind as string);
  if (t.k === "h") return t.piece === undefined;
  if (t.k !== "p") return true;
  return !/[|&;,)\]}]/.test(t.text ?? "") && !isLastQuote(r, t.a, quotes.at(t.a));
}

/**
 * One-letter switches side by side go in the alphabet's order, once each: which they are is kept, and
 * nobody spells with them. The last stays last when a value follows it.
 */
function sorted(r: Line, tokens: readonly Token[]): Token[] {
  const out: Token[] = [];
  const quotes = new OpenQuotes(r);
  for (let k = 0; k < tokens.length; k += 1) {
    const first = tokens[k] as Token;
    if (!isLetter(first)) {
      out.push(first);
      continue;
    }
    const run = [first];
    while (tokens[k + 1]?.k === "b") {
      const then = tokens[k + 2];
      if (!isLetter(then)) break;
      k += 2;
      run.push(then);
    }
    const next = tokens[k + 1]?.k === "b" ? tokens[k + 2] : tokens[k + 1];
    const letterOf = (t: Token): string => (t.text as string)[1] as string;
    const last = isValue(r, next, quotes) ? (run.pop() ?? null) : null;
    const by = new Map<string, Token>();
    for (const t of run) if (!by.has(letterOf(t))) by.set(letterOf(t), t);
    if (last !== null) by.delete(letterOf(last));
    const row = [...by].sort((x, y) => (x[0] < y[0] ? -1 : 1)).map(([, t]) => t);
    if (last !== null) row.push(last);
    for (const [n, t] of row.entries()) {
      if (n > 0) out.push({ k: "b", text: " ", a: t.a, b: t.a, known: false });
      out.push(t);
    }
  }
  return out;
}

export class Written {
  private tokens: Token[];

  constructor(private readonly r: Line) {
    this.tokens = sorted(r, this.gathered());
    this.partNumbers();
  }

  /** One unknown text for each stretch in which nothing is known: what stood between its pieces goes too. */
  private gathered(): Token[] {
    const { r } = this;
    const runs: Token[][] = [];
    let run: Token[] = [];
    for (const t of r.out) {
      if (t.k === "b" || t.redirect === true || (t.k === "h" && r.s[t.a] === "\n")) {
        if (run.length > 0) runs.push(run);
        runs.push([t]);
        run = [];
      } else run.push(t);
    }
    if (run.length > 0) runs.push(run);
    const tokens: Token[] = [];
    for (const row of runs) {
      const loose = row.filter((t) => t.k === "x" || t.k === "h" || t.k === "n");
      if (
        row[0]?.k === "b" ||
        row.some((t) => t.known) ||
        loose.length === 0 ||
        (loose.length === 1 && loose[0]?.k !== "h")
      ) {
        tokens.push(...row);
        continue;
      }
      const at = (k: number): Token => row[k] as Token;
      let a = 0;
      let b = row.length - 1;
      while (at(a).k === "p" && /["'([{@$]/.test(at(a).text ?? "")) a += 1;
      while (at(b).k === "p" && /["')\]},;|&]/.test(at(b).text ?? "")) b -= 1;
      tokens.push(...row.slice(0, a), unknown(at(a).a, at(b).b), ...row.slice(b + 1));
    }
    return tokens;
  }

  /** Numbers with no word of the list between them are one number somebody parted: none of them stays. */
  private partNumbers(): void {
    let group: Token[] = [];
    const close = (): void => {
      if (group.length > 1) for (const t of group) t.k = "x";
      group = [];
    };
    for (const t of this.tokens) {
      if (t.k === "w" && !NO_WORD.has(t.kind as string)) close();
      else if (
        t.k === "n" ||
        (t.k === "x" && /^[0-9][0-9 .,:()/+-]*$/.test(this.r.s.slice(t.a, t.b)))
      )
        group.push(t);
    }
    close();
  }

  /** How many digits its short numbers would let out. */
  shortDigits(): number {
    return this.tokens.reduce((n, t) => n + (isShort(t) ? (t.text as string).length : 0), 0);
  }

  /**
   * Whether the number at `k` is the whole value of a switch of the list, or of a listed word with its sign: `/d 4`,
   * `start= 4`. It stands by itself, whatever words somebody writes after it.
   */
  private isValue(k: number): boolean {
    const { tokens } = this;
    const last = (n: number): number => (tokens[n]?.k === "b" ? n - 1 : n);
    let n = last(k - 1);
    const sign = tokens[n]?.k === "p" ? tokens[n]?.text : undefined;
    if (sign === ":" || sign === "=") n = last(n - 1);
    const before = tokens[n];
    if (tokens[k]?.k !== "n" || n === k - 1 || before?.k !== "w") return false;
    const kind = before.kind as string;
    return sign === "=" || (isSwitch(kind) && kind !== "operator");
  }

  /** Settles what is written, once it is known whether the event's short numbers stay. */
  settle(hideNumbers: boolean): void {
    if (hideNumbers) for (const t of this.tokens) if (isShort(t)) t.k = "x";
    // Neighbours that nobody knows, and the numbers beside them.
    const joined: Token[] = [];
    const loose = (x: Token | undefined): x is Token =>
      x !== undefined && (x.k === "x" || (x.k === "n" && x.listed !== true)) && x.alone !== true;
    for (const [k, t] of this.tokens.entries()) if (this.isValue(k)) t.alone = true;
    for (const t of this.tokens) {
      const blank = joined.at(-1);
      const before = joined.at(-2);
      if (loose(t) && blank?.k === "b" && loose(before) && (t.k === "x" || before.k === "x")) {
        joined.length -= 2;
        joined.push(unknown(before.a, t.b));
      } else joined.push(t);
    }
    // Signs in a row.
    const out: Token[] = [];
    let signs: Token[] = [];
    const flush = (): void => {
      if (signs.length > MAX_PUNCTUATION)
        out.push(unknown((signs[0] as Token).a, (signs.at(-1) as Token).b));
      else out.push(...signs);
      signs = [];
    };
    for (const t of joined)
      if (t.k === "p" && t.redirect !== true) signs.push(t);
      else {
        flush();
        out.push(t);
      }
    flush();
    this.tokens = out;
  }

  /** Whether one more one-letter switch may pass: few in an event, in order in a row, no word among them. */
  private spells(c: string, place: Place): boolean {
    const { e } = this.r;
    if (place.run?.fell === true) return false;
    const now = e.letters.endsWith(c) ? e.letters : e.letters + c;
    if (now.length > MAX_LETTERS) return false;
    for (let n = 3; n <= now.length; n += 1) if (SPELLED.has(now.slice(-n))) return false;
    e.letters = now;
    place.run = { last: c, fell: place.run !== null && c <= place.run.last };
    return true;
  }

  /** Whether a word still stands where the list lets it, once what was unknown around it is one text. */
  private stands(t: Token, tail: string, next: string, place: Place, last: string): boolean {
    const before = tail.at(-1) ?? "";
    const kind = t.kind as string;
    const word = t.text as string;
    if (isSwitch(kind) && !(before === "" || /[\s"'(=,;:[{|&>]/.test(before))) return false;
    // One letter right after a slash or a hyphen reads as a switch.
    if (!isSwitch(kind) && word.length === 1 && /[-/]/.test(before)) return false;
    if (kind === "member") return before === "." || tail.endsWith("::");
    if (kind === "domain") return before !== "." || tail.endsWith("<name>.");
    if (kind === "path")
      return before === "\\" || before === "/" || next.startsWith("\\") || next.startsWith(":\\");
    if (kind === "share") return COMPUTER.test(tail);
    if (kind === "extension") return before === "*" || before === ">" || last === "extension";
    if (kind === "prefix") return next.startsWith("<name>");
    if (kind === "scheme") return next.startsWith("://");
    if (kind === "letter" || /^\/[ckr]$/.test(word)) {
      t.kind = place.isCmdsRun(word) ? "switch" : "letter";
      return t.kind === "switch" || this.spells(word[1] as string, place);
    }
    return place.allows(kind, word);
  }

  /** The filtered text of a field, its placeholders in the event's map. */
  text(field: string): string {
    const { r } = this;
    const { e } = r;
    const out: string[] = [];
    let tail = ""; // The last characters written.
    let last = "";
    const write = (piece: string): void => {
      out.push(piece);
      tail = (tail + piece).slice(-TAIL);
    };
    const place = new Place(r.given);
    const peek = (k: number): string =>
      this.tokens
        .slice(k + 1, k + 5)
        .map((t) => t.text ?? (t.k === "h" && !t.known ? "<name>" : "<"))
        .join("");
    for (const [k, t] of this.tokens.entries()) {
      // Two pieces that would read as one word keep a blank between them.
      const glued = (piece: string): boolean =>
        /[A-Za-z0-9_-]$/.test(tail) && /^[A-Za-z0-9_$-]/.test(piece);
      let piece = t.text ?? "";
      if (t.k === "w") {
        if (glued(piece)) write(" ");
        if (!this.stands(t, tail, peek(k), place, last)) {
          t.k = isSwitch(t.kind as string) ? "h" : "x";
          t.make = () => "<switch>";
        }
      } else if (t.k === "n") {
        const short = piece.length <= 3 ? piece.length : 0;
        if (place.number || e.digits + short > MAX_DIGITS) t.k = "x";
        else e.digits += short;
      }
      if (t.k === "h" && t.make !== undefined) piece = t.make(e);
      else if (t.k === "x") piece = describe(e.without(r.s.slice(t.a, t.b)));
      if (t.k === "h" || t.k === "x")
        e.map.push({
          field,
          placeholder: piece,
          original: r.raw.slice(r.at[t.a], r.at[t.b] ?? r.raw.length),
        });
      if (glued(piece) && !(piece === "-" && tail.endsWith("-"))) write(" ");
      write(piece);
      if (t.k === "w") place.word(t.kind as string, piece);
      else if (t.k === "n") place.digits();
      else if (t.k === "p") t.redirect === true ? place.redirect() : place.sign(piece);
      else if (t.k !== "b") place.hole(piece);
      if (t.k !== "b" || last !== "extension") last = t.k === "w" ? (t.kind as string) : "";
    }
    const whole = out.join("").replace(/ {2,}/g, " ").trim();
    if (whole.length > r.limit) throw new NotSent("too_long");
    return whole;
  }
}
