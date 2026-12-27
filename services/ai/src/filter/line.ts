/**
 * One text while it is read: its pieces so far, what may stand at this point, and what a name just read
 * says of the value that follows it (SPEC-038 §Requirements F5).
 */
import { clean, oddCase } from "./characters.js";
import { MAX_READ, MAX_WRITTEN, NotSent } from "./not-sent.js";
import { Place, isSwitch, stemOf, toolOf } from "./place.js";
import { OpenQuotes } from "./quotes.js";
import { type Names, afterName, secretValue } from "./secrets.js";
import type { EventState } from "./state.js";
import { MARK } from "./values.js";
import { AFTER, PARAMS, T, TAKES, lower } from "./words.js";

/** Writes a placeholder for an event, once it is known that it stays. */
export type Make = (e: EventState) => string;

/**
 * A piece of a text: `w` a word of the list, `n` a number, `p` a fixed sign, `b` a blank, `h` a
 * placeholder, `x` a text nobody knows. `a` and `b` are its places in the text as it is read.
 */
export interface Token {
  k: "w" | "n" | "p" | "b" | "h" | "x";
  text: string | null;
  a: number;
  b: number;
  /** Whether it gives its run of characters a meaning: a run with none becomes one unknown text. */
  known: boolean;
  /** A word's kind in the list. */
  kind?: string;
  make?: Make;
  /** `<newline>` or `<switch>`, which change what may follow. */
  piece?: string;
  redirect?: boolean;
  /** A number of the list. */
  listed?: boolean;
  /** An encoded script, which joins with nothing. */
  alone?: boolean;
  /**
   * A stretch that the act reads otherwise than the rest (§Data contracts §5): with `make`, it is left
   * out and that says it was there; with `null`, it is kept as it was typed.
   */
  apart?: { a: number; b: number; make: Make | null };
  /** A name of a path, where a profile's own is left out too. */
  path?: boolean;
  /** Something the act reads without its case, being the list's. */
  folded?: boolean;
}

/** A value whose name says what it is: from where, to where, and what is written. */
export interface Jump {
  v: number;
  end: number;
  text: string;
}

export interface LineOptions {
  /** The whole text is one path or name. */
  whole?: boolean;
  /** The programs that run it. */
  tools?: readonly string[];
  /** An encoded script in it is decoded. */
  decode?: boolean;
  /** The path its program runs from. */
  image?: string | null;
}

export class Line {
  readonly s: string;
  readonly at: readonly number[];
  readonly whole: boolean;
  readonly decode: boolean;
  readonly given: readonly string[];
  /** Up to here the line is the path its program runs from, blanks and all. */
  readonly imageEnd: number;
  /** What may be written of it. */
  readonly limit: number;
  place: Place;
  readonly programs: Set<string>;
  readonly out: Token[] = [];
  /** After a switch that takes an account: `known`, or `unknown` after any other program. */
  wantsUser: "known" | "unknown" | null = null;
  /** Such a switch had its account. */
  named = false;
  wantsEncoded = false;
  /** What the names read so far say of what follows them, in the order of the line. */
  private readonly told: Jump[] = [];
  /** After cmd's `set`. */
  setting = false;
  /** A script of PowerShell's, and not a line that a program gets. */
  readonly isScript: boolean;
  /** Its process is PowerShell. */
  private readonly runsPowerShell: boolean;
  readonly quotes = new OpenQuotes(this);
  /** Where each bracket ends that was passed over whole, by where it opens. */
  readonly closers = new Map<number, number>();
  /** Where the variables end that stand in a secret's expression. */
  readonly passed = new Set<number>();

  constructor(
    readonly e: EventState,
    readonly raw: string,
    { whole = false, tools = [], decode = false, image = null }: LineOptions = {},
  ) {
    if (raw.length > MAX_READ) throw new NotSent("too_long");
    const { s, at } = clean(raw, e.flags);
    this.s = s;
    this.at = at;
    this.whole = whole;
    this.decode = decode;
    this.given = tools;
    this.imageEnd =
      image !== null && s.slice(0, image.length).toLowerCase() === image.toLowerCase()
        ? image.length
        : 0;
    this.limit = whole ? MAX_WRITTEN.path : MAX_WRITTEN.line;
    this.place = new Place(tools);
    this.programs = new Set(tools);
    this.isScript = tools.includes("powershell");
    this.runsPowerShell = toolOf(stemOf(image?.split(/[\\/]/).at(-1) ?? "")) === "powershell";
  }

  /** Whether PowerShell reads what stands here: a script, a line of its own, or one that has named it. */
  get isPowerShell(): boolean {
    return this.runsPowerShell || this.place.hosts.has("powershell");
  }

  // ---- The pieces.

  word(listed: string, a: number, b: number, kind: string): void {
    if (oddCase(this.s.slice(a, b), listed)) this.e.flags.add("mixed_case");
    this.out.push({ k: "w", text: listed, a, b, known: true, kind });
    this.place.word(kind, listed);
    if (kind === "after net" && listed === "user") this.wantsUser = "known";
    if (kind === "files" || kind === "bare" || kind === "command") {
      const stem = stemOf(listed);
      this.programs.add(stem);
      this.setting = stem === "set";
      if (stem === "convertto-securestring") this.secret(a, b, "command");
    }
  }

  /** A word of a kind whose capitals say nothing. */
  part(listed: string, a: number, b: number, kind: string): void {
    this.out.push({ k: "w", text: listed, a, b, known: true, kind });
    this.place.word(kind, listed);
  }

  number(
    text: string,
    a: number,
    b: number,
    more: { listed?: boolean; known?: boolean } = {},
  ): void {
    this.out.push({ k: "n", text, a, b, known: false, ...more });
    this.place.digits();
  }

  blank(a: number, b: number): void {
    this.out.push({ k: "b", text: " ", a, b, known: false });
  }

  /** A fixed sign, whatever was typed for it. */
  mark(text: string, a: number, b: number): void {
    this.out.push({ k: "p", text, a, b, known: false });
    this.place.sign(text);
  }

  sign(a: number, b = a + 1): void {
    for (let i = a; i < b; i += 1) this.mark(this.s[i] as string, i, i + 1);
  }

  separator(a: number, b = a + 1): void {
    this.mark("\\", a, b);
  }

  redirect(text: string, a: number, b: number): void {
    this.out.push({ k: "p", text: ` ${text} `, a, b, known: false, redirect: true });
    this.place.redirect();
  }

  hole(make: Make, a: number, b: number, more: Partial<Token> = {}): void {
    this.out.push({ k: "h", text: null, a, b, known: true, make, ...more });
    this.place.hole(more.piece ?? "");
  }

  /** A placeholder that the act leaves out: the event's own names, which address, which SID. */
  who(make: Make, a: number, b: number): void {
    this.hole(make, a, b, { apart: { a, b, make } });
  }

  /** An unknown program, folder or file. */
  name(a: number, b: number, ending: "program" | "file" | null = null): void {
    const text = this.s.slice(a, b);
    const { endings } = this.e;
    if (ending !== null && endings.get(text.toLowerCase()) !== "program")
      endings.set(text.toLowerCase(), ending);
    this.hole((e) => e.name(text), a, b, { known: false, path: true });
  }

  unknown(a: number, b: number, more: Partial<Token> = {}): void {
    this.out.push({ k: "x", text: null, a, b, known: false, ...more });
    this.place.hole("");
  }

  // ---- What stands around a point.

  /** Whether something may begin at `i`. */
  starts(i: number): boolean {
    return i === 0 || /[\s"'=,;:(|&>@{[+!<]/.test(this.s[i - 1] as string);
  }

  /** Whether a word may end at `i`. */
  ends(i: number): boolean {
    return i >= this.s.length || !/[A-Za-z0-9_-]/.test(this.s[i] as string);
  }

  /** Whose name it is, when it is one of the event's; in a path, a profile's as well. */
  isOwn(text: string, inPath = false): "user" | "host" | "domain" | null {
    const l = text.toLowerCase();
    const { own } = this.e;
    if (own.users.has(l) || (inPath && own.profiles.has(l))) return "user";
    if (own.hosts.has(l)) return "host";
    if (own.domains.has(l)) return "domain";
    return null;
  }

  /** A name the event itself gives: never the list's word, whatever the list holds. */
  ownName(text: string, a: number, b: number, inPath = false): boolean {
    const kind = this.isOwn(text, inPath);
    if (kind === null) return false;
    const l = lower(text);
    if (
      l !== null &&
      (T.bare.has(l) ||
        T.command.has(l) ||
        T.path.has(l) ||
        this.place.named().some((t) => AFTER.get(t)?.has(l)))
    )
      this.e.flags.add("own_name_is_listed");
    if (kind === "domain") this.who(() => "<name>", a, b);
    else this.who((e) => e.numbered(kind, text), a, b);
    return true;
  }

  /** The switch at the head of `near`, as the list has it here: its kind and its spelling. */
  listedSwitch(near: string): readonly [string, string] | null {
    const m = /^(?:--?|\/)[A-Za-z?][A-Za-z0-9_.*-]*/.exec(near);
    if (m === null) return null;
    const l = m[0].toLowerCase();
    if (T.letter.has(l)) return ["letter", l];
    const operator = T.operator.get(l);
    if (operator !== undefined && this.place.allows("operator", operator))
      return ["operator", operator];
    for (const tool of this.place.named()) {
      const hit = TAKES.get(tool)?.get(l);
      if (hit !== undefined) return [`takes ${tool}`, hit];
    }
    for (const c of this.place.cmdlets) {
      const hit = PARAMS.get(c)?.get(l);
      if (hit !== undefined) return ["param", hit];
    }
    const hit = T.switch.get(l);
    return hit === undefined ? null : ["switch", hit];
  }

  /** Whether the last piece that is no blank and no quote is a switch, and which. */
  switchBefore(): string | null {
    const before = this.out.findLast(
      (t) => t.k !== "b" && !(t.k === "p" && /["']/.test(t.text ?? "")),
    );
    return before?.k === "w" && isSwitch(before.kind ?? "") ? before.text : null;
  }

  // ---- Values.

  /** The value of the name between `i` and `b`, which says that it is a secret, goes whole. */
  secret(i: number, b: number, names: Names): void {
    for (const { v, end } of secretValue(this, i, b, names)) this.tell(v, end, MARK);
  }

  /** Writes `text` for what stands between `v` and `end`, once the reading gets there. */
  tell(v: number, end: number, text: string): void {
    const at = this.told.findIndex((x) => x.v > v);
    this.told.splice(at < 0 ? this.told.length : at, 0, { v, end, text });
  }

  /** What was told of the stretch that begins at `i`, or of the rest of one that the reading is in. */
  toldAt(i: number): Jump | null {
    while (this.told[0] !== undefined && this.told[0].v <= i) {
      const x = this.told.shift() as Jump;
      if (x.end > i) return { ...x, v: i };
    }
    return null;
  }

  version(i: number, b: number, names: Names): void {
    const found = afterName(this, i, b, names);
    if (found === null) return;
    const near = this.s.slice(found.p, found.p + 64);
    const v = found.p + (/^\\{0,3}["']/.exec(near)?.[0].length ?? 0);
    const m = /^v?\d{1,10}(?:\.\d{1,10}){1,4}(?![\w.-])/i.exec(this.s.slice(v, v + 60));
    if (m !== null) this.tell(v, v + m[0].length, "<version>");
  }
}
