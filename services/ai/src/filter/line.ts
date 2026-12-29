/**
 * One text while it is read: its pieces so far, what may stand at this point, and what a name just read
 * says of the value that follows it (SPEC-038 §Requirements F5).
 */
import { clean, oddCase } from "./characters.js";
import { Command, type Shell, namesRunKey } from "./command.js";
import { Ends } from "./ends.js";
import { MAX_READ, MAX_WRITTEN, NotSent } from "./not-sent.js";
import { Place, isSwitch, stemOf, toolOf } from "./place.js";
import { RUNNABLE, VERBS } from "./programs.js";
import { OpenQuotes, type Quote } from "./quotes.js";
import { type Names, type Spared, afterName, secretValue, valueAfter } from "./secrets.js";
import type { EventState } from "./state.js";
import { MARK } from "./values.js";
import { AFTER, PARAMS, T, TAKES, lower, programFile } from "./words.js";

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

/** The shell that a program is, by its path. */
const shellOf = (image: string | null): Shell | null => {
  const tool = toolOf(stemOf(image?.split(/[\\/]/).at(-1) ?? ""));
  return tool === "powershell" || tool === "cmd" || tool === "bash" ? tool : null;
};

/** A reading to come back to, when what was tried is none. */
interface Saved {
  pieces: number;
  place: Place;
  last: Token | undefined;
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
  readonly command: Command;
  readonly out: Token[] = [];
  /** The last piece that is no blank and no quote. */
  private last: Token | undefined;
  /** After a switch for an encoded script: the place past it, in how many quotes, and whether it is PowerShell's own. */
  wantsEncoded: { from: number; depth: number; isOwn: boolean } | null = null;
  /** What the names read so far say of what follows them, in the order of the line. */
  private readonly told: Jump[] = [];
  /** Where the path begins that is read: a quote right before it holds what follows it too. */
  pathFrom = 0;
  /** Where something begins though it is glued to what stands before it: past cmd's `/c`. */
  gluedAt = -1;
  /** A script of PowerShell's, and not a line that a program gets. */
  readonly isScript: boolean;
  readonly quotes = new OpenQuotes(this);
  /** Where a thing of the line ends. */
  readonly ends: Ends;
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
    this.isScript = tools.includes("powershell");
    this.command = new Command(tools, shellOf(image));
    this.ends = new Ends(this);
  }

  /** Whether PowerShell reads what stands here: a script, a line of its own, or a command that has named it. */
  get isPowerShell(): boolean {
    return this.isScript || this.command.reads("powershell");
  }
  get isCmd(): boolean {
    return !this.isScript && this.command.reads("cmd");
  }
  get isBash(): boolean {
    return this.command.reads("bash");
  }

  // ---- The reading.

  /** It is at `i`. */
  arrive(i: number): void {
    this.command.depth = this.ends.depth(i);
  }
  /** At `i` stands a sign or a line break: when it ends the command that is read, what that one said goes. */
  endCommand(i: number): void {
    if (!this.ends.isCommands(i)) return;
    const depth = this.ends.depth(i);
    this.command.end(depth, this.s[i] as string);
    // A break right after the switch for a script is a blank before it.
    if (!this.ends.isBreak(i) && (this.wantsEncoded?.depth ?? -1) >= depth)
      this.wantsEncoded = null;
    this.ends.changed(i + 1);
  }
  /** After a switch that takes an account: `known`, or `unknown` after any other program. */
  get wantsUser(): "known" | "unknown" | null {
    if (this.command.says("known account next")) return "known";
    return this.command.says("account next") ? "unknown" : null;
  }
  set wantsUser(user: "known" | "unknown" | null) {
    this.command.unsay("known account next");
    this.command.unsay("account next");
    if (user !== null) this.command.say(user === "known" ? "known account next" : "account next");
  }
  save(): Saved {
    return { pieces: this.out.length, place: this.place.copy(), last: this.last };
  }
  goBack({ pieces, place, last }: Saved): void {
    this.out.length = pieces;
    this.place = place;
    this.last = last;
  }

  // ---- The pieces.

  private put(t: Token): void {
    this.out.push(t);
    const isSwitched = t.piece === "<switch>" || (t.k === "w" && isSwitch(t.kind as string));
    // An argument, whatever its first piece is: the sign of a path too.
    const isPiece = t.k === "p" ? /^[^"'&|;<>,:=)\]}]$/.test(t.text ?? "") : t.k !== "b";
    if (isPiece && !this.isAfter(t.a, /[^\s"']/)) this.command.argument(isSwitched);
    if (t.k !== "b" && !(t.k === "p" && /["']/.test(t.text ?? ""))) this.last = t;
  }

  word(listed: string, a: number, b: number, kind: string): void {
    if (oddCase(this.s.slice(a, b), listed)) this.e.flags.add("mixed_case");
    this.put({ k: "w", text: listed, a, b, known: true, kind });
    this.place.word(kind, listed);
    const low = listed.toLowerCase();
    if (kind === "after net" && listed === "user") this.wantsUser = "known";
    if (kind === "files" || kind === "bare" || kind === "command") {
      const stem = stemOf(listed);
      // The quotes that close right after a program are its own.
      const rest = this.s.slice(b, b + 80);
      this.command.program(stem, rest, /^\\{0,3}["']/.test(rest));
      this.ends.changed(b);
      if (stem === "convertto-securestring") this.secret(a, b, "command");
    } else if (isSwitch(kind)) this.command.switched(low);
    else if (kind === "member") this.command.member(low);
    else {
      this.command.word(low);
      this.ends.changed(b);
    }
  }

  /** A word of a kind whose capitals say nothing. */
  part(listed: string, a: number, b: number, kind: string): void {
    if (listed === "%COMSPEC%") {
      this.command.word("%comspec%");
      this.ends.changed(b);
    }
    this.put({ k: "w", text: listed, a, b, known: true, kind });
    this.place.word(kind, listed);
  }

  number(
    text: string,
    a: number,
    b: number,
    more: { listed?: boolean; known?: boolean } = {},
  ): void {
    this.put({ k: "n", text, a, b, known: false, ...more });
    this.place.digits();
  }

  blank(a: number, b: number): void {
    this.put({ k: "b", text: " ", a, b, known: false });
  }

  /** A fixed sign, whatever was typed for it. */
  mark(text: string, a: number, b: number): void {
    this.put({ k: "p", text, a, b, known: false });
    this.place.sign(text);
  }

  sign(a: number, b = a + 1): void {
    for (let i = a; i < b; i += 1) this.mark(this.s[i] as string, i, i + 1);
  }

  separator(a: number, b = a + 1): void {
    this.mark("\\", a, b);
  }

  redirect(text: string, a: number, b: number): void {
    this.put({ k: "p", text: ` ${text} `, a, b, known: false, redirect: true });
    this.place.redirect();
  }

  hole(make: Make, a: number, b: number, more: Partial<Token> = {}): void {
    this.put({ k: "h", text: null, a, b, known: true, make, ...more });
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
    this.put({ k: "x", text: null, a, b, known: false, ...more });
    this.place.hole("");
  }

  // ---- What stands around a point.

  /** Whether something may begin at `i`. */
  starts(i: number): boolean {
    return !this.isAfter(i, /[^\s"'=,;:(|&>@{[+!<]/);
  }
  /** Whether what begins at `i` stands right after one of these characters, and is not parted from it. */
  isAfter(i: number, characters: RegExp): boolean {
    return i > 0 && i !== this.gluedAt && characters.test(this.s[i - 1] as string);
  }

  /** Whether a word may end at `i`. */
  endsWord(i: number): boolean {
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
    if (T.letter.has(l)) return [this.place.isCmdsRun(l) ? "switch" : "letter", l];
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
    const { last } = this;
    return last?.k === "w" && isSwitch(last.kind ?? "") ? last.text : null;
  }

  // ---- Values.

  /**
   * The value of the name between `i` and `b`, which says that it is a secret, goes whole, unless what
   * begins at its first character is `spared`.
   */
  secret(i: number, b: number, names: Names, spared?: Spared): void {
    for (const { v, end } of secretValue(this, i, b, names, spared)) this.tell(v, end, MARK);
  }
  /** What begins at `from` goes, being a secret's value after its sign; `holder` is the quote at `at` that holds it. */
  secretFrom(from: number, holder: Quote | null, at: number): void {
    for (const { v, end } of valueAfter(this, from, holder, at)) this.tell(v, end, MARK);
  }
  /**
   * Whether what cmd's `set` or its `for` holds from `v` on begins as a command does: by a program of the list, by
   * a file that runs, or by a verb of cmd's with what it takes, whatever sign stands before.
   */
  runsAt(v: number): boolean {
    const near = this.s.slice(v, v + 300).replace(/^[\s@("'\\]*(?:\/[ckr] *)?["']?/i, "");
    const word = /^[^\s"'&|;<>(),=]+/.exec(near)?.[0] ?? "";
    if (RUNNABLE.test(word) || programFile(word.split(/[\\/]/).at(-1) as string) !== undefined)
      return true;
    return VERBS.has(word.toLowerCase()) && /^[ /\\.]+[^\s&|;<>"']/.test(near.slice(word.length));
  }
  /** Whether Windows runs the values that the line names, whatever they are called: a key that it runs from is named. */
  get runsValues(): boolean {
    this.isRunKey ??= namesRunKey(this.s);
    return this.isRunKey;
  }
  private isRunKey: boolean | null = null;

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
