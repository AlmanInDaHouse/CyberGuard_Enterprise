/** What one event has given so far, all its fields together: its numbers, its flags and its map. */
import { bucket, look } from "./characters.js";
import type { MapEntry } from "./index.js";
import { type Ending, resembles } from "./likeness.js";
import { NotSent } from "./not-sent.js";
import type { OwnNames } from "./own-names.js";

/** The highest number of a placeholder (SPEC-038 §Data contracts §3). */
const MAX_NUMBER = 999;
const LETTER = /[\p{L}\p{N}]/u;
export type Numbered = "user" | "host" | "address" | "sid" | "drive";

/** Lower case that keeps each character's place, so that places in one are places in the other. */
function lowerInPlace(s: string): string {
  const l = s.toLowerCase();
  return l.length === s.length ? l : s.replace(/[A-Z]/g, (c) => c.toLowerCase());
}

export class EventState {
  readonly flags = new Set<string>();
  readonly map: MapEntry[] = [];
  /** The scripts that its command line would run, decoded. */
  readonly decoded: string[] = [];
  /** The digits of its short numbers, and its one-letter switches, written so far. */
  digits = 0;
  letters = "";
  /** The unknown names that stand somewhere with an ending. */
  readonly endings = new Map<string, Ending>();
  private readonly numbers = new Map<Numbered, { last: number; of: Map<string, number> }>();
  private readonly names = new Map<string, string>();
  private readonly mine: readonly string[];
  private readonly mineInPaths: readonly string[];

  constructor(readonly own: OwnNames) {
    const order = (names: string[]): string[] =>
      names.filter((x) => x.length > 2).sort((a, b) => b.length - a.length);
    this.mine = order([...own.users, ...own.hosts, ...own.domains]);
    this.mineInPaths = order([...this.mine, ...own.profiles]);
  }

  /**
   * What of a text stands between the event's own names, each of them a whole word of it:
   * `alice-notes` and `roberto-notes` are one name.
   */
  between(s: string, inPath: boolean): string[] {
    const mine = inPath ? this.mineInPaths : this.mine;
    if (mine.length === 0) return [s];
    const l = lowerInPlace(s);
    const letter = (c: string | undefined): boolean => c !== undefined && LETTER.test(c);
    const found: [number, number][] = [];
    for (const m of mine)
      for (let i = l.indexOf(m); i >= 0; i = l.indexOf(m, i + 1)) {
        const end = i + m.length;
        if (!letter(l[i - 1]) && !letter(l[end]) && !found.some(([a, b]) => i < b && a < end))
          found.push([i, end]);
      }
    if (found.length === 0) return [s];
    found.sort((x, y) => x[0] - y[0]);
    const out: string[] = [];
    let p = 0;
    for (const [a, b] of found) {
      out.push(s.slice(p, a));
      p = b;
    }
    out.push(s.slice(p));
    return out;
  }

  /** A text without the event's own names, to describe it. */
  without(s: string, inPath = false): string {
    const rest = this.between(s, inPath).join("");
    return rest.trim() === "" ? s : rest;
  }

  /** `<name-n ...>`: an unknown program, folder or file. The same name keeps its number and its words. */
  name(text: string): string {
    const k = text.toLowerCase();
    const seen = this.names.get(k);
    if (seen !== undefined) return seen;
    const n = this.names.size + 1;
    if (n > MAX_NUMBER) throw new NotSent("too_long");
    const s = this.without(text, true).trim();
    const { kind, drawn } = look(s.replace(/\s+/g, ""));
    const like = resembles(s, this.endings.get(k));
    const made = `<name-${n} length=${bucket(s.length)} kind=${kind} random=${drawn ? "yes" : "no"}${like === null ? "" : ` like=${like}`}>`;
    this.names.set(k, made);
    return made;
  }

  /** The placeholder of a user, a computer, an address, a SID or a drive, by its order of appearance. */
  numbered(kind: Numbered, key: string, says = ""): string {
    let given = this.numbers.get(kind);
    if (given === undefined) {
      given = { last: 0, of: new Map() };
      this.numbers.set(kind, given);
    }
    const k = key.toLowerCase();
    let n = given.of.get(k);
    if (n === undefined) {
      n = given.last + 1;
      if (n > MAX_NUMBER) throw new NotSent("too_long");
      given.last = n;
      given.of.set(k, n);
    }
    return `<${kind}-${n}${says}>`;
  }

  /** Another name of one that has its number: a computer's, with its domain and without. */
  alias(kind: Numbered, key: string, other: string): void {
    const of = this.numbers.get(kind)?.of;
    const n = of?.get(key.toLowerCase());
    if (of !== undefined && n !== undefined) of.set(other.toLowerCase(), n);
  }
}
