/**
 * One event of Windows' log as its XML writes it, read by hand (SPEC-039 Amendment 2026-12-29, point 2).
 * The text is anybody's: it is read from its beginning to its end by the one form that Windows gives, and
 * anything else is no event. There is no document type, no declaration, no comment and no section in it.
 * Of the entities, only XML's own five and a character by its number are read, once, and nothing is
 * looked up.
 */

export interface LoggedEvent {
  provider: string;
  id: number;
  /** When the log wrote it, ISO 8601 in UTC. */
  written: string;
  data: ReadonlyMap<string, string>;
}

const NAMED: Readonly<Record<string, string>> = {
  lt: "<",
  gt: ">",
  amp: "&",
  quot: '"',
  apos: "'",
};

/** The text of a value, or `null` when it holds an entity that is none of those. */
function unescaped(value: string): string | null {
  if (/&(?!(?:lt|gt|amp|quot|apos|#\d{1,7}|#x[0-9a-fA-F]{1,6});)/.test(value)) return null;
  let good = true;
  const text = value.replace(/&(?:#x([0-9a-fA-F]+)|#(\d+)|([a-z]+));/g, (_, hex, decimal, name) => {
    if (name !== undefined) return NAMED[name as string] as string;
    const code = hex !== undefined ? Number.parseInt(hex, 16) : Number(decimal);
    if (code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) good = false;
    return good ? String.fromCodePoint(code) : "";
  });
  return good ? text : null;
}

const NAME = "[A-Za-z][A-Za-z0-9_:.-]{0,63}";
const ATTRIBUTES = `(?:\\s+${NAME}\\s*=\\s*(?:'[^'<]*'|"[^"<]*"))*`;
const OPEN = new RegExp(`<Event${ATTRIBUTES}\\s*>`, "y");
const ELEMENT = new RegExp(`<(${NAME})(${ATTRIBUTES})\\s*(?:/>|>([^<]*)</\\1\\s*>)`, "y");
const DATA = new RegExp(
  `<Data\\s+Name\\s*=\\s*(?:'(${NAME})'|"(${NAME})")\\s*(?:/>|>([^<]*)</Data\\s*>)`,
  "y",
);

/** Reads from the place where the last piece ended, and moves it past what it takes. */
class Reading {
  at = 0;
  constructor(private readonly text: string) {}
  take(piece: RegExp): RegExpExecArray | null {
    piece.lastIndex = this.at;
    const found = piece.exec(this.text);
    if (found !== null) this.at = piece.lastIndex;
    return found;
  }
  /** Blanks, and then exactly this. */
  word(word: string): boolean {
    this.blanks();
    if (!this.text.startsWith(word, this.at)) return false;
    this.at += word.length;
    return true;
  }
  blanks(): void {
    this.take(/\s*/y);
  }
}

const attribute = (attributes: string, name: string): string =>
  new RegExp(`\\s${name}\\s*=\\s*(?:'([^']*)'|"([^"]*)")`).exec(attributes)?.slice(1).join("") ??
  "";

/** The event, or `null` for anything that is not one whole event of that form. */
export function parseEvent(xml: string): LoggedEvent | null {
  const r = new Reading(xml);
  if (r.take(OPEN) === null || !r.word("<System>")) return null;
  let [provider, id, written] = ["", -1, ""];
  for (;;) {
    r.blanks();
    const element = r.take(ELEMENT);
    if (element === null) break;
    const [, name, attributes = "", value = ""] = element;
    if (name === "Provider") provider = attribute(attributes, "Name");
    if (name === "TimeCreated") written = attribute(attributes, "SystemTime");
    if (name === "EventID") id = /^\d{1,5}$/.test(value.trim()) ? Number(value) : -1;
  }
  if (!r.word("</System>") || provider === "" || id < 0 || !r.word("<EventData>")) return null;
  const data = new Map<string, string>();
  for (;;) {
    r.blanks();
    const element = r.take(DATA);
    if (element === null) break;
    const name = (element[1] ?? element[2]) as string;
    const value = unescaped(element[3] ?? "");
    // A name twice is two events in one, or somebody's hand.
    if (value === null || data.has(name)) return null;
    data.set(name, value);
  }
  if (!r.word("</EventData>") || !r.word("</Event>")) return null;
  r.blanks();
  return r.at === xml.length ? { provider, id, written, data } : null;
}

/** The longest event that is read. */
export const MOST_CHARACTERS = 1_000_000;

export type Piece =
  /** `place` counts the file's events from 1, whether or not they are understood. */
  { place: number; xml: string } | { place: number; tooLong: true };

/**
 * The events of a file. Each begins at `<Event`, at a line's start or behind what a collector wrote before
 * it, and may go on over several lines, since a command can hold a line's end. `other` hears of each line
 * that is of none.
 */
export function* eventsIn(text: string, other: () => void): Generator<Piece> {
  let place = 0;
  let at = 0;
  const begins = /<Event[\s>]/g;
  for (;;) {
    begins.lastIndex = at;
    const from = begins.exec(text)?.index ?? text.length;
    for (const line of text.slice(at, from).split("\n")) {
      // What stands before an event on its own line is a collector's.
      if (line.trim() !== "" && !(from < text.length && text.slice(at, from).endsWith(line)))
        other();
    }
    if (from === text.length) return;
    place += 1;
    const end = text.indexOf("</Event>", from);
    begins.lastIndex = from + 1;
    const next = begins.exec(text)?.index ?? text.length;
    if (end < 0 || end > next) {
      // It has no end of its own.
      yield { place, xml: text.slice(from, Math.min(next, from + MOST_CHARACTERS)) };
      at = next;
      continue;
    }
    at = end + "</Event>".length;
    yield at - from > MOST_CHARACTERS
      ? { place, tooLong: true }
      : { place, xml: text.slice(from, at) };
  }
}
