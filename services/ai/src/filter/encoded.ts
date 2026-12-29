/** Base64 that PowerShell would run (SPEC-038 §Requirements F6). */
import type { Line } from "./line.js";
import { NotSent } from "./not-sent.js";
import { type Quote, closes, pastBracket, quoteAt } from "./quotes.js";
import { MARK } from "./values.js";

const isAscii = (c: number): boolean => (c >= 0x20 && c < 0x7f) || c === 9 || c === 10 || c === 13;
/** How much of a text ASCII has, blanks and line breaks among it. */
function readable(s: string): number {
  if (s.length === 0) return 0;
  let n = 0;
  for (let i = 0; i < s.length; i += 1) if (isAscii(s.charCodeAt(i))) n += 1;
  return n / s.length;
}

const read = (base64: string, chars: number, bytes: number): string => {
  const raw = Buffer.from(base64.slice(chars), "base64").subarray(bytes);
  return raw.subarray(0, raw.length & ~1).toString("utf16le");
};

/** The script of a base64 that the first filter has marks in, or null when none of it can be read. */
function markedScript(base64: string): string | null {
  const texts = base64.split(MARK).map((piece, k) => {
    if (piece === "") return "";
    if (k === 0) return read(piece, 0, 0);
    // After a mark the base64 may start anywhere inside a character.
    let best = "";
    let score = 0;
    for (let chars = 0; chars < 4; chars += 1)
      for (let bytes = 0; bytes < 2; bytes += 1) {
        const text = read(piece, chars, bytes);
        const now = readable(text);
        if (now > score) {
          best = text;
          score = now;
        }
      }
    return score > 0.7 ? best : MARK;
  });
  const all = texts.join("");
  if (all.replaceAll(MARK, "").length < 2 || readable(all) < 0.7) return null;
  return texts.join(MARK);
}

/** Whether .NET takes a text as base64, its blanks left out. */
const isBase64 = (s: string): boolean =>
  s.length > 0 && s.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(s);

/**
 * The argument that begins at `i`, after a switch that ends at `from`, as the program gets it: without its
 * quotes, and with what they hold, blanks and line breaks too. `end` is past its last character.
 */
function argument(r: Line, i: number, from: number): { text: string; end: number } {
  const { s } = r;
  // Of the quotes that are open, those that the switch did not stand in are the value's own.
  let least = r.quotes.at(from).length;
  let open: readonly Quote[] = [];
  for (let p = from; p <= i; p += 1)
    if (p === i || /["']/.test(s[p] as string)) {
      open = r.quotes.at(p);
      least = Math.min(least, open.length);
    }
  const outer = open.slice(0, least);
  let inner = open.at(least) ?? null;
  let text = "";
  let end = i;
  for (let p = i; p < s.length; p += 1) {
    if (s.startsWith(MARK, p)) {
      text += MARK;
      p += MARK.length - 1;
      end = p + 1;
      continue;
    }
    const c = s[p] as string;
    const q = quoteAt(r, p);
    if (q !== null) {
      if (inner !== null && closes(q, inner)) inner = null;
      else if (outer.some((x) => closes(q, x))) break;
      else if (inner === null) inner = q;
      continue;
    }
    if (inner === null && /[\s&|;<>,)\]}]/.test(c)) break;
    // A quote that nobody closes holds no more than its own line.
    if (c === "\n" && inner !== null && !s.includes(inner.sign, p)) break;
    // The backslashes of a quote are its own.
    if (c === "\\" && /^\\+["']/.test(s.slice(p, p + 9))) continue;
    text += c;
    end = p + 1;
  }
  return { text: text.replace(/\s+/g, ""), end };
}

/**
 * An encoded script at `i`, after a switch that ends at `from`: it is kept to be read as a field of its own.
 * Returns its end, or 0 when there is none. After PowerShell's own switch it is a script whatever it holds,
 * and one that cannot be read whole gives the event no text: a part of it would say what the rest does not.
 */
export function encoded(r: Line, i: number, from: number, isOwn: boolean): number {
  const { text, end } = argument(r, i, from);
  // A script that the first filter hid whole says so itself.
  if (text !== "" && text.replaceAll(MARK, "") === "") return 0;
  const isMarked = text.includes(MARK) && /^[A-Za-z0-9+/=]*$/.test(text.replaceAll(MARK, ""));
  if (isMarked) {
    // What is read of it is told beside a mark for each part that is not.
    const script = markedScript(text);
    if (script !== null) return keep(r, i, end, script);
    if (isOwn) throw new NotSent("filter_failed");
    return 0;
  }
  if (!isBase64(text)) {
    if (isOwn && text !== "") throw new NotSent("filter_failed");
    // The same for a program named in a row, when what follows can be nothing else.
    if (r.isPowerShell && isLikely(text)) throw new NotSent("filter_failed");
    return 0;
  }
  const script = read(text, 0, 0);
  // Other programs have such a switch: a script is told by two characters of ASCII side by side, which chance
  // does not give.
  if (!isOwn && (text.length < 8 || !/[\x20-\x7e]{2}/.test(script))) return 0;
  return keep(r, i, end, script);
}

function keep(r: Line, i: number, end: number, script: string): number {
  r.e.decoded.push(script);
  r.unknown(i, end, { alone: true });
  return end;
}

/** Whether a text has the length and the letters of a script in base64, and is no word. */
const isLikely = (s: string): boolean =>
  s.length >= 24 &&
  /^[A-Za-z0-9+/=]+$/.test(s) &&
  /[a-z]/.test(s) &&
  /[A-Z]/.test(s) &&
  /[0-9]/.test(s);

/**
 * A bracket at `i` where PowerShell's encoded script is waited for. One text alone in it is the script. More, or
 * one that something is done to, is a script that is made there and that nobody here can read whole.
 */
export function bracketedScript(r: Line, i: number, isOwn: boolean): void {
  if (!isOwn && !r.isPowerShell) return;
  const end = pastBracket(r, i, r.quotes.at(i));
  const inside = r.s.slice(i + 1, end - 1);
  const texts = inside.match(/\\{0,3}(["'])[A-Za-z0-9+/=\s]*\\{0,3}\1/g) ?? [];
  const isOne = texts.length === 1 && inside.trim() === texts[0];
  const isBare = texts.length === 0 && /^[A-Za-z0-9+/=\s]+$/.test(inside);
  if (isOne || isBare) return;
  if (isOwn || texts.some((x) => x.length >= 10)) throw new NotSent("filter_failed");
}
