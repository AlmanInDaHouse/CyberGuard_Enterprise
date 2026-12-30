/** The scripts that a line holds in base64. */
import { ownNames } from "../src/filter/own-names.js";
import { readLine } from "../src/filter/read.js";
import { EventState } from "../src/filter/state.js";

/** Those that PowerShell would decode and run, as the filter finds them: none when it refuses the line. */
export function decodedIn(line: string, image: string): string[] {
  const event = { class_uid: 1007, activity_id: 1, image_file_name: image };
  try {
    return readLine(new EventState(ownNames(event)), line, { decode: true, image }).e.decoded;
  } catch {
    // The filter refuses the line whole, and nothing of it leaves.
    return [];
  }
}

const unpadded = (base64: string): string => base64.replace(/=+$/, "");

/** What of a script a base64 gives, whether it gives that base64 again, and how another is written there. */
export interface Held {
  script: string;
  isWhole: boolean;
  /** How much of it is text, less what is not: what stands beside a base64 and is none gives no text. */
  worth: number;
  encode(script: string): string;
}
/** With fewer characters no script is looked for, and with fewer than the second a word can give one of one
 *  byte a character by chance. */
const LEAST = 8;
const LEAST_NARROW = 16;

/**
 * The script that a base64 holds, of two bytes a character as PowerShell's switch takes one or of one, and
 * whoever would run it; or `null` when what it gives is no text. A line that
 * was cut has a part of one, which the filter refuses with its line: a file that keeps the line shows it.
 */
function heldIn(base64: string): Held | null {
  const raw = Buffer.from(base64, "base64");
  const of = (script: string, encoding: "utf16le" | "utf8"): Held => {
    const encode = (text: string): string => Buffer.from(text, encoding).toString("base64");
    const odd = script.replace(/[\x20-\x7e\t\r\n]/g, "").length;
    const isWhole = unpadded(encode(script)) === unpadded(base64);
    return { script, isWhole, worth: script.length - 5 * odd, encode };
  };
  const wide = raw.subarray(0, raw.length & ~1).toString("utf16le");
  const read = wide.replace(/[^\x20-\x7e\t\r\n]/g, "").length;
  if (wide.length >= 2 && read >= 0.7 * wide.length) return of(wide, "utf16le");
  const narrow = raw.toString("latin1");
  return base64.length >= LEAST_NARROW && /^[\x20-\x7e\t\r\n]+$/.test(narrow)
    ? of(narrow, "utf8")
    : null;
}

/** A base64 that holds a script: where it begins in the line, what it is, and what it holds. */
export interface Run {
  at: number;
  token: string;
  held: Held;
}

/**
 * Every base64 of a line that holds a script, in its order. Two of its signs part other things too, the folders
 * of a path and the words of a name, and `=` stands before a value: so of a run of its characters the part
 * that holds the most text is taken, and then what is left on each side is looked at.
 */
export function runsIn(line: string): Run[] {
  const found: Run[] = [];
  const look = (from: number, to: number): void => {
    if (to - from < LEAST) return;
    const signs = [...line.slice(from, to).matchAll(/[/_-]/g)].map((m) => from + m.index);
    const begins = [from, ...signs.map((x) => x + 1)];
    const ends = [...signs, to];
    let best: Run | null = null;
    for (const at of begins)
      for (const end of ends) {
        if (end - at < LEAST) continue;
        const token = line.slice(at, end);
        const held = heldIn(token);
        if (held !== null && held.worth > (best?.held.worth ?? Number.NEGATIVE_INFINITY))
          best = { at, token, held };
      }
    if (best === null) return;
    look(from, best.at);
    found.push(best);
    look(best.at + best.token.length, to);
  };
  for (const m of line.matchAll(/[A-Za-z0-9+/_-]+={0,2}/g)) look(m.index, m.index + m[0].length);
  return found;
}
