/**
 * What leaves of the stretches that the first filter hides (SPEC-038, aifilter_ac_004), told from the text
 * and its map alone: the text with its placeholders undone is laid over the line that was typed, and what
 * stands inside a hidden stretch and was no placeholder has left.
 */
import type { MapEntry } from "../../src/filter/index.js";
import type { Vector } from "./support.js";

const MARK = "<redacted>";
const IN_TEXT = /<[a-z][^<>]*>|%(?:WINDIR|PROGRAMFILES|PROGRAMDATA|PROFILE|TEMP|PUBLIC|VOLUME)%/g;
const WORDY = /[\p{L}\p{N}]/u;

export interface Leak {
  /** The line as it is in the vectors. */
  line: string;
  /** The stretch of it that the first filter hides, or of its script. */
  stretch: string;
  /** The runs of letters and digits of the stretch that the text says. */
  leaves: string[];
  whole: boolean;
}

/** The stretches of `line` that `expected` hides: its marks laid over the line. `null` when they do not fit. */
export function hidden(line: string, expected: string): [number, number][] | null {
  const parts = expected.split(MARK);
  if (parts.length === 1) return [];
  const failed = new Set<string>();
  const place = (k: number, from: number): [number, number][] | null => {
    if (k === parts.length) return [];
    if (failed.has(`${k}|${from}`)) return null;
    const p = parts[k] as string;
    if (k === 0) return line.startsWith(p) ? place(1, p.length) : null;
    if (k === parts.length - 1) {
      const at = line.length - p.length;
      return at >= from && line.endsWith(p) ? [[from, at]] : null;
    }
    for (let at = line.indexOf(p, from); at >= 0; at = line.indexOf(p, at + 1)) {
      const rest = place(k + 1, at + p.length);
      if (rest !== null) return [[from, at], ...rest];
    }
    failed.add(`${k}|${from}`);
    return null;
  };
  return place(0, 0);
}

/**
 * The places of `raw` that a field of the text says in clear. The two strings differ in little (a case, a
 * caret, the order of some switches), so the longest common run of characters lays one over the other.
 */
function clearPlaces(raw: string, value: string, map: MapEntry[]): Set<number> {
  let undone = "";
  const isClear: boolean[] = [];
  let p = 0;
  let k = 0;
  const add = (s: string, clear: boolean): void => {
    undone += s;
    for (let i = 0; i < s.length; i += 1) isClear.push(clear);
  };
  for (const m of value.matchAll(IN_TEXT)) {
    add(value.slice(p, m.index), true);
    add(map[k]?.original ?? "", false);
    k += 1;
    p = m.index + m[0].length;
  }
  add(value.slice(p), true);
  const same = (i: number, j: number): boolean =>
    undone[i] === raw[j] || undone[i]?.toLowerCase() === raw[j]?.toLowerCase();
  const places = new Set<number>();
  const take = (i: number, j: number): void => {
    if (isClear[i] === true) places.add(j);
  };
  let from = 0;
  while (from < undone.length && from < raw.length && same(from, from)) {
    take(from, from);
    from += 1;
  }
  let [a, b] = [undone.length, raw.length];
  while (a > from && b > from && same(a - 1, b - 1)) {
    a -= 1;
    b -= 1;
    take(a, b);
  }
  const [rows, columns] = [a - from, b - from];
  if (rows === 0 || columns === 0) return places;
  const width = columns + 1;
  const best = new Uint16Array((rows + 1) * width);
  const at = (i: number, j: number): number => best[i * width + j] as number;
  for (let i = rows - 1; i >= 0; i -= 1)
    for (let j = columns - 1; j >= 0; j -= 1)
      best[i * width + j] = same(from + i, from + j)
        ? 1 + at(i + 1, j + 1)
        : Math.max(at(i + 1, j), at(i, j + 1));
  for (let i = 0, j = 0; i < rows && j < columns; )
    if (same(from + i, from + j)) {
      take(from + i, from + j);
      i += 1;
      j += 1;
    } else if (at(i + 1, j) >= at(i, j + 1)) i += 1;
    else j += 1;
  return places;
}

/** What of [a, b) stands in clear, in its runs. */
function runs(raw: string, places: Set<number>, a: number, b: number): string[] {
  const found: string[] = [];
  let run = "";
  for (let i = a; i <= b; i += 1) {
    const c = raw[i] ?? "";
    if (i < b && places.has(i) && WORDY.test(c)) run += c;
    else if (run !== "") {
      found.push(run);
      run = "";
    }
  }
  return found;
}

export interface Laid {
  leaks: Leak[];
  /** How many stretches were judged. */
  stretches: number;
  /** Whether the vector's own marks fit its line. */
  fits: boolean;
}

/** What leaves of a vector's hidden stretches, in the text that its line gives as typed. */
export function leaksOf(v: Vector, text: string, map: MapEntry[]): Laid {
  const spans = hidden(v.line, v.expected);
  if (spans === null) return { leaks: [], stretches: 0, fits: false };
  const valueIn = (key: string): string | null =>
    text
      .split("\n")
      .find((l) => l.startsWith(`${key}: `))
      ?.slice(key.length + 2) ?? null;
  const own = (key: string): MapEntry[] => map.filter((m) => m.field === key);
  const typed = clearPlaces(v.line, valueIn("command_line") ?? "", own("command_line"));
  const script = valueIn("decoded");
  const encoded = /[-/]e(?:c|n[a-z]*)?["']?\s+["']?((?:[A-Za-z0-9+/=]){12,})/i.exec(v.line);
  const leaks: Leak[] = [];
  let stretches = 0;
  const judge = (raw: string, places: Set<number>, a: number, b: number): void => {
    const letters = [...raw.slice(a, b)].filter((c) => WORDY.test(c)).length;
    if (letters === 0) return;
    stretches += 1;
    const leaves = runs(raw, places, a, b);
    if (leaves.length === 0) return;
    leaks.push({
      line: v.line,
      stretch: raw.slice(a, b),
      leaves,
      whole: leaves.join("").length >= letters,
    });
  };
  for (const [a, b] of spans) {
    if (b <= a) continue;
    judge(v.line, typed, a, b);
    if (encoded === null || script === null) continue;
    const from = encoded.index + encoded[0].length - (encoded[1] as string).length;
    if (a < from || b > from + (encoded[1] as string).length) continue;
    // Four characters of base64 are three bytes, and two bytes are a character of the script.
    const read = Buffer.from(encoded[1] as string, "base64").toString("utf16le");
    judge(
      read,
      clearPlaces(read, script, own("decoded")),
      Math.floor(((a - from) * 6) / 16),
      Math.min(read.length, Math.ceil(((b - from) * 6) / 16)),
    );
  }
  return { leaks, stretches, fits: true };
}
