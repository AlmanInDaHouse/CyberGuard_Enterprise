/** Reading the characters of a text, and saying what an unknown one is made of (SPEC-038 §Data contracts §3). */

/** The text as it is read, each character with its place in the original. */
export interface Cleaned {
  s: string;
  at: number[];
}

/**
 * What shows nothing is taken out, a blank of any alphabet is a blank, `^` and the backtick go. Each
 * leaves its flag.
 */
export function clean(raw: string, flags: Set<string>): Cleaned {
  let s = "";
  const at: number[] = [];
  for (let i = 0; i < raw.length; ) {
    const code = raw.codePointAt(i) as number;
    const size = code > 0xffff ? 2 : 1;
    const c = String.fromCodePoint(code);
    let take = c;
    if (code >= 0x20 && code < 0x7f) {
      if (c === "^" || c === "`") {
        take = "";
        if (/[A-Za-z0-9]/.test(raw[i + 1] ?? "")) flags.add("caret_or_backtick");
      }
    } else if (c === "\n" || c === "\r") {
      take = c === "\r" && raw[i + 1] === "\n" ? "" : "\n";
    } else if (c === "\t") {
      take = " ";
    } else if (
      /[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}]/u.test(c) ||
      [0x115f, 0x1160, 0x3164, 0xffa0, 0x34f].includes(code) ||
      (code >= 0xfe00 && code <= 0xfe0f)
    ) {
      take = "";
      flags.add("hidden_characters");
    } else if (/\p{Z}/u.test(c)) {
      take = " ";
      flags.add("hidden_characters");
    } else if (code >= 0x2018 && code <= 0x201b) take = "'";
    else if (code >= 0x201c && code <= 0x201f) take = '"';
    else if (code >= 0x2010 && code <= 0x2015) take = "-";
    else if (
      (/\p{L}/u.test(c) && !/\p{Script=Latin}/u.test(c)) ||
      (code >= 0xff00 && code <= 0xffef) ||
      code > 0xffff
    )
      flags.add("non_latin");
    for (let k = 0; k < take.length; k += 1) at.push(i);
    s += take;
    i += size;
  }
  at.push(raw.length);
  return { s, at };
}

const BUCKETS: readonly (readonly [number, string])[] = [
  [4, "1-4"],
  [8, "5-8"],
  [16, "9-16"],
  [32, "17-32"],
  [64, "33-64"],
  [128, "65-128"],
];
/** A length, in steps. */
export const bucket = (n: number): string => BUCKETS.find(([max]) => n <= max)?.[1] ?? "129+";

function entropy(s: string): number {
  const seen = new Map<string, number>();
  let n = 0;
  for (const c of s) {
    seen.set(c, (seen.get(c) ?? 0) + 1);
    n += 1;
  }
  let h = 0;
  for (const k of seen.values()) h -= (k / n) * Math.log2(k / n);
  return h;
}

/**
 * Whether its longest piece without a blank looks drawn at random: by how often capitals and digits
 * begin again, by a run of consonants no word has, or by how evenly its characters fall.
 */
function looksDrawn(s: string): boolean {
  const piece = s.split(/\s+/).reduce((a, b) => (b.length > a.length ? b : a), "");
  const n = piece.length;
  if (n < 9) return false;
  let changes = 0;
  for (let i = 1; i < n; i += 1)
    if (/[a-z][A-Z]|[A-Za-z][0-9]|[0-9][A-Za-z]/.test(piece.slice(i - 1, i + 1))) changes += 1;
  if (changes / n > 0.28 || /[bcdfghjklmnpqrstvwxz]{6}/i.test(piece)) return true;
  return (
    n >= 24 && /[0-9]/.test(piece) && entropy(piece) > (/^[0-9a-f]+$/i.test(piece) ? 3.2 : 4.2)
  );
}

/** How long, what of, and whether it looks drawn at random. Nothing of its content. */
export function look(s: string): { length: string; kind: string; drawn: boolean } {
  const n = s.length;
  let kind = "symbols";
  if (/^\p{L}+$/u.test(s)) kind = "letters";
  else if (/^[0-9][0-9 .,:()/+-]*$/.test(s)) kind = "digits";
  else if (n >= 8 && /^(?:0x)?[0-9a-f]+$/i.test(s)) kind = "hex";
  else if (
    n >= 16 &&
    /^[A-Za-z0-9+/_-]+={0,2}$/.test(s) &&
    /[a-z]/.test(s) &&
    /[A-Z]/.test(s) &&
    /[0-9+/=]/.test(s)
  )
    kind = "base64";
  else if (/^[\p{L}\p{N}_-]+$/u.test(s)) kind = "mixed";
  if (kind === "letters" && n >= 40 && /[a-z]/.test(s) && /[A-Z]/.test(s)) kind = "base64";
  return { length: bucket(n), kind, drawn: kind !== "digits" && looksDrawn(s) };
}

/** `<text ...>`, for a text nobody knows. */
export function describe(raw: string): string {
  const { length, kind, drawn } = look(raw.trim());
  return `<text length=${length} kind=${kind} entropy=${drawn ? "high" : "low"}>`;
}

const letters = (s: string): string => s.replace(/\.[A-Za-z0-9]+$/, "").replace(/[^A-Za-z]/g, "");

/** Whether a word's capitals fall as no name's do: `PoWeRsHeLl`, not `PowerShell` or `POWERSHELL`. */
export function oddCase(typed: string, listed: string): boolean {
  const t = letters(typed);
  if (
    typed === listed ||
    t === t.toLowerCase() ||
    t === t.toUpperCase() ||
    /^[A-Z][a-z]+$/.test(t) ||
    letters(listed) === t
  )
    return false;
  const humps = t.match(/[A-Z]+[a-z]*|[a-z]+/g) ?? [];
  return /^[a-z][A-Z]/.test(t) || (humps.length >= 3 && t.length / humps.length < 3);
}
