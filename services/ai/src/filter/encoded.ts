/** Base64 that PowerShell would run (SPEC-038 §Requirements F6). */
import type { Line } from "./line.js";
import { MARK } from "./values.js";

/** How much of a text can be read as one. */
function readable(s: string): number {
  if (s.length === 0) return 0;
  let n = 0;
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if ((c >= 0x20 && c < 0x7f) || c === 9 || c === 10 || c === 13) n += 1;
  }
  return n / s.length;
}

const read = (base64: string, chars: number, bytes: number): string => {
  const raw = Buffer.from(base64.slice(chars), "base64").subarray(bytes);
  return raw.subarray(0, raw.length & ~1).toString("utf16le");
};

/** The script a base64 holds, or null when it holds none; a mark of the first filter stays a mark. */
export function decodeScript(base64: string): string | null {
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

/** An encoded script at `i`: it is kept to be read as a field of its own. Returns its end, or 0. */
export function encoded(r: Line, i: number): number {
  const m = /^(?:<redacted>|[A-Za-z0-9+/=_-])+/.exec(r.s.slice(i));
  if (m === null || m[0].length < 8) return 0;
  const text = decodeScript(m[0]);
  if (text === null) return 0;
  r.e.decoded.push(text);
  r.unknown(i, i + m[0].length, { alone: true });
  return i + m[0].length;
}
