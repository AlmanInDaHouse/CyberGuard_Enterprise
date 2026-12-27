/**
 * How near two names are. The filter says with it which program a name imitates, and the list's build
 * leaves out of the names that can be imitated every one that a person's name is near.
 */

/** The least changes from `a` to `b` (a letter more, less, changed, or two in the other order), or `max + 1`. */
export function distance(a: string, b: string, max: number): number {
  if (Math.abs(a.length - b.length) > max) return max + 1;
  let beforeLast: number[] = [];
  let last = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i += 1) {
    const row = [i];
    let best = i;
    for (let j = 1; j <= b.length; j += 1) {
      let v = Math.min(
        (last[j] as number) + 1,
        (row[j - 1] as number) + 1,
        (last[j - 1] as number) + (a[i - 1] === b[j - 1] ? 0 : 1),
      );
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1])
        v = Math.min(v, (beforeLast[j - 2] as number) + 1);
      row.push(v);
      if (v < best) best = v;
    }
    if (best > max) return max + 1;
    beforeLast = last;
    last = row;
  }
  return last[b.length] as number;
}

/** The letters that the signs somebody writes in their place stand for. */
export const straight = (s: string): string =>
  s
    .replaceAll("rn", "m")
    .replaceAll("vv", "w")
    .replace(/0/g, "o")
    .replace(/[1|]/g, "l")
    .replace(/3/g, "e")
    .replace(/5/g, "s")
    .replace(/4/g, "a");

/** A set of a word's characters, to leave out at once what cannot be near. */
const marks = (s: string): number => {
  let m = 0;
  for (let i = 0; i < s.length; i += 1) m |= 1 << (s.charCodeAt(i) & 31);
  return m;
};
const ones = (m: number): number => {
  let n = 0;
  for (let x = m; x !== 0; x &= x - 1) n += 1;
  return n;
};

/** Finds, among `words` ([name without its ending, word]), the one nearest to a name. */
export function nearest(
  words: Iterable<readonly [string, string]>,
): (name: string) => string | null {
  const byLength = new Map<number, [string, string, number][]>();
  const same = new Map<string, string>();
  for (const [stem, word] of words) {
    let row = byLength.get(stem.length);
    if (row === undefined) {
      row = [];
      byLength.set(stem.length, row);
    }
    row.push([stem, word, marks(stem)]);
    if (!same.has(straight(stem))) same.set(straight(stem), word);
  }
  return (name) => {
    const s = name.toLowerCase();
    if (s.length < 5 || s.length > 64) return null;
    const written = same.get(straight(s));
    if (written !== undefined) return written;
    const max = s.length >= 9 ? 2 : 1;
    const mine = marks(s);
    let best = max + 1;
    let word: string | null = null;
    for (let n = s.length - max; n <= s.length + max; n += 1) {
      // A name of five letters that lacks one is near too many words.
      if (n > s.length && s.length === 5) continue;
      for (const [stem, listed, m] of byLength.get(n) ?? []) {
        if (ones(mine ^ m) > 2 * (best - 1)) continue;
        const d = distance(s, stem, best - 1);
        if (d < best) {
          best = d;
          word = listed;
        }
        if (best === 1) return word;
      }
    }
    return word;
  };
}
