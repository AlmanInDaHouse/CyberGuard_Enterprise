import { expect, test } from "vitest";
import { filterEvent } from "../../src/filter/index.js";
import { PLAIN_KINDS, readList } from "./list.js";
import { FACTS } from "./support.js";

// SPEC-038, aifilter_ac_001: whether the filter and the checker take each word for the same thing. Hostile
// events of a seed meet a rare word seldom; here each word of the list stands where it could be taken for
// another. One line of each four is tried, which are others for each word.

const STEP = 4;

function refused(lines: Iterable<{ name: string; line: string }>): {
  names: string[];
  tried: number;
} {
  const names = new Set<string>();
  let tried = 0;
  let k = 0;
  for (const { name, line } of lines) {
    k += 1;
    if (k % STEP !== 0) continue;
    tried += 1;
    let reason: string;
    try {
      const r = filterEvent({ class_uid: 1007, activity_id: 1, process_command_line: line }, FACTS);
      reason = r.sent ? "" : r.reason;
    } catch {
      reason = "an exception";
    }
    if (reason !== "" && reason !== "too_long") names.add(`${name}: ${reason}`);
  }
  return { names: [...names].slice(0, 20), tried };
}

test("aifilter_ac_001 (closed): each word the list holds as several things, after five programs", () => {
  const W = readList();
  const kinds = new Map<string, Set<string>>();
  const put = (word: string, kind: string): void => {
    const low = word.toLowerCase();
    kinds.set(low, (kinds.get(low) ?? new Set()).add(kind));
  };
  for (const k of PLAIN_KINDS) if (k !== "tld") for (const w of Object.keys(W[k])) put(w, k);
  for (const t of [W.after, W.takes])
    for (const words of Object.values(t)) for (const w of Object.keys(words)) put(w, "a tool's");
  for (const w of [...W.common, ...Object.values(W.params).flatMap((x) => x.split(" "))])
    if (w !== "") put(`-${w}`, "a parameter");
  const several = [...kinds].filter(([, k]) => k.size > 1).map(([w]) => w);
  const second = [
    ...Object.keys(W.operator),
    ...Object.keys(W.after.net ?? {}),
    "-l -o -w",
    "dir",
    "12",
    "-Recurse",
    "-n",
  ];
  const programs = ["powershell ", "net ", "cmd /c ", "powershell Get-ChildItem ", "certutil "];
  function* lines(): Generator<{ name: string; line: string }> {
    for (const [k, w] of several.entries())
      for (const [p, program] of programs.entries())
        for (let i = k % 3; i < second.length; i += 3)
          yield {
            name: `word ${k} after program ${p}`,
            line: `${program}${w} ${second[i]} ${w}:${second[(i * 7 + k) % second.length]}`,
          };
  }
  const { names, tried } = refused(lines());
  expect(names).toEqual([]);
  expect(several.length).toBeGreaterThan(200);
  expect(tried).toBeGreaterThan(20_000);
});

test("aifilter_ac_001 (closed): each word that passes by itself, between two of each sign", () => {
  const W = readList();
  const alone = (
    ["domain", "number", "code", "share", "variable", "extension", "bare", "member"] as const
  )
    .flatMap((k) => Object.keys(W[k]))
    .concat(Object.keys(W.environment).map((w) => `%${w}%`));
  const signs = [..."/-=:(@,;'\"\\.*+$!#~[&", "--"];
  function* lines(): Generator<{ name: string; line: string }> {
    // One more for each sign, so that the words tried beside it are not the last one's.
    for (const [s, sign] of signs.entries())
      for (const [k, w] of alone.entries())
        yield { name: `word ${k} beside sign ${s}`, line: `x.exe ${sign}${w}${sign}` };
  }
  const { names, tried } = refused(lines());
  expect(names).toEqual([]);
  expect(tried).toBeGreaterThan(15_000);
});

test("aifilter_ac_001 (closed): a tool's word of one letter, glued to what stands before it, is no switch", () => {
  const W = readList();
  // Each line as many times as the lines that are passed over, so that each is tried.
  function* lines(): Generator<{ name: string; line: string }> {
    for (const [tool, words] of Object.entries(W.after))
      for (const w of Object.keys(words).filter((x) => x.length === 1))
        for (const lead of ["/", "-", "\\", ":", "."])
          for (const before of ["qzqz", "2222", "12", '"qz"', "", "a.exe", "%TEMP%"])
            for (const after of ["", " -u /b", " -a -b"])
              for (let k = 0; k < STEP; k += 1)
                yield {
                  name: `${tool} ${w} after ${lead}`,
                  line: `${tool} x ${before}${lead}${w}${after}`,
                };
  }
  const { names, tried } = refused(lines());
  expect(names).toEqual([]);
  expect(tried).toBeGreaterThan(500);
});
