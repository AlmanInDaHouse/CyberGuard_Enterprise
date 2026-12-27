import { expect, test } from "vitest";
import { whyNotClosed } from "../../src/closed/index.js";
import { type Leak, hidden, leaksOf } from "./leaks.js";
import { PLAIN_KINDS, readList } from "./list.js";
import { fixture, sent, shell, told, vectors } from "./support.js";

// SPEC-038, aifilter_ac_004: the first filter's vectors as typed, as if that filter did not exist. The
// fixture leaks.json holds, line by line, what leaves of the stretches that it hides; each was read by eye
// against ADR-0024's *Evidence* and marked as a part of a planted password or not. A new list that lets out
// another one, or one fewer, fails here: the fixture is then read again, and not made again.

interface Expected extends Leak {
  part_of_a_password: boolean;
}
const EXPECTED = fixture<Expected[]>("leaks.json");

test("aifilter_ac_004 (the first filter's vectors): every text is closed", () => {
  const open: string[] = [];
  const list = vectors();
  for (const [k, v] of list.entries())
    for (const [what, line] of [
      ["as typed", v.line],
      ["as the first filter leaves it", v.expected],
    ] as const) {
      try {
        if (whyNotClosed(sent(shell(line)).text) !== null) open.push(`vector ${k}, ${what}`);
      } catch (error) {
        open.push(`vector ${k}, ${what} (${told(error)})`);
      }
    }
  expect(open).toEqual([]);
  expect(list.length).toBeGreaterThan(1000);
});

test("aifilter_ac_004 (the first filter's vectors): what leaves of the hidden stretches is what is written", () => {
  const found: Leak[] = [];
  const unfit: number[] = [];
  let stretches = 0;
  const list = vectors();
  for (const [k, v] of list.entries()) {
    if (!v.redacted) continue;
    const { text, map } = sent(shell(v.line));
    const laid = leaksOf(v, text, map);
    if (!laid.fits) unfit.push(k);
    stretches += laid.stretches;
    found.push(...laid.leaks);
  }
  expect(unfit).toEqual([]);
  // Every stretch was judged; the vectors have more than one in many lines.
  expect(stretches).toBeGreaterThan(1500);

  const key = (x: Leak): string => JSON.stringify([x.line, x.stretch, x.leaves, x.whole]);
  const vectorOf = (x: Leak): string => `vector ${list.findIndex((v) => v.line === x.line)}`;
  const wanted = EXPECTED.map(key);
  const got = found.map(key);
  expect(
    found.filter((x) => !wanted.includes(key(x))).map(vectorOf),
    "it leaves and is not written",
  ).toEqual([]);
  expect(
    EXPECTED.filter((x) => !got.includes(key(x))).map(vectorOf),
    "it is written and does not leave",
  ).toEqual([]);
  expect(found.length).toBe(EXPECTED.length);
});

test("aifilter_ac_004 (the first filter's vectors): what is written lets no planted password out", () => {
  const W = readList();
  const listed = new Set(
    [...PLAIN_KINDS.map((k) => W[k]), ...Object.values(W.after), ...Object.values(W.takes)].flatMap(
      (t) => Object.keys(t).map((w) => w.toLowerCase().replace(/^[-/.$]+/, "")),
    ),
  );
  const named = (list: Expected[]): string[] => list.map((x) => `leak ${EXPECTED.indexOf(x)}`);
  // Each part is a number of up to three digits or a word of the list, and nothing else.
  expect(
    named(
      EXPECTED.filter(
        (x) => !x.leaves.every((l) => /^\d{1,3}$/.test(l) || listed.has(l.toLowerCase())),
      ),
    ),
  ).toEqual([]);
  const whole = EXPECTED.filter((x) => x.whole);
  expect(named(whole.filter((x) => x.part_of_a_password))).toEqual([]);
  expect(whole.map((x) => x.stretch).sort()).toEqual(["reset", "start"]);
  const ofPasswords = EXPECTED.filter((x) => x.part_of_a_password);
  expect(ofPasswords.map((x) => x.leaves.join(" "))).toEqual(Array.from({ length: 7 }, () => "2"));
  expect(
    named(ofPasswords.filter((x) => !/^Hunter[\s^]+2$/.test(x.stretch))),
    "the digit is the password's after its blank",
  ).toEqual([]);
  const rest = EXPECTED.filter((x) => !x.whole && !x.part_of_a_password);
  expect(rest.map((x) => x.leaves.join(" ")).sort()).toEqual(["add", "exe", "exe", "exe", "txt"]);
});

test("aifilter_ac_004 (the first filter's vectors): the reading of a leak finds one where there is one", () => {
  // The judge is tried with texts of its own, so that it cannot pass over a filter that lets everything out.
  const line = "tool.exe --password Hunter2 /all";
  const v = { group: "", line, expected: "tool.exe --password <redacted> /all", redacted: true };
  const read = (text: string, map: { field: string; placeholder: string; original: string }[]) =>
    leaksOf(v, `class: process\ncommand_line: ${text}`, map).leaks.map((l) => [
      l.whole,
      ...l.leaves,
    ]);
  const mark = (original: string) => ({
    field: "command_line",
    placeholder: "<redacted>",
    original,
  });
  expect(read(line, [])).toEqual([[true, "Hunter2"]]);
  expect(read("tool.exe --password <redacted> /all", [mark("Hunter2")])).toEqual([]);
  expect(read("tool.exe --password <redacted>2 /ALL", [mark("Hunter")])).toEqual([[false, "2"]]);
  expect(hidden("a b c", "a <redacted> d")).toBeNull();
  // And over the vectors: each line as if nothing were filtered.
  // A line where somebody typed a mark is left out: with no map nothing says that it is not the filter's.
  const judged = vectors().filter((x) => x.redacted && !/<[a-z]/.test(x.line));
  const blind = judged.flatMap((x, k) => {
    const laid = leaksOf(x, `command_line: ${x.line.replace(/[\r\n]/g, " ")}`, []);
    return laid.stretches > 0 && laid.leaks.length === 0 ? [`case ${k}`] : [];
  });
  expect(blind).toEqual([]);
  expect(judged.length).toBeGreaterThan(600);
});
