import { randomInt } from "node:crypto";
import { expect, test } from "vitest";
import { FIXED_SEED } from "./hostile-seeds.js";
import { PLACES, isApart, runPlanted } from "./planted.js";
import { clear, fixture, says, shell, wrong } from "./support.js";

// SPEC-038, aifilter_ac_001: what is hidden is what is a secret, and what runs is told. The hostile events of the
// other files say that nothing leaves the closed language; these say that a listed word does not leave from where
// a secret stands, and that no command is lost in silence. A failure says the kind of place, the seed and the
// event's number, and never its line.
const COUNT = 20_000;
const seeds = (): number[] => [
  FIXED_SEED,
  Number(process.env.AIFILTER_SEED ?? randomInt(1, 2 ** 31)),
];

test("aifilter_ac_001 (planted): a listed word where a secret stands is not told", () => {
  for (const seed of seeds()) {
    const r = runPlanted(seed, "secrets", COUNT);
    expect(r.faults).toEqual([]);
    expect(r.sent).toBeGreaterThan(0.99 * COUNT);
  }
  expect(PLACES.secrets).toBeGreaterThan(30);
});

/** A line, another behind it in which a word is a secret, and whether the first one leaves the second to itself. */
interface Behind {
  name: string;
  line: string;
  secret: string;
  word: string;
  apart: boolean;
  /** What CI found; the rest are its neighbours. */
  found?: true;
}

test("aifilter_ac_001 (planted): a hostile line that says the planted word is known by what it reads, not by how it is typed", () => {
  const cases = fixture<Behind[]>("planted-behind.json");
  expect(wrong(cases, (c) => isApart(c.line, c.word) === c.apart)).toEqual([]);
  // The filter bears it out: the word is told with one of those lines before the secret, and never of the secret alone.
  const tells = (typed: string, word: string): boolean => says(clear(typed, shell(typed)), word);
  expect(wrong(cases, (c) => tells(`${c.line} & ${c.secret}`, c.word) !== c.apart)).toEqual([]);
  expect(wrong(cases, (c) => !tells(c.secret, c.word))).toEqual([]);
});

test("aifilter_ac_001 (planted): the same behind a hostile line, when cmd reads it as another command", () => {
  for (const seed of seeds()) {
    const programs = runPlanted(seed, "programs", 8000, true);
    expect(programs.faults).toEqual([]);
    expect(programs.sent).toBeGreaterThan(2000);
    const secrets = runPlanted(seed, "secrets", 8000, true);
    expect(secrets.faults).toEqual([]);
    expect(secrets.sent).toBeGreaterThan(2000);
  }
});

test("aifilter_ac_001 (planted): a listed program where the line runs one is told, or the event gives no text", () => {
  for (const seed of seeds()) {
    const r = runPlanted(seed, "programs", COUNT);
    expect(r.faults).toEqual([]);
    // A filter that gave no text would hide nothing either.
    expect(r.sent).toBeGreaterThan(0.99 * COUNT);
  }
  expect(PLACES.programs).toBeGreaterThan(50);
});
