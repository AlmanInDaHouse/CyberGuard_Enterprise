/**
 * What the detection rules name, read from their files: every program, folder and port of
 * `rules/windows/` is in the list, and every word they read in a command line, so that a rated text never
 * lacks the sign a rule reads (SPEC-038 §Data contracts §1). The rules' own loader checks their form; here
 * only their values are read.
 */
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import type { Table } from "./index.js";

/** A name that a rule holds, the rule's file and the kinds of the list that may hold it. */
export interface RuleName {
  rule: string;
  what: "program" | "folder" | "start of a name" | "ending" | "port";
  name: string;
  kinds: readonly ("files" | "path" | "prefix" | "extension" | "number")[];
}

/** One key of a rule with its values: `key: value`, `key: [a, b]`, or `- value` under it. */
interface Row {
  key: string;
  values: string[];
}
function rowsOf(detection: string): Row[] {
  const rows: Row[] = [];
  for (const line of detection.split("\n")) {
    const named = /^\s+(?:- )?([A-Za-z_|]+):\s*(.*)$/.exec(line);
    if (named !== null) rows.push({ key: named[1] as string, values: [] });
    const item = (named === null ? /^\s+- (.*)$/.exec(line)?.[1] : named[2])?.trim() ?? "";
    for (const value of /^\[.*\]$/.test(item) ? item.slice(1, -1).split(",") : [item]) {
      const bare = value.trim().replace(/^(['"])(.*)\1$/, "$2");
      if (bare !== "") rows.at(-1)?.values.push(bare);
    }
  }
  return rows;
}

function* namesOf(key: string, value: string): Generator<Omit<RuleName, "rule">> {
  const field = key.split("|", 1)[0] as string;
  if (/Port$/.test(field) && /^\d+$/.test(value)) {
    yield { what: "port", name: value, kinds: ["number"] };
    return;
  }
  if (!/Image$/.test(field) || key.endsWith("|exists")) return;
  if (/^(?:\.[a-z0-9]+)+$/i.test(value)) {
    for (const name of value.match(/\.[a-z0-9]+/gi) ?? [])
      yield { what: "ending", name, kinds: ["extension"] };
    return;
  }
  const parts = value.split(/[\\/]/);
  const last = parts.pop() as string;
  for (const name of parts)
    if (name !== "" && !/^[a-z]:$/i.test(name)) yield { what: "folder", name, kinds: ["path"] };
  if (/^[\x21-\x7e]+$/.test(last))
    yield /\.[a-z0-9]{2,4}$/i.test(last)
      ? { what: "program", name: last, kinds: ["files"] }
      : { what: "start of a name", name: last, kinds: ["prefix", "path", "files"] };
}

/** The rules of a folder, each by its file, with the rows of its `detection`. */
function* rulesOf(folder: string): Generator<{ rule: string; rows: Row[] }> {
  const files = readdirSync(folder)
    .filter((f) => /\.ya?ml$/.test(f))
    .sort();
  for (const rule of files) {
    const text = readFileSync(join(folder, rule), "utf8").replaceAll("\r\n", "\n");
    const from = text.indexOf("\ndetection:");
    // The next key of the file ends the block.
    const block = text.slice(from + 1).split(/\n(?=[A-Za-z_])/, 1)[0] as string;
    yield { rule, rows: rowsOf(from < 0 ? "" : block) };
  }
}

export function ruleNames(folder: string): RuleName[] {
  const names: RuleName[] = [];
  for (const { rule, rows } of rulesOf(folder))
    for (const { key, values } of rows)
      for (const value of values)
        for (const name of namesOf(key, value)) names.push({ rule, ...name });
  return names;
}

/**
 * A word that a rule looks for in a command line. A value is a piece of the folded line (SPEC-040 §Data
 * contracts §1), so its first word may go on before it and its last one after it: `' adv'` is any word that
 * begins so. A word that a blank or a sign of the value ends does not.
 */
export interface LineWord {
  rule: string;
  word: string;
  goesOnBefore: boolean;
  goesOnAfter: boolean;
}

/** The words of a text, parted as the filter parts a line, each with its place. A member has its dot after `::` too. */
function* wordsIn(text: string): Generator<{ word: string; at: number; end: number }> {
  for (const m of text.matchAll(/[^\s\\/:=,;|&()[\]{}<>@]+/g)) {
    const isMember = text.startsWith("::", m.index - 2);
    yield {
      word: `${isMember ? "." : ""}${m[0]}`,
      at: m.index,
      end: m.index + m[0].length,
    };
  }
}
const DIGITS = [..."123456789"];
const LETTERS = [..."abcdefghijklmnopqrstuvwxyz"];
const ANY_PROGRAM = /^[\\ ]?[^\\ ]{1,5}\.exe$/;
const BASE64 = /^a[a-z0-9]{2}a$/;
/** The variables that the filter writes as a root of Windows' paths, whatever the list holds. */
const ROOTS =
  /^%(?:windir|systemroot|programfiles|programdata|programw6432|allusersprofile|userprofile|temp|tmp|public)%$/;

/**
 * The words of one row of values. What says "whatever stands here", as SPEC-040 has no pattern, is no word:
 * a row with every digit or every letter after one beginning, one of the ends of any program's name, one of
 * pieces of base64. Nor is what a placeholder tells (an address, a SID), a number that passes by its length,
 * or a value with a character that the list cannot have.
 */
function* wordsOf(row: readonly string[]): Generator<Omit<LineWord, "rule">> {
  const all = new Set(row);
  if (row.length > 4 && row.every((v) => ANY_PROGRAM.test(v))) return;
  if (row.every((v) => BASE64.test(v))) return;
  for (const typed of row) {
    if (!/^[\x20-\x7e]+$/.test(typed)) continue;
    const head = typed.slice(0, -1);
    const isRow = [DIGITS, LETTERS].some(
      (x) => x.includes(typed.at(-1) as string) && x.every((c) => all.has(head + c)),
    );
    const value = isRow ? head : typed;
    for (const { word, at, end } of wordsIn(value)) {
      if (!/[a-z]/i.test(word) && word.replace(/\D/g, "").length <= 3) continue;
      if (word.replace(/[^a-z0-9]/gi, "").length < 2 && !/^[-/][a-z]$/i.test(word)) continue;
      if (/^\d+(?:\.\d+){3}$|^s-1-\d/i.test(word) || ROOTS.test(word)) continue;
      yield {
        word,
        goesOnBefore: at === 0,
        goesOnAfter: end === value.length,
      };
    }
  }
}

/** The words that the rules read in a command line, each once for its rule. */
export function lineWords(folder: string): LineWord[] {
  const found = new Map<string, LineWord>();
  for (const { rule, rows } of rulesOf(folder))
    for (const { key, values } of rows)
      if (key.split("|", 1)[0] === "CommandLine")
        for (const word of wordsOf(values.map((v) => v.toLowerCase())))
          found.set([rule, ...Object.values(word)].join("|"), { rule, ...word });
  return [...found.values()];
}

/** What of the list may be read in a line, each word as the folded line has it: `/add` reads `-add`. */
class Held {
  private readonly words = new Set<string>();
  private readonly known = new Map<string, boolean>();

  /** `entries` are the words of the list with their kinds. */
  constructor(entries: Iterable<readonly [string, string]>) {
    for (const [kind, listed] of entries) {
      // They stand inside a placeholder or in an address alone, which no rule reads word by word.
      if (kind === "tld" || kind === "domain") continue;
      const lead = kind === "param" ? "-" : kind === "member" ? "." : "";
      const sides = kind === "environment" ? "%" : "";
      const low = `${sides}${lead}${listed}${sides}`.toLowerCase().replaceAll("'", "");
      for (const { word } of wordsIn(low.replace(/^\/(?=[a-z?])/, "-"))) this.words.add(word);
    }
  }

  has({ word, goesOnBefore, goesOnAfter }: Omit<LineWord, "rule">): boolean {
    if (this.words.has(word)) return true;
    const key = `${goesOnBefore}|${goesOnAfter}|${word}`;
    let is = this.known.get(key);
    if (is === undefined) {
      is = this.isPart(word, goesOnBefore, goesOnAfter) || this.isMember(word, goesOnBefore);
      this.known.set(key, is);
    }
    return is;
  }

  private isPart(word: string, goesOnBefore: boolean, goesOnAfter: boolean): boolean {
    if (!goesOnBefore && !goesOnAfter) return false;
    for (const w of this.words)
      if (goesOnBefore ? (goesOnAfter ? w.includes(word) : w.endsWith(word)) : w.startsWith(word))
        return true;
    return false;
  }

  /** `$_.clear`, `.tar.`: a listed word and a member of it, or a dot after it. */
  private isMember(word: string, goesOnBefore: boolean): boolean {
    const at = word.lastIndexOf(".");
    return (
      at > 0 &&
      !/\.(?:exe|dll|com)$/.test(word) &&
      (at === word.length - 1 || this.words.has(word.slice(at))) &&
      this.has({ word: word.slice(0, at), goesOnBefore, goesOnAfter: false })
    );
  }
}

/** A word of the rules' that the list does not take, and why (`sources/left-out.json`). */
export interface LeftOut {
  words: string[];
  why: string;
}

/** What the rules read in a line and the list lacks, but for what is left out; and what is so for nothing. */
export function missingInLines(
  entries: Iterable<readonly [string, string]>,
  read: readonly LineWord[],
  leftOut: readonly LeftOut[],
): string[] {
  const held = new Held(entries);
  const out = new Map(leftOut.flatMap((x) => x.words).map((w) => [w, false]));
  const faults: string[] = [];
  for (const { rule, ...word } of read) {
    if (held.has(word)) continue;
    if (out.has(word.word)) out.set(word.word, true);
    else
      faults.push(
        `the rule ${rule} reads in a command line the word ${word.word}, and the list lacks it`,
      );
  }
  for (const [word, isUsed] of out)
    if (!isUsed) faults.push(`a word of the rules' is left out that no rule needs: ${word}`);
  return faults;
}

/** What the rules name and the list lacks, one line for each. */
export function missing(
  list: Readonly<Record<"files" | "path" | "prefix" | "extension" | "number", Table>>,
  names: readonly RuleName[],
): string[] {
  const held = Object.fromEntries(
    (["files", "path", "prefix", "extension", "number"] as const).map((k) => [
      k,
      new Set(Object.keys(list[k]).map((x) => x.toLowerCase())),
    ]),
  ) as Record<"files" | "path" | "prefix" | "extension" | "number", Set<string>>;
  return names
    .filter(({ name, kinds }) => !kinds.some((k) => held[k].has(name.toLowerCase())))
    .map(
      ({ rule, what, name }) => `the rule ${rule} names the ${what} ${name}, and the list lacks it`,
    );
}
