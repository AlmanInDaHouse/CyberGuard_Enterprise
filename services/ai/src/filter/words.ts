/** The list as the filter reads it: without case, each word giving the list's own spelling. */
import { TABLE_KINDS, type Table, type TableKind, WORDS } from "../words/index.js";

const ASCII = /^[\x20-\x7e]*$/;
/** Lower case of ASCII alone: `toLowerCase` turns the Kelvin sign into a `k`. */
export const lower = (s: string): string | null => (ASCII.test(s) ? s.toLowerCase() : null);

export type Words = ReadonlyMap<string, string>;
const table = (words: Table): Words => new Map(Object.keys(words).map((w) => [w.toLowerCase(), w]));

export const T = Object.fromEntries(TABLE_KINDS.map((k) => [k, table(WORDS[k])])) as Record<
  TableKind,
  Words
>;
const byTool = (of: Readonly<Record<string, Table>>): ReadonlyMap<string, Words> =>
  new Map(Object.entries(of).map(([tool, words]) => [tool, table(words)]));
export const AFTER = byTool(WORDS.after);
export const TAKES = byTool(WORDS.takes);
/** Each command of PowerShell with its parameters, as `-Name`. */
export const PARAMS: ReadonlyMap<string, Words> = new Map(
  Object.entries(WORDS.params).map(([name, list]) => [
    name,
    new Map(
      [...WORDS.common, ...list.split(" ")]
        .filter(Boolean)
        .map((p) => [`-${p.toLowerCase()}`, `-${p}`]),
    ),
  ]),
);
/** Programs that have words of their own. */
export const TOOLS: ReadonlySet<string> = new Set([...AFTER.keys(), ...TAKES.keys()]);

const listed = new Set<string>();
for (const t of [...Object.values(T), ...AFTER.values(), ...TAKES.values(), ...PARAMS.values()])
  for (const k of t.keys())
    listed.add(k.replace(/^[-/$.%]+/, "").replace(/\.(?:exe|com|cmd|msc|dll)$/, ""));
/** Every word of the list, without the sign that leads it: a name learned from a path is never one of them. */
export const LISTED: ReadonlySet<string> = listed;

const spaced = new Map<string, string[]>();
for (const k of new Set([
  ...T.path.keys(),
  ...T.files.keys(),
  ...T.share.keys(),
  "program files",
  "program files (x86)",
  "documents and settings",
  "default user",
  "all users",
])) {
  const at = k.indexOf(" ");
  if (at <= 0) continue;
  const first = k.slice(0, at);
  const row = spaced.get(first);
  if (row === undefined) spaced.set(first, [k]);
  else row.push(k);
}
for (const row of spaced.values()) row.sort((a, b) => b.length - a.length);
/** The names of the list that hold a blank, by their first word: the longest first. */
export const SPACED: ReadonlyMap<string, readonly string[]> = spaced;

/** Whether a word is a program or a command that passes wherever it stands. */
export function isProgram(word: string): boolean {
  const l = lower(word);
  if (l === null || l === "") return false;
  return (
    T.files.has(l) ||
    (T.bare.has(l) &&
      (/^[a-z]+-[a-z]/.test(l) ||
        Object.hasOwn(WORDS.alias, l) ||
        ["exe", "com", "msc", "cmd", "vbs"].some((x) => T.files.has(`${l}.${x}`))))
  );
}

/** Whether a word names a program of the list's files, with its ending or without. */
export function programFile(word: string): string | undefined {
  const l = lower(word);
  if (l === null || l === "") return undefined;
  if (/\.(?:exe|com)$/.test(l)) return T.files.get(l);
  return T.files.get(`${l}.exe`) ?? T.files.get(`${l}.com`);
}

export const SPELLED: ReadonlySet<string> = new Set(WORDS.spelled);

/** A word that one tool alone has: it tells that tool, whatever the program is named. */
export function tellsTool(word: string): boolean {
  const l = lower(word);
  return l !== null && T.bare.has(l) && Object.hasOwn(WORDS.sameAfter, l);
}

const escaped = (s: string): string => s.replace(/[.+?*^$|\\{}()[\]/]/g, (c) => `\\${c}`);
/**
 * An entry of several words or signs as somebody may type it: with more blanks than one, and with its last word,
 * the value of what stands before it, in quotes.
 */
function typedAs(entry: string): RegExp {
  const words = entry.split(" ");
  const last = words.pop() as string;
  const [, name = "", value = last] = /^([^:=]+[:=])([^:=]+)$/.exec(last) ?? [];
  const before = [...words.map((x) => `${escaped(x)} +`), escaped(name)].join("");
  return new RegExp(
    before === "" ? escaped(value) : `${before}(\\\\{0,3}["'])?${escaped(value)}\\1`,
    "iy",
  );
}
/** The entries that hold a blank or a sign at which a piece of a line ends, by their tool, the longest first. */
export const PHRASES: ReadonlyMap<string, readonly { listed: string; typed: RegExp }[]> = new Map(
  [...AFTER]
    .map(
      ([tool, words]) =>
        [
          tool,
          [...words.values()]
            .filter((x) => /[\s/\\:=]/.test(x))
            .sort((a, b) => b.length - a.length)
            .map((listed) => ({ listed, typed: typedAs(listed) })),
        ] as const,
    )
    .filter(([, phrases]) => phrases.length > 0),
);

export function find(kind: TableKind, word: string): string | undefined {
  const l = lower(word);
  return l === null ? undefined : T[kind].get(l);
}
