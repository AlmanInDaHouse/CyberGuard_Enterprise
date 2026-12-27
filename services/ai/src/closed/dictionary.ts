/**
 * The list as the checker reads it: each word as it is spelled, with the kinds it is legal as. No case
 * is folded here: a word whose spelling is not the list's did not come from the list.
 */
import { TABLE_KINDS, type TableKind, WORDS } from "../words/index.js";

/** Kinds that need no word of the dictionary: they stand only inside a placeholder or between `%`. */
const ELSEWHERE: ReadonlySet<TableKind> = new Set(["tld", "environment"]);

const dictionary = new Map<string, Set<string>>();
const put = (word: string, kind: string): void => {
  const kinds = dictionary.get(word);
  if (kinds === undefined) dictionary.set(word, new Set([kind]));
  else kinds.add(kind);
};
for (const kind of TABLE_KINDS)
  if (!ELSEWHERE.has(kind)) for (const word of Object.keys(WORDS[kind])) put(word, kind);
for (const of of ["after", "takes"] as const)
  for (const [tool, words] of Object.entries(WORDS[of]))
    for (const word of Object.keys(words)) put(word, `${of} ${tool}`);

const parameters = new Map<string, ReadonlySet<string>>();
for (const [command, list] of Object.entries(WORDS.params)) {
  const own = new Set(list.split(" ").filter(Boolean));
  parameters.set(command, own);
  for (const word of own) put(`-${word}`, "param");
}
const common: ReadonlySet<string> = new Set(WORDS.common);
for (const word of common) put(`-${word}`, "param");

/** Whether a command of PowerShell takes a parameter, its dash included. */
export const takesParameter = (command: string, word: string): boolean =>
  common.has(word.slice(1)) || parameters.get(command)?.has(word.slice(1)) === true;

export const isCommandOfPowerShell = (word: string): boolean => parameters.has(word);

/** Programs that have words of their own. */
export const WITH_WORDS: ReadonlySet<string> = new Set([
  ...Object.keys(WORDS.after),
  ...Object.keys(WORDS.takes),
]);
export const SPELLED: ReadonlySet<string> = new Set(WORDS.spelled);
/** What a name may be said to resemble. */
export const RESEMBLED: ReadonlySet<string> = new Set([
  ...WORDS.imitated,
  ...WORDS.imitatedFolders,
]);

/** The first two characters, and the lengths of the words that begin so, longest first. */
const lengths = new Map<string, number[]>();
for (const word of dictionary.keys()) {
  const head = word.slice(0, 2);
  const row = lengths.get(head);
  if (row === undefined) lengths.set(head, [word.length]);
  else if (!row.includes(word.length)) row.push(word.length);
}
for (const row of lengths.values()) row.sort((a, b) => b - a);

export const lengthsAt = (head: string): readonly number[] => lengths.get(head) ?? [];
export const kindsOf = (word: string): ReadonlySet<string> | undefined => dictionary.get(word);

/** Whether the list holds a word as that kind. */
export const has = (kind: TableKind, word: string): boolean => Object.hasOwn(WORDS[kind], word);
