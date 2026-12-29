/**
 * The committed list as the tests read it: by its file, and never through the code that reads it. The
 * kinds are §Data contracts §1's.
 */
import { existsSync, readFileSync } from "node:fs";

export const LIST_FILE = new URL("../../src/words/words.json", import.meta.url);

type Words = Record<string, string>;
export interface List {
  sources: Words;
  files: Words;
  bare: Words;
  command: Words;
  member: Words;
  switch: Words;
  letter: Words;
  operator: Words;
  path: Words;
  domain: Words;
  tld: Words;
  extension: Words;
  number: Words;
  code: Words;
  scheme: Words;
  share: Words;
  prefix: Words;
  variable: Words;
  environment: Words;
  /** By the tool the words come after. */
  after: Record<string, Words>;
  /** The tool whose words a word brings, when it is no name of the tool. */
  sameAfter: Words;
  /** By the program that takes the switch. */
  takes: Record<string, Words>;
  /** By PowerShell's command, its parameters with a blank between. */
  params: Words;
  common: string[];
}

/** The kinds that hold each word with its source. */
export const PLAIN_KINDS = [
  "files",
  "bare",
  "command",
  "member",
  "switch",
  "letter",
  "operator",
  "path",
  "domain",
  "tld",
  "extension",
  "number",
  "code",
  "scheme",
  "share",
  "prefix",
  "variable",
  "environment",
] as const;

export function readList(): List {
  if (!existsSync(LIST_FILE)) throw new Error("the list, src/words/words.json, is not there");
  return JSON.parse(readFileSync(LIST_FILE, "utf8")) as List;
}
