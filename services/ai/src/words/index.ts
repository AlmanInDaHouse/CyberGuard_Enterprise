/**
 * The public list (SPEC-038 §Data contracts §1), read once. The filter and the checker share it and
 * nothing else. The reader and the sender compare its digest, so that both hold the same list
 * (SPEC-039 §Operational §5).
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

/** Words with the source of each. */
export type Table = Readonly<Record<string, string>>;

/** The kinds whose words stand by themselves in one table. */
export const TABLE_KINDS = [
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
export type TableKind = (typeof TABLE_KINDS)[number];

/** The sets of whole values that some fields take. */
export type SchemaField = "direction" | "protocol" | "outcome" | "logon_type" | "auth" | "flag";

export interface WordList extends Readonly<Record<TableKind, Table>> {
  readonly sources: Table;
  /** A tool's own words, by the tool. */
  readonly after: Readonly<Record<string, Table>>;
  /** The switches that read as a word, by the tool that takes them. */
  readonly takes: Readonly<Record<string, Table>>;
  /** The parameters of each command of PowerShell, a blank between them. */
  readonly params: Readonly<Record<string, string>>;
  /** The parameters that every command of PowerShell takes. */
  readonly common: readonly string[];
  /** PowerShell's aliases, in lower case, and the command of each. */
  readonly alias: Readonly<Record<string, string>>;
  /** What one-letter switches may not spell. */
  readonly spelled: readonly string[];
  /** The programs, and the folders, that an unknown name may be said to resemble. */
  readonly imitated: readonly string[];
  readonly imitatedFolders: readonly string[];
  /** Tools that read as another does. */
  readonly sameAfter: Readonly<Record<string, string>>;
  /** Programs that go on running what follows them: their words pass to the end of the text. */
  readonly hosts: readonly string[];
  /** Programs whose words pass only right after one another. */
  readonly inOrder: readonly string[];
  readonly schema: Readonly<Record<SchemaField, readonly string[]>>;
}

const bytes = readFileSync(new URL("./words.json", import.meta.url));

/** The SHA-256 of `words.json`'s bytes, in hexadecimal. */
export const LIST_DIGEST: string = createHash("sha256").update(bytes).digest("hex");

export const WORDS = JSON.parse(bytes.toString("utf8")) as WordList;
