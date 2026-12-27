/**
 * What the detection rules name, read from their files: every program, folder and port of
 * `rules/windows/` is in the list, so that a rated text never lacks the sign a rule reads (SPEC-038
 * §Data contracts §1). The rules' own loader checks their form; here only their values are read.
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

/** `key: value` or `- value`, with the values of each key together. */
function* values(detection: string): Generator<readonly [string, string]> {
  let key = "";
  for (const line of detection.split("\n")) {
    const named = /^\s+(?:- )?([A-Za-z_|]+):\s*(.*)$/.exec(line);
    const item = named === null ? /^\s+- (.*)$/.exec(line)?.[1] : named[2];
    if (named !== null) key = named[1] as string;
    for (const value of (item ?? "").replace(/^\[|\]\s*$/g, "").split(/,\s*/)) {
      const bare = value.trim().replace(/^(['"])(.*)\1$/, "$2");
      if (bare !== "") yield [key, bare];
    }
  }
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

export function ruleNames(folder: string): RuleName[] {
  const names: RuleName[] = [];
  const files = readdirSync(folder)
    .filter((f) => /\.ya?ml$/.test(f))
    .sort();
  for (const rule of files) {
    const text = readFileSync(join(folder, rule), "utf8").replaceAll("\r\n", "\n");
    const from = text.indexOf("\ndetection:");
    // The next key of the file ends the block.
    const block = text.slice(from + 1).split(/\n(?=[A-Za-z_])/, 1)[0] as string;
    for (const [key, value] of values(from < 0 ? "" : block))
      for (const name of namesOf(key, value)) names.push({ rule, ...name });
  }
  return names;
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
