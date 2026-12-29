/**
 * The rules of `rules/windows/` and their examples, as the tests read them (SPEC-038, aifilter_ac_008 and
 * 010): enough YAML for these files, read apart from the list's build, and an error for what it cannot read.
 */
import { readFileSync, readdirSync } from "node:fs";
import { REPO } from "./support.js";

export interface Condition {
  field: string;
  modifier: string;
  values: string[];
}
export type Raw = Record<string, unknown>;
export interface Example {
  name: string;
  event: Raw;
}
export interface Rule {
  name: string;
  category: string;
  /** Whether it counts several events. */
  counts: boolean;
  conditions: Condition[];
  examples: Example[];
}

const scalar = (s: string): string => {
  const t = s.trim();
  if (t.startsWith("'") && t.endsWith("'")) return t.slice(1, -1).replaceAll("''", "'");
  if (t.startsWith('"')) return JSON.parse(t) as string;
  return t;
};

/** The conditions of a rule's `detection` block, each of its lines accounted for. */
export function conditions(yaml: string): Condition[] {
  const from = yaml.indexOf("\ndetection:\n");
  if (from < 0) throw new Error("a rule with no detection block");
  const found: Condition[] = [];
  let current: Condition | null = null;
  // A long condition is a folded text, which goes on in the lines under its key.
  let inCondition = false;
  for (const l of yaml.slice(from + "\ndetection:\n".length).split("\n")) {
    if (/^\S/.test(l)) break;
    if (l.trim() === "" || /^\s*#/.test(l)) continue;
    if (/^ {2}condition: \S/.test(l)) {
      inCondition = / >-?$/.test(l);
      continue;
    }
    if (inCondition && /^ {4}/.test(l)) continue;
    inCondition = false;
    if (/^ {2}[a-z_0-9]+:$/.test(l)) {
      current = null;
      continue;
    }
    // One modifier, or `contains|all`, which CommandLine alone takes (SPEC-040 §Data contracts §2).
    const head = /^ {4}([A-Z][A-Za-z]+)(?:\|([a-z]+|contains\|all))?:(?: (.*))?$/.exec(l);
    if (head !== null) {
      const [, field = "", modifier = "equals", rest = ""] = head;
      current = { field, modifier, values: [] };
      found.push(current);
      if (rest.startsWith("[")) current.values.push(...rest.slice(1, -1).split(",").map(scalar));
      else if (rest !== "") current.values.push(scalar(rest));
      continue;
    }
    const item = /^ {6}- (.*)$/.exec(l);
    if (item === null || current === null) throw new Error("a line of a rule that is not read");
    current.values.push(scalar(item[1] as string));
  }
  if (found.length === 0 || found.some((c) => c.values.length === 0))
    throw new Error("a rule whose conditions are not read");
  return found;
}

interface Fixture {
  cases: {
    name: string;
    event?: Raw;
    expected_match?: boolean;
    events?: Raw[];
    fires_at?: number[];
  }[];
}

export function readRules(): Rule[] {
  const dir = new URL("rules/windows/", REPO);
  return readdirSync(dir)
    .filter((f) => f.endsWith(".yml"))
    .sort()
    .map((f) => {
      const yaml = readFileSync(new URL(f, dir), "utf8").replaceAll("\r\n", "\n");
      const name = f.slice(0, -4);
      const { cases } = JSON.parse(
        readFileSync(new URL(`rules/tests/${name}.test.json`, REPO), "utf8"),
      ) as Fixture;
      return {
        name,
        category: /^ {2}category: (\S+)$/m.exec(yaml)?.[1] ?? "",
        counts: /^correlation:/m.test(yaml),
        conditions: conditions(yaml),
        examples: cases.flatMap((c) =>
          c.expected_match === true && c.event !== undefined
            ? [{ name: c.name, event: c.event }]
            : [],
        ),
      };
    });
}

/** Whether a rule reads the command line (SPEC-040 §Data contracts §1). */
export const readsLine = (rule: { conditions: Condition[] }): boolean =>
  rule.conditions.some((c) => c.field === "CommandLine");

/** What a rule names that the list must hold (§1): its programs, its folders and its ports. */
export function namedBy(rules: { conditions: Condition[] }[]): {
  programs: Set<string>;
  folders: Set<string>;
  ports: Set<string>;
} {
  const programs = new Set<string>();
  const folders = new Set<string>();
  const ports = new Set<string>();
  for (const c of rules.flatMap((r) => r.conditions)) {
    if (/Port$/.test(c.field) && c.modifier === "equals") for (const v of c.values) ports.add(v);
    if (!/Image$/.test(c.field) || c.modifier === "exists") continue;
    for (const v of c.values) {
      if (!v.includes("\\")) continue; // An ending, or a character.
      const parts = v.toLowerCase().split("\\").filter(Boolean);
      const last = parts.at(-1) as string;
      if (/\.exe$/.test(last)) programs.add(last);
      for (const p of v.endsWith("\\") ? parts : parts.slice(0, -1)) folders.add(p);
    }
  }
  return { programs, folders, ports };
}
