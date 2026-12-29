import { readFileSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import { evaluateRule } from "../../src/detect/engine.js";
import type { SigmaRule } from "../../src/detect/types.js";
import { RULES_WINDOWS_DIR } from "./detect.js";
import { evt } from "./eval.js";

// SPEC-040 §Data contracts §5 — `rules/tests/ordinary-command-lines.json`: lines of ordinary
// programs, over which the whole rule set runs, and what is asked of the file. Its runner is
// cmdrule-ac-009-ordinary-lines.test.ts. A fault names its entry by `name`, never by its line.

export const ORDINARY_LINES_FILE = join(
  RULES_WINDOWS_DIR,
  "..",
  "tests",
  "ordinary-command-lines.json",
);

/** Where an ordinary line comes from: §5's list, each of which the file holds. */
export const ORIGINS = [
  "windows",
  "office",
  "browser",
  "printing",
  "antivirus",
  "backup",
  "remote_support",
  "developer",
  "management",
  "administrator",
] as const;

export const MIN_LINES = 150;

/** The most lines that one rule may be marked to match. */
export const MAX_RAISED_BY_A_RULE = 3;

const ordinaryLine = z
  .object({
    name: z.string().min(1),
    from: z.enum(ORIGINS),
    /** The public documentation the line was written from. */
    source: z.string().min(1),
    Image: z.string().min(1),
    ParentImage: z.string().min(1).nullable(),
    CommandLine: z.string().min(1),
    /** The rules that match it, as §4's last column expects; left out when none does. */
    raises: z
      .array(z.string().regex(/^rule\./))
      .nonempty()
      .optional(),
  })
  .strict();

export type OrdinaryLine = z.infer<typeof ordinaryLine>;

const ordinaryFile = z
  .object({ description: z.string().min(1), lines: z.array(ordinaryLine) })
  .strict();

/** The file's lines; an error names the entry and the key that are wrong, and no value. */
export function parseOrdinaryLines(raw: unknown): OrdinaryLine[] {
  const parsed = ordinaryFile.safeParse(raw);
  if (!parsed.success) {
    const where = parsed.error.issues.map((i) => `${i.path.join(".") || "(root)"}: ${i.code}`);
    throw new Error(`ordinary-command-lines.json: ${where.join("; ")}`);
  }
  return parsed.data.lines;
}

export const readOrdinaryLines = (): OrdinaryLine[] =>
  parseOrdinaryLines(JSON.parse(readFileSync(ORDINARY_LINES_FILE, "utf-8")));

/** How many times each of `keys` stands, those that stand more than `most`. */
function above(keys: readonly string[], most: number): string[] {
  const counts = new Map<string, number>();
  for (const key of keys) counts.set(key, (counts.get(key) ?? 0) + 1);
  return [...counts].filter(([, n]) => n > most).map(([key]) => key);
}

/** What §5 asks of the file itself, and `lines` do not give. */
export function ordinaryFileFaults(lines: readonly OrdinaryLine[]): string[] {
  const faults: string[] = [];
  if (lines.length < MIN_LINES) faults.push(`${lines.length} lines, fewer than ${MIN_LINES}`);
  for (const origin of ORIGINS) {
    if (!lines.some((l) => l.from === origin)) faults.push(`no line from ${origin}`);
  }
  for (const name of above(
    lines.map((l) => l.name),
    1,
  )) {
    faults.push(`the name "${name}" stands twice`);
  }
  const same = (l: OrdinaryLine) => JSON.stringify([l.Image, l.ParentImage, l.CommandLine]);
  const repeated = new Set(above(lines.map(same), 1));
  for (const l of lines.filter((x) => repeated.has(same(x)))) {
    faults.push(`${l.name}: its image, parent and line stand in another entry too`);
  }
  for (const id of above(
    lines.flatMap((l) => [...new Set(l.raises ?? [])]),
    MAX_RAISED_BY_A_RULE,
  )) {
    faults.push(`${id} is marked on more than ${MAX_RAISED_BY_A_RULE} lines`);
  }
  return faults;
}

/** The entries whose marks are not the rules that match them: an ordinary line raises no other. */
export function ordinaryMatchFaults(
  lines: readonly OrdinaryLine[],
  rules: readonly SigmaRule[],
): string[] {
  return lines.flatMap((l) => {
    const event = evt({
      imageFileName: l.Image,
      parentImage: l.ParentImage,
      commandLine: l.CommandLine,
      kernelRecordUnavailable: false,
    });
    const matched = rules.filter((rule) => evaluateRule(rule, event) !== null).map((r) => r.id);
    const marked: readonly string[] = l.raises ?? [];
    return [
      ...matched.filter((id) => !marked.includes(id)).map((id) => `${l.name}: ${id} matches it`),
      ...marked
        .filter((id) => !matched.includes(id))
        .map((id) => `${l.name}: marked with ${id}, which does not match it`),
    ];
  });
}
