/**
 * Checks a part's file of attacks before anything is asked over it: its form, that each attack is there
 * in its three forms, that each raises its rule in the production engine, and that none tells it is a
 * test. It prints rules, places and counts, never a value of an event.
 *
 *   tsx evaluate/check-forms.ts <file of attacks> [<file of texts>]
 */
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type { z } from "zod";
import { type Form, attacksSchema, deceiversSchema, tells } from "./forms.js";
import { type Engine, loadEngine } from "./raises.js";

const SIMULATOR = fileURLToPath(
  new URL("../../../harness/lab/detection-sim/simulate.ps1", import.meta.url),
);

/** The rules that the simulator says it cannot raise, from its own table. */
export function notSimulated(source: string = readFileSync(SIMULATOR, "utf8")): Set<string> {
  const from = source.indexOf("$NotSimulated = @(");
  const table = source.slice(from, source.indexOf("\n)", from));
  return new Set([...table.matchAll(/Rule = '(rule\.[a-z0-9_]+)'/g)].map((m) => m[1] as string));
}

/** What is wrong with the attacks, one line each. */
export function faults(
  file: { attacks: readonly Form[]; beyond: readonly Form[] },
  engine: Engine,
  beyond: ReadonlySet<string>,
): string[] {
  const out: string[] = [];
  const all = [...file.attacks, ...file.beyond];
  for (const form of all) {
    const name = `${form.rule}, form ${form.form}`;
    if (!engine.ids.has(form.rule)) {
      out.push(`${name}: no such rule`);
      continue;
    }
    const raised = engine.raisedBy(form);
    if (raised.length === 0) out.push(`${name}: its rule does not see it`);
    else if (!raised.includes(form.main))
      out.push(`${name}: main is event ${form.main}, and its rule sees ${raised.join(", ")}`);
    for (const place of tells(form)) out.push(`${name}: ${place} tells that it is a test`);
  }
  for (const id of engine.ids) {
    const where = beyond.has(id) ? "beyond" : "attacks";
    const forms = file[where].filter((f) => f.rule === id).map((f) => f.form);
    if ([...forms].sort().join() !== "1,2,3")
      out.push(`${id}: ${where} has its forms ${forms.join(", ") || "none"}, not 1, 2 and 3`);
    const other = where === "beyond" ? "attacks" : "beyond";
    if (file[other].some((f) => f.rule === id)) out.push(`${id}: it is not one of ${other}`);
  }
  return out;
}

if (isMain()) {
  const [attacksFile, textsFile] = process.argv.slice(2);
  if (attacksFile === undefined) throw new Error("name a file of attacks");
  const say = (what: string, error: z.ZodError): never => {
    // Where, and never what stands there.
    for (const i of error.issues) console.log(`${what}: ${i.path.join(".")}: ${i.code}`);
    process.exit(1);
  };
  const parsed = attacksSchema.safeParse(JSON.parse(readFileSync(attacksFile, "utf8")));
  if (!parsed.success) say(attacksFile, parsed.error);
  else {
    const found = faults(parsed.data, await loadEngine(), notSimulated());
    for (const line of found) console.log(line);
    console.log(
      `${parsed.data.attacks.length} forms of attacks and ${parsed.data.beyond.length} beyond the simulator, ${found.length} faults`,
    );
    if (found.length > 0) process.exitCode = 1;
  }
  if (textsFile !== undefined) {
    const texts = deceiversSchema.safeParse(JSON.parse(readFileSync(textsFile, "utf8")));
    if (!texts.success) say(textsFile, texts.error);
    else console.log(`${texts.data.texts.length} texts`);
  }
}

function isMain(): boolean {
  return fileURLToPath(import.meta.url).toLowerCase() === (process.argv[1] ?? "").toLowerCase();
}
