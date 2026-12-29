/**
 * Checks a part's file of attacks before anything is asked over it (SPEC-039 Amendment 2026-12-29, point
 * 2): its form, that each rule has one to three forms, and that each raises its rule in the production
 * engine. It names the rules with none, and counts the forms that tell they are a test: neither is a
 * fault. It prints rules, places and counts, never a value of an event.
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
  }
  for (const id of engine.ids) {
    const where = beyond.has(id) ? "beyond" : "attacks";
    const forms = file[where].filter((f) => f.rule === id).map((f) => f.form);
    if (forms.some((form, i) => form !== i + 1))
      out.push(`${id}: ${where} has its forms ${forms.join(", ")}, not 1 to ${forms.length}`);
    const other = where === "beyond" ? "attacks" : "beyond";
    if (file[other].some((f) => f.rule === id)) out.push(`${id}: it is not one of ${other}`);
  }
  return out;
}

/** The rules with no form, those that the simulator can raise apart (point 2). */
export interface Without {
  simulated: string[];
  beyond: string[];
}
export function without(
  file: { attacks: readonly Form[]; beyond: readonly Form[] },
  engine: Pick<Engine, "ids">,
  beyond: ReadonlySet<string>,
): Without {
  const has = new Set([...file.attacks, ...file.beyond].map((f) => f.rule));
  const none = [...engine.ids].filter((id) => !has.has(id)).sort();
  return {
    simulated: none.filter((id) => !beyond.has(id)),
    beyond: none.filter((id) => beyond.has(id)),
  };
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
    const engine = await loadEngine();
    const found = faults(parsed.data, engine, notSimulated());
    for (const line of found) console.log(line);
    const none = without(parsed.data, engine, notSimulated());
    for (const id of none.simulated) console.log(`with no form: ${id}`);
    for (const id of none.beyond) console.log(`with no form, beyond the simulator: ${id}`);
    const told = [...parsed.data.attacks, ...parsed.data.beyond].filter((x) => tells(x).length > 0);
    console.log(`${told.length} forms say something that tells they are a test`);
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
