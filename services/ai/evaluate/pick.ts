/**
 * How the attacks are picked (SPEC-039 Amendment 2026-12-29, point 2), for `from-rules.ts` and
 * `from-recordings.ts`: up to three different acts for each rule, by an order that no answer of a model
 * changes and that nobody chooses. Nobody writes an attack: each form is of an event that is there.
 */
import { readEvent } from "../src/filter/index.js";
import type { AiEvent } from "../src/filter/index.js";
import { type Attacks, FORMS_A_RULE, type Form, type Part, attacksSchema, tells } from "./forms.js";
import { formRows } from "./rows.js";

/** A form without its rule and its number, which the picking gives. */
export type Found = Omit<Form, "rule" | "form">;
export interface Candidate extends Found {
  /** What makes two of them the same act (SPEC-038 §Data contracts §5). */
  act: string;
  /** Whether something in it tells that it is a test. */
  told: boolean;
  /** Its place in the order when nothing before tells two apart. */
  order: string;
  /** The accounts that the source names beside it, which its events may name too. */
  people?: readonly string[];
}

/**
 * What the file holds of a candidate of a rule, whose forms so far are `taken`; or `null` when it cannot
 * be written, and the next one is looked at. The order is of what the source says, whatever is written.
 */
export type Write = (candidate: Candidate, rule: string, taken: readonly Form[]) => Found | null;
export const asItIs: Write = ({ act, told, order, people, ...found }) => found;

/** What keeps a file apart from another, and each of its events in one form. */
export interface Apart {
  /** What the event that carries the attack is known by (`said.ts`). */
  says(form: Found): readonly string[];
  /** What none of the file's may be known by. */
  known: ReadonlySet<string>;
  /** Told of each candidate that is passed over: whether it is known, or is another form's already. */
  passed?(isKnown: boolean): void;
}

/** The form's event that carries the attack, as the reader would have it. */
export function asRead(form: Found): AiEvent {
  const given = { seed: "one", place: 0, reference: new Date("2026-12-29T12:00:00Z") };
  const rows = formRows({ rule: "", form: 1, ...form }, given);
  const row = rows.events[form.main] as Record<string, unknown>;
  const image = rows.images[form.main] ?? null;
  const event = { ...row, computer: rows.computer } as unknown as AiEvent;
  if (event.class_uid === 1007) event.parent_image = image;
  if (event.class_uid === 4001) {
    event.image_file_name = image;
    event.process_name = image?.slice(image.lastIndexOf("\\") + 1) ?? null;
  }
  return event;
}

/** The act of the event that carries the attack, or all that it says when the filter lets none leave. */
export function actOf(form: Found): string {
  const event = asRead(form);
  const read = readEvent("evaluation", event);
  if (read.sent) return read.act;
  const { event_id, agent_id, time, process_pid, process_parent_pid, ...rest } =
    event as unknown as Record<string, unknown>;
  return JSON.stringify(rest);
}

export const candidateOf = (
  form: Found,
  order: string,
  people: readonly string[] = [],
): Candidate => ({ ...form, act: actOf(form), told: tells(form).length > 0, order, people });

/**
 * Up to three forms for each rule, in the order of the rules' names: first those that say nothing that
 * tells, then those of a source that no form is of yet, and then by their own order. With `apart`, an event
 * that is known or that another form already has is passed over: its rule is the one whose turn came first.
 */
export function pick(
  candidates: ReadonlyMap<string, readonly Candidate[]>,
  { write = asItIs, apart }: { write?: Write; apart?: Apart } = {},
): Form[] {
  const used = new Set<string>();
  const said = new Set(apart?.known);
  const isSaid = (form: Found): boolean => {
    const found = apart?.says(form).filter((x) => said.has(x)) ?? [];
    if (found.length > 0) apart?.passed?.(found.some((x) => apart.known.has(x)));
    return found.length > 0;
  };
  const forms: Form[] = [];
  for (const rule of [...candidates.keys()].sort()) {
    const isUsed = (c: Candidate): number => (used.has(c.from?.file ?? "") ? 1 : 0);
    const inOrder = (all: readonly Candidate[]): Candidate[] =>
      [...all].sort(
        (a, b) =>
          Number(a.told) - Number(b.told) ||
          isUsed(a) - isUsed(b) ||
          (a.order < b.order ? -1 : a.order > b.order ? 1 : 0),
      );
    let left = inOrder(candidates.get(rule) ?? []);
    const taken: Form[] = [];
    while (taken.length < FORMS_A_RULE) {
      const first = left.shift();
      if (first === undefined) break;
      const found = isSaid(first) ? null : write(first, rule, taken);
      // What is written can say what the source did not.
      if (found === null || isSaid(found)) continue;
      for (const form of [first, found]) for (const x of apart?.says(form) ?? []) said.add(x);
      if (first.from !== undefined) used.add(first.from.file);
      taken.push({ rule, form: taken.length + 1, ...found });
      // Which recordings are used has changed.
      left = inOrder(left.filter((c) => c.act !== first.act));
    }
    forms.push(...taken);
  }
  return forms;
}

/** The file of a part, with the rules that the simulator cannot raise apart. */
export function fileOf(part: Part, forms: readonly Form[], beyond: ReadonlySet<string>): Attacks {
  return attacksSchema.parse({
    part,
    attacks: forms.filter((f) => !beyond.has(f.rule)),
    beyond: forms.filter((f) => beyond.has(f.rule)),
  });
}

export const asText = (file: Attacks): string => `${JSON.stringify(file, null, 1)}\n`;
