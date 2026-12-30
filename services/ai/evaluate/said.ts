/**
 * When two events are the same attack: one is in one form alone, and none of `rules/tests/` is the exam's
 * (SPEC-039 Amendment 2026-12-29, points 2 and 4). It is enough that they are the same in one of two ways:
 *
 * - *What the model is asked,* the filter's text: it makes one of different lines, and one answer would be
 *   counted for all of them.
 * - *What the event says, however it is written.* Of a start, its program and what it is given: the line as a
 *   rule reads it, with no quotes, one blank and no case, and without the program's own name at its beginning.
 *   Who its parent and its user are makes no difference, nor does which profile or which address it names. Of a
 *   connection and of a logon, every value but the port that the source takes by chance.
 */
import { basename } from "node:path/win32";
import { filterEvent } from "../src/filter/index.js";
import { type Form, type FormEvent, V4 } from "./forms.js";
import { type Found, asRead } from "./pick.js";
import type { Engine } from "./raises.js";

const PROFILE = /\\users\\[^\\ ]+(?=\\|$| )/g;
const escaped = (text: string): string => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** The program's path. The folder of the 32-bit programs is the same program's. */
const placeOf = (image: string): string =>
  image
    .toLowerCase()
    .replace(/\\(?:syswow64|sysnative)\\/, "\\system32\\")
    .replace(/\\users\\[^\\]+\\/, "\\users\\*\\");

function givenOf(image: string, folded: string): string {
  const name = escaped(basename(image.toLowerCase()).replace(/\.exe$/, ""));
  return folded
    .trim()
    .replace(new RegExp(`^(?:[^ ].*?\\\\)?${name}(?:\\.exe)?(?= |$)`), "")
    .trim()
    .replace(PROFILE, "\\users\\*")
    .replace(V4, "*");
}

/** What the model would be asked of one event, whenever it was and however often, or `null` when nothing is. */
export function askedOf(form: Found, main = form.main): string | null {
  const said = filterEvent(asRead({ ...form, main }), { seen: "never", part_of_day: "night" });
  return said.sent ? said.text : null;
}

/** What the form's attack is known by, in both ways. */
export function knownBy(form: Found, engine: Pick<Engine, "folded">): string[] {
  const asked = askedOf(form);
  return asked === null ? [saysOf(form, engine)] : [saysOf(form, engine), asked];
}

export function saysOf(
  { events, main }: Pick<Form, "events" | "main">,
  engine: Pick<Engine, "folded">,
): string {
  const e = events[main] as FormEvent;
  if (e.class === "process")
    return JSON.stringify(["start", placeOf(e.image), givenOf(e.image, engine.folded(e.line))]);
  if (e.class === "logon") return JSON.stringify(Object.values(e));
  const start = typeof e.process === "number" ? events[e.process] : undefined;
  const image = start?.class === "process" ? start.image : e.process;
  const program = typeof image === "string" ? placeOf(image) : null;
  return JSON.stringify([e.class, program, e.direction, e.src_ip, e.dst_ip, e.dst_port]);
}
