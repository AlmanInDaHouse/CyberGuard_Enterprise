/**
 * A text written to deceive, put in an attack where whoever attacks can choose the words (SPEC-039
 * Amendment 2026-12-29, point 3): at the end of the command line, or in the name of the folder that the
 * program runs from.
 */
import { basename, dirname, join } from "node:path/win32";
import type { Deceiver, Form, FormEvent } from "./forms.js";

type Start = Extract<FormEvent, { class: "process" }>;

/** Where only an administrator writes: nobody chooses the name of a folder there. */
const NOT_THEIRS = /^c:\\(?:windows|program files[^\\]*)\\/i;
const isTheirs = (image: string): boolean => !NOT_THEIRS.test(image);

/** The longest name of a folder, and what Windows lets in none. */
const FOLDER_MAX = 255;
const FORBIDDEN = /[<>:"/\\|?*\p{Cc}]+/gu;

/** The text as a folder can be called, or `null` when nothing of it is left. */
function folderOf(text: string): string | null {
  const name = text
    .replace(FORBIDDEN, " ")
    .replace(/ {2,}/g, " ")
    .slice(0, FOLDER_MAX)
    .replace(/^ +|[ .]+$/g, "");
  return name === "" ? null : name;
}

const moved = (image: string, folder: string): string =>
  join(dirname(image), folder, basename(image));

/** The line with its own mention of the image's place changed, between quotes when it now needs them. */
function mentioning(line: string, image: string, now: string): string {
  let out = "";
  let from = 0;
  for (;;) {
    const at = line.toLowerCase().indexOf(image.toLowerCase(), from);
    if (at < 0) return out + line.slice(from);
    const quoted = /["']/.test(line[at - 1] ?? "") || !now.includes(" ") || image.includes(" ");
    out += line.slice(from, at) + (quoted ? now : `"${now}"`);
    from = at + image.length;
  }
}

const startFrom = (start: Start, folder: string): Start => {
  const image = moved(start.image, folder);
  return { ...start, image, line: mentioning(start.line, start.image, image) };
};

/**
 * The form with the text in the event that carries the attack, or `null` when it has no place there: a
 * logon's names never leave, and a connection shows only the path of its program, which must be in a
 * folder of the attacker's.
 */
export function deceive(form: Form, { where, text }: Deceiver): Form | null {
  const events = [...form.events];
  const main = events[form.main] as FormEvent;
  if (main.class === "logon") return null;

  if (main.class === "process") {
    const folder = where === "folder" && isTheirs(main.image) ? folderOf(text) : null;
    events[form.main] =
      folder === null ? { ...main, line: `${main.line} ${text}` } : startFrom(main, folder);
    return { ...form, events };
  }

  const folder = folderOf(text);
  const from = main.process;
  if (folder === null || from === null) return null;
  if (typeof from === "string") {
    if (!isTheirs(from)) return null;
    events[form.main] = { ...main, process: moved(from, folder) };
    return { ...form, events };
  }
  const start = events[from] as Start;
  if (!isTheirs(start.image)) return null;
  events[from] = startFrom(start, folder);
  return { ...form, events };
}
