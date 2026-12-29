/**
 * What a filtered text says of the words that a rule reads in a command line (SPEC-038, aifilter_ac_008):
 * the line's own words, and what a placeholder tells a reader who knows SPEC-038 §Data contracts §3.
 */
import type { AiEvent } from "../../src/filter/index.js";
import type { Raw, Rule } from "./rules.js";
import { NotSentHere, field, textOf } from "./support.js";

export const text = (v: unknown): string | null => (typeof v === "string" ? v : null);
/** A process's start, from an example of a rule's tests. */
export const processOf = (e: Raw): AiEvent => ({
  class_uid: 1007,
  activity_id: 1,
  image_file_name: text(e.Image),
  parent_image: text(e.ParentImage),
  process_command_line: text(e.CommandLine),
});

/** What each root of the text stands for, in lower case. */
export const ROOTS: Record<string, string> = {
  WINDIR: "c:\\windows",
  PROGRAMFILES: "c:\\program files",
  PROGRAMDATA: "c:\\programdata",
  PROFILE: "c:\\users",
  TEMP: "c:\\users\\someone\\appdata\\local\\temp",
  PUBLIC: "c:\\users\\public",
  VOLUME: "c:",
};

/** A line as a rule reads it (SPEC-040 §Data contracts §1), written here apart from the evaluator's. */
const QUOTES = new RegExp(
  `["'^\`${String.fromCharCode(0x2018, 0x2019, 0x201a, 0x201b, 0x201c, 0x201d, 0x201e)}]`,
  "g",
);
const DASHES = new RegExp(`[${String.fromCharCode(0x2013, 0x2014, 0x2015)}]`, "g");
export const folded = (line: string): string =>
  ` ${line.replace(QUOTES, "").replace(/\s+/g, " ").replace(DASHES, "-").trim()} `
    .replaceAll(" /", " -")
    .toLowerCase();

export const range = (from: string, to: string): string[] =>
  Array.from({ length: to.charCodeAt(0) - from.charCodeAt(0) + 1 }, (_, k) =>
    String.fromCharCode(from.charCodeAt(0) + k),
  );

/** A filtered line as a reader understands it (SPEC-038 §Data contracts §3), folded as the rule's is. */
const understood = (said: string): string =>
  folded(said)
    .replace(/%([a-z]+)%/g, (whole, r: string) => ROOTS[r.toUpperCase()] ?? whole)
    // A drive that is not `C:`, and the two addresses that are one of a kind.
    .replace(/<drive-\d+>/g, "d:")
    .replace(/<address-\d+ loopback>/g, "127.0.0.1")
    .replace(/<address-\d+ unspecified>/g, "0.0.0.0")
    // A name that is not told, with its ending.
    .replace(/<path extension=(\.[a-z0-9]+)>/g, (_, ending: string) => `?${ending}`)
    .replace(/<name-\d+ [^<>]*>(?=\.)/g, "?");

/**
 * SPEC-040 has no pattern, so a rule writes "whatever stands here" as a row of values. What the filter puts
 * in its place says it too: each row is told by its own form, and each is told by one kind of placeholder.
 */
const ROWS: readonly {
  /** Whether a value of the condition stands for such a row. */
  is: (value: string, row: readonly string[]) => boolean;
  /** Whether the text says it. */
  told: (value: string, text: string, hasScript: boolean) => boolean;
}[] = [
  {
    // `-r 1` to `-r 9`: a port or an address begins there.
    is: (v, row) =>
      /[1-9]$/.test(v) && range("1", "9").every((x) => row.includes(v.slice(0, -1) + x)),
    told: (v, text) =>
      ["<text length=", "<address-"].some((x) => {
        const at = text.indexOf(v.slice(0, -1) + x);
        return (
          at >= 0 &&
          (x !== "<text length=" || / kind=digits /.test(text.slice(at).split(">", 1)[0] as string))
        );
      }),
  },
  {
    // `=@a` to `=@z`: a name begins there.
    is: (v, row) =>
      /[a-z]$/.test(v) && range("a", "z").every((x) => row.includes(v.slice(0, -1) + x)),
    told: (v, text) =>
      /^(?:[?][.]|<(?:text|name|host|domain)[ -])/.test(text.split(v.slice(0, -1))[1] ?? ""),
  },
  {
    // `a.exe` to `z.exe`, and the tools' own names left out: some program, whatever its name.
    is: (v, row) =>
      /^[\\ ]?[^\\ ]{1,5}\.exe$/.test(v) &&
      row.length > 4 &&
      row.every((x) => /^[\\ ]?[^\\ ]{1,5}\.exe$/.test(x)),
    told: (_, text) => text.includes("?.exe"),
  },
  {
    // Four characters that base64 of UTF-16 text has: the script itself is in the text.
    is: (v, row) => /^a[a-z0-9]{2}a$/.test(v) && row.every((x) => /^a[a-z0-9]{2}a$/.test(x)),
    told: (_, __, hasScript) => hasScript,
  },
];

/**
 * The values of the rule's conditions over the line that an example has and its filtered text does not say:
 * the line's own words, those of a script the filter read in it, and what a placeholder tells. A text that
 * does not leave says none.
 */
export function dropped(rule: Rule, raw: Raw): string[] {
  let sent = "";
  try {
    sent = textOf(processOf(raw));
  } catch (error) {
    if (!(error instanceof NotSentHere)) throw error;
  }
  const said = folded(field(sent, "command_line", "decoded"));
  const read = understood(field(sent, "command_line", "decoded"));
  const hasScript = field(sent, "decoded") !== "";
  const was = folded(text(raw.CommandLine) ?? "");
  const gone = rule.conditions
    .filter((c) => c.field === "CommandLine")
    .flatMap((c) => {
      const row = c.values.map((v) => v.toLowerCase());
      return row.filter(
        (v) =>
          was.includes(v) &&
          !said.includes(v) &&
          !read.includes(v) &&
          // A path or a key typed with slashes is told with backslashes.
          !read.includes(v.replace(/(?<=[a-z0-9:])\/(?!\/)/g, "\\")) &&
          !ROWS.some((r) => r.is(v, row) && r.told(v, read, hasScript)),
      );
    });
  return [...new Set(gone)].sort();
}
