/**
 * Whether one filtered line, path or script holds only words of the list, each where §Data contracts §1
 * lets it stand, placeholders, numbers and fixed signs (SPEC-038 §Requirements F1, F4).
 */
import { WORDS } from "../words/index.js";
import {
  SPELLED,
  WITH_WORDS,
  has,
  isCommandOfPowerShell,
  kindsOf,
  lengthsAt,
  takesParameter,
} from "./dictionary.js";
import { LANGUAGE } from "./language.js";
import { type Numbers, placeholderAt } from "./placeholders.js";

const BOUNDS = LANGUAGE.bounds;

/** What an event has used of its bounds so far, all its fields together. */
export interface Spent {
  digits: number;
  letters: string;
  numbers: Numbers;
}

const WORD_CHAR = /[A-Za-z0-9_-]/;
const ALNUM = /[A-Za-z0-9_]/;
const PUNCTUATION: ReadonlySet<string> = new Set(" \\/:=,;|&()[]{}\"'.@$*?+-!#%~");
const RUNS_NEXT: ReadonlySet<string> = new Set([
  "/c",
  "/k",
  "/r",
  "-c",
  "-co",
  "-com",
  "-comm",
  "-comma",
  "-comman",
  "-command",
  "-commandwithargs",
]);
const SWITCH_KINDS: ReadonlySet<string> = new Set(["switch", "letter", "operator", "param"]);
const PARTS_NO_NUMBERS: ReadonlySet<string> = new Set(["extension", "prefix"]);
const ANYWHERE: ReadonlySet<string> = new Set(["files", "bare", "variable", "code", "number"]);
/** What stands before a share: the computer of a path of the network. */
const COMPUTER = /(?:^|[^\\])\\\\(?:<[^<>]*>|[A-Za-z0-9_.@-])+\\$/;
const ROOTS: ReadonlySet<string> = new Set([
  "WINDIR",
  "PROGRAMFILES",
  "PROGRAMDATA",
  "PROFILE",
  "TEMP",
  "PUBLIC",
  "VOLUME",
]);

interface State {
  /** A command may begin here. */
  commandPlace: boolean;
  /** After a `=`. */
  assigned: boolean;
  /** After `powershell`, before its first command. */
  fresh: boolean;
  /** After a word of a program, or a `:`. */
  follows: boolean;
  /** After a value. */
  operand: boolean;
  /** After a switch. */
  switched: boolean;
  hosts: Set<string>;
  tools: string[];
  cmdlets: string[];
  /** One-letter switches side by side. */
  run: { last: string; fell: boolean } | null;
  /** A number was seen, and no word of the list since. */
  number: boolean;
  /** cmd was named, and none of its three switches came that say that a command follows. */
  cmdsRun: boolean;
  lastKind: string;
}

const isSwitch = (kind: string): boolean => SWITCH_KINDS.has(kind) || kind.startsWith("takes ");
const named = (state: State, tool: string): boolean =>
  state.hosts.has(tool) || state.tools.includes(tool);

/** Whether an operator of PowerShell may stand here: with a value before it, but for three. */
function operatorHere(word: string, state: State): boolean {
  if (!state.hosts.has("powershell")) return false;
  if (/^-b?not$/.test(word)) return !state.operand && !state.switched;
  return state.operand || (!state.switched && /^-(?:join|split)$/.test(word));
}

/** The words of the list that begin at `i` and may end where they do, the longest first. */
function* wordsAt(text: string, i: number): Generator<string> {
  // A word is glued to nothing before it, but for an ending, and to nothing after it.
  if (i > 0 && text[i] !== "." && WORD_CHAR.test(text[i - 1] as string)) return;
  for (const lengths of [lengthsAt(text.slice(i, i + 2)), lengthsAt(text[i] as string)])
    for (const n of lengths)
      if (i + n <= text.length && !ALNUM.test(text[i + n] ?? "")) yield text.slice(i, i + n);
}

/** The kind a word is legal as between `i` and `j`, or `null`. */
function legal(
  kinds: ReadonlySet<string>,
  text: string,
  i: number,
  j: number,
  state: State,
): string | null {
  const before = text[i - 1] ?? "";
  const after = text[j] ?? "";
  if (after === "-" && !kinds.has("prefix")) return null;
  const word = text.slice(i, j);
  for (const kind of kinds) {
    if (ANYWHERE.has(kind)) return kind;
    if (isSwitch(kind)) {
      if (before !== "" && !/[\s"'(=,;:[{|&>]/.test(before)) continue;
      if (/^\.[A-Za-z0-9]/.test(text.slice(j, j + 2))) continue; // `/t.co` is a domain after a sign.
      if (kind === "switch" || kind === "letter") return kind;
      if (kind === "operator" && operatorHere(word, state)) return kind;
      if (kind === "param" && state.cmdlets.some((c) => takesParameter(c, word))) return kind;
      if (kind.startsWith("takes ") && named(state, kind.slice(6))) return kind;
      continue;
    }
    if (
      kind === "path" &&
      (before === "\\" ||
        before === "/" ||
        after === "\\" ||
        (after === ":" && text[j + 1] === "\\"))
    )
      return kind;
    if (kind === "share" && COMPUTER.test(text.slice(0, i))) return kind;
    if (kind === "member" && (before === "." || (before === ":" && text[i - 2] === ":")))
      return kind;
    if (kind === "command" && state.commandPlace) return kind;
    if (kind === "scheme" && text.startsWith("://", j)) return kind;
    if (kind === "domain" && (before !== "." || text.startsWith("<name>.", i - 7))) return kind;
    if (
      kind === "extension" &&
      (before === "*" || before === ">" || state.lastKind === "extension")
    )
      return kind;
    if (kind === "prefix" && text.startsWith("<name-", j)) return kind;
    if (kind.startsWith("after ")) {
      const tool = kind.slice(6);
      // An entry of the list that begins by a parameter stands after a command that takes it, as the parameter.
      const parameter = /^-\w+(?=[ :])/.exec(word)?.[0];
      const isTaken =
        parameter === undefined || state.cmdlets.some((c) => takesParameter(c, parameter));
      if (named(state, tool) && isTaken && (!WORDS.inOrder.includes(tool) || state.follows))
        return kind;
    }
  }
  return null;
}

/** A program was named: a host's words pass to the end, those of the last three others that have any. */
function name(state: State, stem: string): void {
  const tool = Object.hasOwn(WORDS.sameAfter, stem) ? (WORDS.sameAfter[stem] as string) : stem;
  if (WORDS.hosts.includes(tool)) {
    state.hosts.add(tool);
    if (tool === "powershell") state.fresh = true;
    if (tool === "cmd") state.cmdsRun = true;
  } else if (WITH_WORDS.has(tool))
    state.tools = [...state.tools.filter((x) => x !== tool), tool].slice(-3);
}

/** After anything that is no word of the list and no sign. */
function plain(state: State, kind: string): void {
  state.commandPlace = false;
  state.assigned = false;
  state.follows = false;
  state.operand = true;
  state.switched = false;
  state.run = null;
  state.lastKind = kind;
}

/** Few one-letter switches in an event, in the alphabet's order in a row but for the last, no word among them. */
function letterFault(letter: string, state: State, spent: Spent): string | null {
  if (state.run?.fell === true) return "one-letter switches out of order";
  state.run = { last: letter, fell: state.run !== null && letter <= state.run.last };
  if (!spent.letters.endsWith(letter)) spent.letters += letter;
  if (spent.letters.length > BOUNDS.letters)
    return `more than ${BOUNDS.letters} one-letter switches`;
  for (let n = 3; n <= spent.letters.length; n += 1)
    if (SPELLED.has(spent.letters.slice(-n))) return "one-letter switches that spell a word";
  return null;
}

/** What a word of the list changes for what comes after it. */
function afterWord(word: string, kinds: ReadonlySet<string>, kind: string, state: State): void {
  const low = word.toLowerCase();
  const program =
    kinds.has("files") || kinds.has("bare") || (kinds.has("command") && state.commandPlace);
  if (program) {
    const command = Object.hasOwn(WORDS.alias, low)
      ? (WORDS.alias[low] as string)
      : isCommandOfPowerShell(word)
        ? word
        : undefined;
    if (command !== undefined && (state.commandPlace || state.assigned || state.fresh)) {
      state.cmdlets = [...state.cmdlets.filter((x) => x !== command), command].slice(-2);
      state.fresh = false;
    }
    name(state, low.replace(/\.(?:exe|com|cmd|msc)$/, ""));
  }
  if (!PARTS_NO_NUMBERS.has(kind)) state.number = false;
  state.follows = program || kind.startsWith("after ");
  state.commandPlace = (kind === "switch" || kind === "letter") && RUNS_NEXT.has(low);
  state.assigned = false;
  state.operand = !isSwitch(kind);
  state.switched = isSwitch(kind) && kind !== "operator";
  state.lastKind = kind;
}

/** What a sign changes for what comes after it. */
function afterSign(c: string, state: State): void {
  if (c !== " ") state.run = null;
  if (!/[ "']/.test(c)) {
    if (/[|&;({]/.test(c)) state.commandPlace = true;
    else if (c !== "@") state.commandPlace = false;
    if (c !== "@") state.assigned = c === "=";
    if (/[|&;]/.test(c)) state.fresh = false;
    state.follows = c === ":";
    state.operand = /[)\]}*]/.test(c);
    state.switched = false;
  }
  state.lastKind = "";
}

/** `null` when a line is closed; otherwise why not. `given` names the programs that run it. */
export function whyLineNotClosed(
  text: string,
  given: readonly string[],
  spent: Spent,
): string | null {
  if (!/^[\x20-\x7e]*$/.test(text)) return "a character outside printable ASCII";
  const state: State = {
    commandPlace: true,
    assigned: false,
    fresh: false,
    follows: false,
    operand: false,
    switched: false,
    hosts: new Set(),
    tools: [],
    cmdlets: [],
    run: null,
    number: false,
    cmdsRun: false,
    lastKind: "",
  };
  for (const tool of given) name(state, tool);
  let punctuation = 0;
  let i = 0;
  while (i < text.length) {
    const c = text[i] as string;
    if (c === "<" || c === ">" || ((c === "1" || c === "2") && text[i + 1] === ">")) {
      const n = c === "<" ? placeholderAt(text, i, spent.numbers) : 0;
      if (n > 0) {
        const newline = text.startsWith("<newline>", i);
        plain(state, "placeholder");
        state.commandPlace = newline;
        if (newline) state.fresh = false;
        state.switched = text.startsWith("<switch>", i);
        state.operand = !newline && !state.switched;
        punctuation = 0;
        i += n;
        continue;
      }
      const m = /^(?:[12]?>{1,2}(?:&[12])?|<)(?= |$)/.exec(text.slice(i, i + 6));
      if (m === null || (i > 0 && text[i - 1] !== " "))
        return `at ${i}, no placeholder that is allowed there and no redirection`;
      plain(state, "");
      state.operand = false;
      punctuation = 0;
      i += m[0].length;
      continue;
    }
    if (c === "%") {
      const m = /^%([A-Z_()0-9]{2,30})%/.exec(text.slice(i, i + 34));
      if (m !== null && (ROOTS.has(m[1] as string) || has("environment", m[1] as string))) {
        plain(state, "root");
        punctuation = 0;
        i += m[0].length;
        continue;
      }
    }
    // The system's drive; another is a placeholder.
    if (
      c === "C" &&
      text[i + 1] === ":" &&
      (text[i + 2] === undefined || /[\\/\s"',;)&|<]/.test(text[i + 2] as string)) &&
      (i === 0 || !WORD_CHAR.test(text[i - 1] as string))
    ) {
      plain(state, "drive");
      punctuation = 0;
      i += 2;
      continue;
    }
    // `<name>.` before a listed domain: `.raw` and `.rb` are endings as well as the start of one.
    if (c === "." && text.startsWith("<name>", i - 6)) {
      const domain = lengthsAt(text.slice(i + 1, i + 3))
        .map((n) => text.slice(i + 1, i + 1 + n))
        .find((d) => has("domain", d) && !WORD_CHAR.test(text[i + 1 + d.length] ?? ""));
      if (domain !== undefined) {
        plain(state, "domain");
        state.number = false;
        punctuation = 0;
        i += 1 + domain.length;
        continue;
      }
    }
    let taken = 0;
    for (const word of wordsAt(text, i)) {
      const n = word.length;
      const kinds = kindsOf(word);
      if (kinds === undefined) continue;
      let kind = legal(kinds, text, i, i + n, state);
      if (kind === null) continue;
      // Whatever else it is, it is counted, but for cmd's own that says that a command follows: one for each cmd.
      if (/^[-/][a-z]$/.test(word)) {
        const isCmds = state.cmdsRun && /^\/[ckr]$/.test(word);
        kind = isCmds ? "switch" : "letter";
        if (isCmds) state.cmdsRun = false;
      }
      if (kind === "number") break; // Below, with the others.
      taken = n;
      if (kind === "letter") {
        const why = letterFault(word[1] as string, state, spent);
        if (why !== null) return `${why}, at ${i}`;
      } else state.run = null;
      afterWord(word, kinds, kind, state);
      break;
    }
    if (taken > 0) {
      punctuation = 0;
      i += taken;
      continue;
    }
    const digits = /^[0-9]+/.exec(text.slice(i, i + 8));
    if (digits !== null) {
      const n = digits[0].length;
      const after = text[i + n] ?? "";
      if (n > BOUNDS.number && !has("number", digits[0]))
        return `a number of more than ${BOUNDS.number} digits that the list does not hold, at ${i}`;
      if (ALNUM.test(text[i - 1] ?? "") || (after !== "" && WORD_CHAR.test(after)))
        return `a number glued to a word, at ${i}`;
      if (state.number) return `two numbers with no word between them, at ${i}`;
      if (n <= BOUNDS.number) spent.digits += n;
      if (spent.digits > BOUNDS.digits) return tooManyDigits;
      plain(state, "number");
      state.number = true;
      punctuation = 0;
      i += n;
      continue;
    }
    if (PUNCTUATION.has(c)) {
      punctuation = c === " " ? 0 : punctuation + 1;
      if (punctuation > BOUNDS.signs) return `more than ${BOUNDS.signs} signs in a row, at ${i}`;
      afterSign(c, state);
      i += 1;
      continue;
    }
    return `at ${i}, no word of the list where it may stand, no placeholder and no fixed sign`;
  }
  return null;
}

export const tooManyDigits = `more than ${BOUNDS.digits} digits in the event's short numbers`;
