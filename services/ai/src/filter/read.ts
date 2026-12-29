/** Reads one text from its first character to its last, each piece once. */
import { account, person } from "./accounts.js";
import { isSid } from "./addresses.js";
import { bracketedScript, encoded } from "./encoded.js";
import { domain, url, address, hashAt, host, sidAt } from "./hosts.js";
import { Line, type LineOptions } from "./line.js";
import { path, fileAfterMark, fileName, pathPart, registryKey } from "./paths.js";
import { asksForSecret, namesSecret, namesVersion } from "./programs.js";
import { quoteAt } from "./quotes.js";
import type { EventState } from "./state.js";
import { cmdSwitchAt, literal, phrase, switchAt } from "./switches.js";
import { MARK } from "./values.js";
import { AFTER, T, find, lower } from "./words.js";
import { MAX_PUNCTUATION } from "./write.js";

/** Whether PowerShell takes what begins at `v` for a parameter, and not for a value. */
const isParameter = (r: Line, v: number): boolean =>
  r.isPowerShell && r.ends.isBlank(v - 1) && /^-[A-Za-z]/.test(r.s.slice(v, v + 2));

/** A run of characters with no sign that ends it. Returns its end. */
function atom(r: Line, i: number): number {
  const { s } = r;
  const re = /[^\s"'\\/:=,;|&()[\]{}<>]+/y;
  re.lastIndex = i;
  let text = re.exec(s)?.[0] ?? (s[i] as string);
  // A sentence's full stop.
  let dots = 0;
  while (text[text.length - 1 - dots] === ".") dots += 1;
  if (dots > 0 && dots < text.length && /[A-Za-z0-9]/.test(text)) text = text.slice(0, -dots);
  const b = i + text.length;
  if (!/[\p{L}\p{N}]/u.test(text)) {
    if ([...text].every((c) => ".@$*?+-!#%~".includes(c)) && text.length <= 3) r.sign(i, b);
    else r.unknown(i, b);
    return b;
  }
  if (namesSecret(text)) {
    // A switch in another alphabet than the list's is a switch: its value may follow a blank.
    const slash = s[i - 1] === "/" && r.starts(i - 1);
    const isSwitch = (slash || /^--?\p{L}/u.test(text)) && !asksForSecret(text);
    const isVariable =
      text.startsWith("$") ||
      /\$(?:\{(?:\w{1,16}:)?|\w{1,16}:)$/.test(s.slice(Math.max(0, i - 19), i));
    // `setx TOKEN x`: the value is the next argument.
    const isPair = r.command.says("pairs") && !asksForSecret(text);
    if (!isVariable && !isSwitch && isPair)
      r.secret(i, b, "switch", (v) => r.runsValues || isParameter(r, v));
    else r.secret(slash ? i - 1 : i, b, isVariable ? "variable" : isSwitch ? "switch" : "key");
  } else if (namesVersion(text)) r.version(i, b, "key");
  if (listedAtom(r, text, i, b)) return b;
  if (/^[0-9]+$/.test(text) && r.endsWord(b)) {
    if (T.number.has(text)) r.number(text, i, b, { listed: true });
    else if (text.length <= 3) r.number(text, i, b);
    else r.unknown(i, b);
    return b;
  }
  // `-5`: the sign, then the rest.
  if (/^[-+][0-9]{1,3}$/.test(text) && r.starts(i) && r.endsWord(b)) {
    r.sign(i);
    r.number(text.slice(1), i + 1, b);
    return b;
  }
  if (/^[@!]/.test(text)) return afterMarks(r, text, i, b);
  // `*S-1-1-0`: how `net` and `icacls` take a SID.
  if (text.startsWith("*") && isSid(text.slice(1)) && r.starts(i) && r.endsWord(b)) {
    r.sign(i);
    sidAt(r, text.slice(1), i + 1, b);
    return b;
  }
  if (/^v?\d+(?:\.\d+){1,4}$/i.test(text)) {
    r.hole(() => "<version>", i, b);
    return b;
  }
  if (hashAt(r, text, i, b) || members(r, text, i, b)) return b;
  if (/^\$[A-Za-z_]\w*$/.test(text)) {
    r.sign(i);
    r.unknown(i + 1, b);
    return b;
  }
  const mail = /^([A-Za-z0-9._+-]{1,64})@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)$/.exec(text);
  if (mail !== null) {
    const [, name = "", where = ""] = mail;
    if (T.tld.has(`.${where.split(".").at(-1)?.toLowerCase()}`)) {
      const at = i + name.length;
      person(r, name, i, at);
      r.mark("@", at, at + 1);
      host(r, where, at + 1, b);
      return b;
    }
  }
  if (/^[\w.-]+$/.test(text) && text.includes(".")) {
    const labels = text.split(".");
    const last = `.${labels.at(-1)?.toLowerCase()}`;
    const isFile =
      T.extension.has(last) &&
      !T.domain.has(text.toLowerCase()) &&
      (last !== ".com" || (labels.length === 2 && text.length <= 4));
    if (!isFile && T.tld.has(last) && !text.startsWith("-") && domain(r, text, i, b)) return b;
  }
  if (/^[\p{L}\p{N}_.$~+*-]+$/u.test(text) && r.endsWord(b) && fileName(r, text, i)) return b;
  r.unknown(i, b);
  return b;
}

/** A word of the list, or a name of the event's own, as a whole run. */
function listedAtom(r: Line, text: string, i: number, b: number): boolean {
  const { s } = r;
  const l = lower(text);
  const take = (word: string | undefined, kind: string): boolean => {
    if (word === undefined) return false;
    r.word(word, i, b, kind);
    return true;
  };
  if (l !== null && take(T.files.get(l), "files")) return true;
  if (r.ownName(text, i, b)) return true;
  if (l === null || !r.endsWord(b)) return false;
  if (!r.isAfter(i, /[A-Za-z0-9_-]/) && take(T.bare.get(l), "bare")) return true;
  if (r.place.command && take(T.command.get(l), "command")) return true;
  if (s[i - 1] === ":" && s[i - 2] === ":" && take(T.member.get(l), "member")) return true;
  for (const tool of r.place.named()) {
    const hit = AFTER.get(tool)?.get(l);
    if (hit !== undefined && r.place.allows(`after ${tool}`, hit))
      return take(hit, `after ${tool}`);
  }
  for (const kind of ["variable", "code"] as const) if (take(T[kind].get(l), kind)) return true;
  return false;
}

/** `@name`, `!name`: the signs, then the rest, when the rest is known. */
function afterMarks(r: Line, text: string, i: number, b: number): number {
  let n = 1;
  while (text[n] === "@" || text[n] === "!") n += 1;
  const before = r.save();
  if (n <= MAX_PUNCTUATION) {
    r.sign(i, i + n);
    const end = atom(r, i + n); // Once: what follows begins with neither.
    if (r.out.slice(before.pieces + n).some((t) => t.known)) return end;
  }
  r.goBack(before);
  r.unknown(i, b);
  return b;
}

/** `$client.DownloadString`, `.Invoke`: the members, whatever they hang from. */
function members(r: Line, text: string, i: number, b: number): boolean {
  const chain = /^(\$?[A-Za-z_]\w*)?((?:\.[A-Za-z]\w*)+)$/.exec(text);
  if (chain === null || !r.endsWord(b)) return false;
  const names = (chain[2] as string)
    .slice(1)
    .split(".")
    .map((x) => find("member", x));
  const head = chain[1] ?? "";
  const isVariable = head.startsWith("$");
  const listed = head === "" ? "" : (find("variable", head) ?? find("bare", head));
  if (names.some((x) => x === undefined)) return false;
  if (head !== "" && !isVariable && listed === undefined && r.s[b] !== "(") return false;
  let p = i;
  if (head !== "" && listed !== undefined)
    r.word(listed, p, p + head.length, isVariable ? "variable" : "bare");
  else if (isVariable) {
    r.sign(p);
    r.unknown(p + 1, p + head.length);
  } else if (head !== "") r.unknown(p, p + head.length);
  p += head.length;
  for (const x of names as string[]) {
    r.mark(".", p, p + 1);
    r.word(x, p + 1, p + 1 + x.length, "member");
    p += 1 + x.length;
  }
  return true;
}

/** The encoded script at `i` that a switch before it waits for; returns its end, or 0. */
function waited(r: Line, i: number): number {
  if (r.wantsEncoded === null) return 0;
  const { from, isOwn } = r.wantsEncoded;
  r.wantsEncoded = null;
  return encoded(r, i, from, isOwn);
}

/** What begins at `i`, where something may begin; returns its end, or 0. */
function beginning(r: Line, i: number, c: string): number {
  // What holds a value, or parts two of a row, is not the value that a switch before it waits for.
  const isHolder =
    /["'([{@,:=]/.test(c) || (c === "\\" && /^\\+(?:["']|\n)/.test(r.s.slice(i, i + 9)));
  if (r.wantsEncoded !== null) {
    if (c === "(") bracketedScript(r, i, r.wantsEncoded.isOwn);
    const end = isHolder ? 0 : waited(r, i);
    if (end > 0) return end;
  }
  // An account with no name: `-u :password`.
  const isNameless = c === ":" && /[\s"']/.test(r.s[i - 1] ?? "");
  if (r.wantsUser !== null && (!isHolder || isNameless)) {
    const known = r.wantsUser === "known";
    r.wantsUser = null;
    if (isNameless) {
      r.command.say("account");
      if (known) r.secretFrom(i + 1, quoteAt(r, i - 1), i - 1);
    } else {
      const end = account(r, i, known);
      if (end > 0) return end;
    }
  }
  // A key before an address: `HKCU://` is no scheme.
  return (
    phrase(r, i) ||
    switchAt(r, i) ||
    literal(r, i) ||
    registryKey(r, i) ||
    url(r, i) ||
    fileAfterMark(r, i) ||
    path(r, i)
  );
}

export function readLine(e: EventState, raw: string, options: LineOptions = {}): Line {
  const r = new Line(e, raw, options);
  const { s } = r;
  let i = 0;
  while (i < s.length) {
    const c = s[i] as string;
    r.arrive(i);
    if (c === " ") {
      let p = i;
      while (s[p] === " ") p += 1;
      r.blank(i, p);
      i = p;
      continue;
    }
    if (c === "\n") {
      r.endCommand(i);
      r.hole(() => "<newline>", i, i + 1, { piece: "<newline>" });
      i += 1;
      continue;
    }
    const told = r.toldAt(i);
    if (told !== null) {
      r.hole(() => told.text, i, told.end);
      i = told.end;
      continue;
    }
    if (s.startsWith(MARK, i)) {
      const end = waited(r, i);
      if (end === 0) r.hole(() => MARK, i, i + MARK.length);
      i = end || i + MARK.length;
      continue;
    }
    if (r.whole && i === 0) {
      const end = path(r, 0);
      if (end > 0) {
        i = end;
        continue;
      }
      pathPart(r, 0, s.length);
      if (r.out.length > 0) break;
    }
    const mayBegin = r.starts(i);
    const end = (c === "/" ? cmdSwitchAt(r, i) : 0) || (mayBegin ? beginning(r, i, c) : 0);
    if (end > 0) {
      i = end;
      continue;
    }
    const to = /(?:[12]?>{1,2}(?:&[12](?![\w.-]))?|<)/y;
    to.lastIndex = i;
    const m = to.exec(s);
    if (m !== null && (/[<>]/.test(c) || mayBegin)) {
      r.redirect(m[0], i, i + m[0].length);
      i += m[0].length;
      continue;
    }
    if (/["'\\/:=,;|&()[\]{}]/.test(c)) {
      if (/[;|&]/.test(c)) r.endCommand(i);
      r.sign(i);
      i += 1;
      continue;
    }
    i = atom(r, i);
  }
  return r;
}

/** A column that holds an address alone; `null` when it holds none. */
export function readAddress(e: EventState, value: string): ((x: EventState) => string) | null {
  const r = new Line(e, "");
  return address(r, value, 0, 0) ? (r.out[0]?.make ?? null) : null;
}
