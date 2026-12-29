/**
 * Paths: the roots that Windows knows, a profile's folder, and each part by what the list holds
 * (SPEC-038 §Data contracts §3).
 */
import { hashAt, host, sidAt } from "./hosts.js";
import type { Line, Token } from "./line.js";
import { PROFILE } from "./own-names.js";
import { RUNNABLE, namesSecret } from "./programs.js";
import { ownQuote } from "./quotes.js";
import type { EventState } from "./state.js";
import { SPACED, T, find, isProgram, lower, programFile, tellsTool } from "./words.js";

const ROOT_OF_VARIABLE: Readonly<Record<string, string>> = {
  windir: "WINDIR",
  systemroot: "WINDIR",
  programfiles: "PROGRAMFILES",
  "programfiles(x86)": "PROGRAMFILES",
  programw6432: "PROGRAMFILES",
  programdata: "PROGRAMDATA",
  allusersprofile: "PROGRAMDATA",
  userprofile: "PROFILE",
  temp: "TEMP",
  tmp: "TEMP",
  public: "PUBLIC",
};
/**
 * What Windows takes before a path to pass it to the kernel as it is: `\\?\`, `\\.\`, `\??\`, and the root of
 * the kernel's own names behind one of them, with the folder where it keeps the drives' letters.
 */
const SIGNS = String.raw`(?:[\\/]{2}[?.]|\\\?\?)[\\/]+`;
const KERNEL = String.raw`${SIGNS}(?:GLOBALROOT[\\/]+(?:(?:\?\?|DosDevices|GLOBAL\?\?)[\\/])?)?`;
/** A path's root, with what stands before it: a drive, a volume of the kernel's or by its number, Windows' folder. */
const ROOTED = new RegExp(
  String.raw`(?:${KERNEL})?(?:([A-Za-z]):[\\/]|\\?Device[\\/]HarddiskVolume\d{1,3}[\\/]|\\SystemRoot\\)|${KERNEL}(?:SystemRoot[\\/]|Volume\{[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}[\\/])`,
  "iy",
);
/** A computer's name, and what may stand after one. */
const COMPUTER = String.raw`([^\\/\s"'<>|&:;,=()]{1,255})(?=[\\/]|$|[\s"',;)&|])`;
/**
 * What stands before a computer's name in the kernel's own names for the network: `UNC`, or the driver that
 * reaches it, with the mapped drive and the session it may have.
 */
const REMOTE = new RegExp(
  String.raw`(?:${SIGNS}UNC[\\/]+|(?:${KERNEL})?\\?Device[\\/]+(?:Mup|LanmanRedirector|WebDavRedirector)[\\/]+(?:;[^\\/\s"'<>|&]{0,64}[\\/]+)*)${COMPUTER}`,
  "iy",
);
const UNC = new RegExp(String.raw`\\\\(?:\\\\)?${COMPUTER}`, "y");
/** Another name of the kernel's: a device. */
const DEVICE = new RegExp(String.raw`${SIGNS}(?=[^\\/\s"'])`, "iy");
const HIVE =
  /(Registry::)?(HKLM|HKCU|HKCR|HKU|HKCC|HKEY_[A-Z_]{4,20})(?:(:?)[\\/]|(:)(?=[A-Za-z]))/iy;
/** A part of a path: where it begins, where it ends, and where the separator before it is. */
type Part = readonly [number, number, number];

/** The end of a name of the list, or of the event's user, that begins at `i` and goes on after the blank at `p`. */
function spacedName(r: Line, i: number, p: number): number {
  const { s } = r;
  const first = lower(s.slice(i, p).split(" ", 1)[0] as string);
  const ends = (n: number): boolean =>
    i + n > p && (i + n >= s.length || /[\\/"'<>|\n:,;=& )]/.test(s[i + n] as string));
  for (const k of (first === null ? undefined : SPACED.get(first)) ?? [])
    if (ends(k.length) && lower(s.slice(i, i + k.length)) === k) return i + k.length;
  for (const k of r.e.own.users)
    if (k.includes(" ") && ends(k.length) && s.slice(i, i + k.length).toLowerCase() === k)
      return i + k.length;
  return 0;
}

/** The end of the part of a path that begins at `i`. */
function partEnd(r: Line, i: number, quote: string): number {
  const { s } = r;
  let depth = 0;
  let p = i;
  for (; p < s.length; p += 1) {
    const c = s[p] as string;
    if (c === "\\" || c === "/" || /["<>|\n:,;='&]/.test(c)) break;
    // What a shell would run inside a name is no name: `$(...)`, and a bracket that holds a program.
    if (!r.whole && p >= r.imageEnd && /[$@({]/.test(c)) {
      if (/^[$@][({]/.test(s.slice(p, p + 2))) break;
      if (
        /[({]/.test(c) &&
        (/^[^)}\\/"]{0,80}/.exec(s.slice(p + 1, p + 81))?.[0] ?? "")
          .split(/[^A-Za-z0-9_.-]+/)
          .some((x) => isProgram(x) || T.command.has(x.toLowerCase()))
      )
        break;
    }
    if (c === "(") depth += 1;
    if (c === ")") {
      if (depth === 0) break;
      depth -= 1;
    }
    if (c !== " " || r.whole || p < r.imageEnd) continue;
    if (p - i > 255) break; // No name in a path is longer.
    const soFar = s.slice(i, p);
    if (s[p + 1] === "\\" && s[p + 2] !== "\\" && /^windows$/i.test(soFar)) continue; // `C:\Windows \System32`
    const known = spacedName(r, i, p);
    if (known > 0) {
      p = known - 1;
      continue;
    }
    // Without its quotes a blank ends the path, whatever comes after: the words there are to be read.
    if (
      quote === "" ||
      /^\s|^[-/\\]/.test(s.slice(p + 1, p + 2)) ||
      p + 1 >= s.length ||
      RUNNABLE.test(soFar)
    )
      break;
    const rest = s.slice(p + 1, p + 301);
    const inside = rest.slice(0, Math.max(0, rest.indexOf(quote)));
    if (/[<>|=\n]/.test(inside)) break;
    // A program of the list with no ending has what it takes after it; so has one that nobody knows, when a
    // program or a tool's own word comes later in what would be its name.
    if (programFile(soFar) !== undefined) break;
    const words = (/^[^\\/]*/.exec(inside)?.[0] ?? "").split(/[^\w.+-]+/);
    if (words.some((x) => isProgram(x) || tellsTool(x))) break;
  }
  return p;
}

/** The parts from `i` on, and where the path stops. */
function partsFrom(r: Line, i: number, quote: string): { parts: Part[]; end: number } {
  const { s } = r;
  const parts: Part[] = [];
  let separator = i - 1;
  let p = i;
  for (;;) {
    // A separator written twice, as inside a JSON, is one.
    while (s[p] === "\\" || s[p] === "/") p += 1;
    const end = partEnd(r, p, quote);
    parts.push([p, end, separator]);
    if (s[end] !== "\\" && s[end] !== "/") return { parts, end };
    separator = end;
    p = end + 1;
  }
}

/** Whether the act leaves a profile's folder out: the event's own user's, or one of a word that runs the program. */
const isLeftOut = (r: Line, user: string): boolean =>
  r.isOwn(user) === "user" || r.e.own.runsFrom.has(user.toLowerCase());

/** A profile's folder. */
function profile(r: Line, a: number, b: number): void {
  const user = r.s.slice(a, b);
  if (r.isOwn(user) !== "user" && !PROFILE.test(user)) pathPart(r, a, b);
  else if (isLeftOut(r, user)) r.who((e) => e.numbered("user", user), a, b);
  else r.hole((e) => e.numbered("user", user), a, b);
}

/** A name made up behind one of the list's beginnings, as `7zO` and what an archive's program adds. */
function prefixed(r: Line, text: string, a: number, b: number): boolean {
  const l = lower(text);
  if (l === null) return false;
  for (const [k, listed] of T.prefix)
    if (l.length > k.length && l.startsWith(k)) {
      r.part(listed, a, a + k.length, "prefix");
      r.name(a + k.length, b);
      return true;
    }
  return false;
}

/** `name.ext`, `name.pdf.exe`, `*.log`: the name goes, what the list holds of its endings stays. */
export function fileName(r: Line, text: string, a: number): boolean {
  const m = /^(.*?)((?:\.[A-Za-z0-9-]{1,16}){1,2})$/s.exec(text);
  if (m === null) return false;
  const typed = (m[2] as string).match(/\.[^.]+/g) ?? [];
  let stem = m[1] as string;
  let endings = typed.map((x) => find("extension", x));
  if (endings.at(-1) === undefined) return false;
  if (endings.length === 2 && endings[0] === undefined) {
    stem += typed[0] as string;
    endings = [endings[1]];
  }
  const from = a + stem.length;
  if (stem === "") return false;
  if (stem === "*") r.mark("*", a, from);
  else if (!prefixed(r, stem, a, from) && !r.ownName(stem, a, from, true))
    r.name(a, from, RUNNABLE.test(text) ? "program" : "file");
  let p = from;
  for (const x of endings as string[]) {
    r.part(x, p, p + x.length, "extension");
    p += x.length;
  }
  return p === a + text.length;
}

/**
 * One part of a path. The last one may name a secret, whose value stands right after a sign or, of a key of the
 * registry, after a blank: whoever writes a line names its folders, and what follows one is another argument. And
 * it may be a program of the list by its name alone. Of a computer the first part is a share, and a key holds no
 * files.
 */
export function pathPart(
  r: Line,
  a: number,
  b: number,
  of: "path" | "computer" | "key" = "path",
): void {
  const text = r.s.slice(a, b);
  if (text === "") return;
  const isLast = !/[\\/]/.test(r.s[b] ?? "");
  if (isLast && namesSecret(text)) {
    if (of === "key")
      r.secret(
        r.pathFrom,
        b,
        "switch",
        (v, hasSign) => r.runsValues || (!hasSign && /^[-/]/.test(r.s[v] ?? "")),
      );
    else if (/^(?:\\{0,3}["'])?[:=]{1,2}[^\s:=]/.test(r.s.slice(b, b + 8)))
      r.secret(r.pathFrom, b, "key");
  }
  if (/^\.{1,2}$/.test(text) || /^\*(?:\.\*)?$/.test(text)) {
    r.sign(a, b);
    return;
  }
  if (sidAt(r, text, a, b)) return;
  if (variable(r, text, a, b)) return;
  const l = lower(text);
  const file = l === null ? undefined : T.files.get(l);
  if (file !== undefined) {
    r.word(file, a, b, "files");
    return;
  }
  if (r.ownName(text, a, b, true)) return;
  if (l !== null)
    for (const kind of ["share", "path", "bare"] as const) {
      const hit = kind === "share" && of !== "computer" ? undefined : T[kind].get(l);
      if (hit !== undefined) {
        r.word(hit, a, b, kind);
        return;
      }
    }
  const program = isLast && of === "path" ? programFile(text) : undefined;
  if (program !== undefined) {
    r.word(program, a, b, "files");
    return;
  }
  if (/^\{?[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\}?$/i.test(text)) {
    r.hole(() => "<guid>", a, b);
    return;
  }
  if (/^v?\d+(?:\.\d+){1,4}$/i.test(text)) {
    r.hole(() => "<version>", a, b);
    return;
  }
  if (/^\d{1,3}$/.test(text)) {
    r.number(text, a, b);
    return;
  }
  if (hashAt(r, text, a, b)) return;
  if (fileName(r, text, a)) return;
  if (prefixed(r, text, a, b)) return;
  r.name(a, b);
}

/** A root that Windows knows. The act keeps it as it was typed, but for its case and a profile's folder in it. */
function root(r: Line, name: string, a: number, b: number, apart?: Token["apart"]): void {
  r.hole(() => `%${name}%`, a, b, apart === undefined ? { folded: true } : { folded: true, apart });
}

/** `%NAME%`: a folder everybody has, or a variable of the list. */
function variable(r: Line, text: string, a: number, b: number): boolean {
  const name = /^%([A-Za-z_()0-9]{2,30})%$/.exec(text)?.[1]?.toLowerCase();
  if (name === undefined) return false;
  const listed = T.environment.get(name);
  if (Object.hasOwn(ROOT_OF_VARIABLE, name)) root(r, ROOT_OF_VARIABLE[name] as string, a, b);
  else if (listed !== undefined) r.part(`%${listed}%`, a, b, "environment");
  else return false;
  return true;
}

/** The parts of a path after its root. */
function rest(
  r: Line,
  parts: readonly Part[],
  from: number,
  of: "path" | "computer" | "key" = "path",
): void {
  for (let k = from; k < parts.length; k += 1) {
    const [a, b, separator] = parts[k] as Part;
    r.separator(separator, a);
    const parent = parts[k - 1];
    // A profile's folder anywhere else than under the system's drive.
    if (
      parent !== undefined &&
      b > a &&
      /^(?:users|documents and settings)$/i.test(r.s.slice(parent[0], parent[1])) &&
      !T.path.has(lower(r.s.slice(a, b)) ?? "")
    )
      profile(r, a, b);
    else pathPart(r, a, b, of === "computer" && k > 0 ? "path" : of);
  }
}

/** The system's drive by its letter; another is one of the event's, since letters in a row spell. */
function drive(r: Line, letter: string, a: number, b: number): void {
  if (letter.toUpperCase() === "C") r.part("C:", a, b, "drive");
  else r.hole((e) => e.numbered("drive", letter), a, b);
}

/** What follows a drive, or a device of the kernel's. */
function rooted(
  r: Line,
  i: number,
  prefix: string,
  letter: string | undefined,
  quote: string,
): number {
  const { s } = r;
  const { parts, end } = partsFrom(r, i + prefix.length, quote);
  const t = parts.map(([a, b]) => (lower(s.slice(a, b)) ?? "?").replace(/\.+$/, ""));
  const system = letter === undefined || letter.toLowerCase() === "c";
  const stop = (k: number): number => parts[k - 1]?.[1] ?? i;
  const whole = (name: string, k: number): void => {
    root(r, name, i, stop(k));
    rest(r, parts, k);
  };
  if (/SystemRoot/i.test(prefix)) {
    root(r, "WINDIR", i, i + prefix.length - 1);
    rest(r, parts, 0);
  } else if (system && t[0] === "windows") whole("WINDIR", 1);
  else if (system && /^(?:program files(?: \(x86\))?|progra~[12])$/.test(t[0] ?? ""))
    whole("PROGRAMFILES", 1);
  else if (system && t[0] === "programdata") whole("PROGRAMDATA", 1);
  else if (system && t[0] === "users" && t[1] === "public") whole("PUBLIC", 2);
  else if (
    system &&
    t[0] === "users" &&
    parts[1] !== undefined &&
    t[1] !== "" &&
    !["default", "default user", "all users"].includes(t[1] as string)
  ) {
    const [a, b, separator] = parts[1];
    const user = s.slice(a, b);
    if (
      t[2] === "appdata" &&
      t[3] === "local" &&
      t[4] === "temp" &&
      (r.isOwn(user) === "user" || (PROFILE.test(user) && !user.includes(" ")))
    ) {
      const make = isLeftOut(r, user) ? (e: EventState) => e.numbered("user", user) : null;
      root(r, "TEMP", i, stop(5), { a, b, make });
      rest(r, parts, 5);
    } else {
      root(r, "PROFILE", i, stop(1));
      r.separator(separator, a);
      profile(r, a, b);
      rest(r, parts, 2);
    }
  } else {
    if (letter === undefined) root(r, "VOLUME", i, i + prefix.length - 1);
    else drive(r, letter, i, i + prefix.length - 1);
    rest(r, parts, 0);
  }
  return end;
}

/** What comes after a root that ends at `at`: the parts, when a separator stands there. */
function after(r: Line, at: number, quote: string, of: "path" | "computer" = "path"): number {
  if (r.s[at] !== "\\" && r.s[at] !== "/") return at;
  const { parts, end } = partsFrom(r, at + 1, quote);
  rest(r, parts, 0, of);
  return end;
}

/** A path of the network: `\\computer\share\...`, the computer's name from `a` on. */
function network(r: Line, i: number, a: number, server: string, quote: string): number {
  r.separator(i);
  r.separator(i + 1, a);
  const [name = "", ...more] = server.split("@");
  host(r, name, a, a + name.length);
  let p = a + name.length;
  for (const x of more) {
    r.sign(p);
    p += 1;
    if (/^ssl$/i.test(x)) r.hole(() => "<name>", p, p + x.length, { known: false });
    else if (T.number.has(x) || /^\d{1,3}$/.test(x)) r.number(x, p, p + x.length);
    else if (x !== "") r.unknown(p, p + x.length);
    p += x.length;
  }
  return after(r, p, quote, "computer");
}

/**
 * A key of the registry at `i`, as `reg` writes it or as PowerShell does, whose provider takes either
 * separator, and none after the hive's colon; returns its end, or 0.
 */
export function registryKey(r: Line, i: number): number {
  HIVE.lastIndex = i;
  const m = HIVE.exec(r.s);
  if (m === null) return 0;
  const [, provider, typed = "", colonBefore, colonAlone] = m;
  const hive = find("path", typed);
  if (hive === undefined) return 0;
  r.pathFrom = i;
  const quote = ownQuote(r, i);
  const from = i + m[0].length;
  const colon = colonBefore ?? colonAlone ?? "";
  const b = from - (colonAlone === undefined ? 1 : 0) - colon.length;
  if (provider !== undefined) {
    const at = i + "registry".length;
    if (r.place.hosts.has("powershell")) r.word("Registry", i, at, "after powershell");
    else r.unknown(i, at);
    r.sign(at, at + 2);
  }
  r.word(hive, b - typed.length, b, "path");
  if (colon !== "") r.mark(":", b, b + 1);
  const { parts, end } = partsFrom(r, from, quote);
  // With none after the colon one is written, at the colon's own place.
  rest(r, parts, 0, "key");
  return end;
}

/**
 * A file after an `@`, from which a program reads a text or a list: `-d @C:\a.csv`, `@%TEMP%\a.txt`. The sign,
 * and then the path; returns its end, or 0 when no path stands there.
 */
export function fileAfterMark(r: Line, i: number): number {
  if (r.s[i] !== "@") return 0;
  const before = r.save();
  r.sign(i);
  const end = path(r, i + 1);
  if (end > 0) {
    // It is what a switch before it waited for.
    r.wantsUser = null;
    r.wantsEncoded = null;
    return end;
  }
  r.goBack(before);
  return 0;
}

/** A path at `i`, with its root; returns its end, or 0. */
export function path(r: Line, i: number): number {
  const { s } = r;
  r.pathFrom = i;
  const quote = ownQuote(r, i);
  const at = (re: RegExp): RegExpExecArray | null => {
    re.lastIndex = i;
    return re.exec(s);
  };
  const glued = r.isAfter(i, /[A-Za-z0-9]/);
  let m = at(REMOTE);
  if (m !== null && !glued) {
    const server = m[1] as string;
    return network(r, i, i + m[0].length - server.length, server, quote);
  }
  m = at(ROOTED);
  if (m !== null && !glued) return rooted(r, i, m[0], m[1], quote);
  m = at(DEVICE);
  if (m !== null && !glued) {
    const b = i + m[0].length;
    // Its signs as the rest of the path has them, and each part by what the list holds.
    for (let k = i; k < b - 1; k += 1) {
      if (/[\\/]/.test(s[k] as string)) r.separator(k);
      else r.sign(k);
    }
    const { parts, end } = partsFrom(r, b, quote);
    rest(r, parts, 0);
    return end;
  }
  m = at(/([A-Za-z]):(?=$|[\s"',;)&|])/y);
  if (m !== null && !glued) {
    drive(r, m[1] as string, i, i + 2);
    return i + 2;
  }
  m = at(/%([A-Za-z_()0-9]{2,30})%(?=[\\/]|$|[\s"',;)&|=])/y);
  if (m !== null) {
    const end = i + m[0].length;
    return variable(r, m[0], i, end) ? after(r, end, quote) : 0;
  }
  m = at(/\$env:([A-Za-z_]+)/iy);
  if (m !== null) {
    const v = find("variable", m[0]);
    if (v === undefined) return 0;
    const end = i + m[0].length;
    r.word(v, i, end, "variable");
    return after(r, end, quote);
  }
  m = at(UNC);
  if (m !== null && m[1] !== "?" && m[1] !== ".") {
    const server = m[1] as string;
    return network(r, i, i + m[0].length - server.length, server, quote);
  }
  const key = registryKey(r, i);
  if (key > 0) return key;
  // A path with no root, told by its separator: `tools\x.exe`, `\Microsoft\Windows\Name`.
  m = at(/(?:~|\.{1,2})?[\\](?=[^\\\s"'])|[^\s"'\\/:=,;|&()<>\n[\]{}]{1,64}\\(?=[^\\\s"'])/y);
  if (m !== null && !/^%/.test(m[0])) {
    const name = m[0].slice(0, -1);
    const { parts, end } = partsFrom(r, i + m[0].length, quote);
    if (/^(?:~|\.{1,2})$/.test(name)) r.sign(i, i + name.length);
    else if (name !== "") pathPart(r, i, i + name.length);
    rest(r, parts, 0);
    return end;
  }
  return 0;
}
