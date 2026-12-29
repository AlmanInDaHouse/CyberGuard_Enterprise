import { whyNotClosed } from "../../src/closed/index.js";
/**
 * Hostile events from a seed (SPEC-038, aifilter_ac_001): lines made of the list's own words, of pieces of
 * them, of words near them, of placeholders somebody types, of signs and of characters that show nothing,
 * each with random secrets inside. `next(k)` gives the event number k of the seed, in any order.
 */
import type { AiEvent, Facts } from "../../src/filter/index.js";
import { filterEvent } from "../../src/filter/index.js";
import { PLAIN_KINDS, readList } from "./list.js";
import { misnumbered } from "./support.js";

const ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const SIGNS = [..." \\/:=,;|&()[]{}\"'.@$*?+-!#%~^`<>\n\r\t"];
/** Characters that show nothing, look like another or are half of one: by number, so that no editor changes them. */
const ODD = [
  0x200b, 0x202e, 0x2066, 0xfeff, 0xa0, 0x3000, 0x2018, 0x201c, 0x2013, 0x430, 0x435, 0x43e, 0x212a,
  0x17f, 0xff41, 0xff0f, 0x131, 0xf1, 0xe1, 0x4e2d, 0x5d0, 0, 7, 0x1b, 0x7f, 0x85, 0x2028, 0xd800,
  0xdc00, 0xe000, 0x1d5ba, 0xe0041, 0x1f600,
].map((c) => String.fromCodePoint(c));
const TILDE_N = String.fromCodePoint(0xf1);

export interface Hostile {
  event: AiEvent;
  facts: Facts;
  secrets: string[];
}

export function hostile(from: number): (k: number) => Hostile {
  const W = readList();
  let seed = 0;
  const rnd = (): number => {
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const int = (n: number): number => Math.floor(rnd() * n);
  const pick = <T>(a: readonly T[]): T => a[int(a.length)] as T;
  const random = (n: number, chars: string | readonly string[] = ALPHA): string =>
    Array.from({ length: n }, () => chars[int(chars.length)]).join("");
  const domains = Object.keys(W.domain);
  const listed = [
    ...PLAIN_KINDS.filter((k) => k !== "tld").map((k) => Object.keys(W[k])),
    ...[W.after, W.takes].map((t) => Object.values(t).flatMap((x) => Object.keys(x))),
  ];
  const tools = [...Object.keys(W.after), ...Object.keys(W.takes)];
  const cmdlets = Object.entries(W.params);
  const imitated = [...Object.keys(W.files), ...Object.keys(W.path)];
  const caseOf = (s: string): string =>
    [...s].map((c) => (rnd() < 0.5 ? c.toUpperCase() : c.toLowerCase())).join("");
  const word = (): string => pick(pick(listed));
  const near = (): string => {
    const w = pick(imitated);
    const k = int(w.length);
    return pick([
      w.slice(0, k) + random(1) + w.slice(k),
      w.slice(0, k) + w.slice(k + 1),
      w.slice(0, k) + random(1) + w.slice(k + 1),
      w.replace(/\.[a-z]+$/i, ".zip"),
    ]);
  };
  const secret = (): string => `${random(4)}${int(10)}${pick(["x", "Q"])}${random(5)}`;
  let scripts: string[] = [];
  const encoded = (script: string): string =>
    `${pick(["-", "/", "--", "/-", "---", String.fromCodePoint(0x2013)])}${pick(["e", "enc", "encodedcommand", "encoding"])} ${Buffer.from(script, "utf16le").toString("base64")}`;
  /** A path's separator, and what stands before a path or in the place of its root. */
  const separator = (): string => pick(["\\", "\\", "/", "\\\\"]);
  const LEADS = [
    "\\\\?\\",
    "\\\\.\\",
    "\\??\\",
    "//?/",
    "\\\\?\\UNC\\",
    "\\??\\unc\\",
    "\\\\?\\GLOBALROOT\\",
    "\\\\.\\GLOBALROOT\\??\\",
    "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy",
    "\\\\?\\GLOBALROOT\\Device\\HarddiskVolume",
    "\\\\?\\GLOBALROOT\\SystemRoot\\",
    "\\\\?\\GLOBALROOT\\Device\\Mup\\",
    "\\Device\\LanmanRedirector\\;Z:0\\",
    "\\\\?\\Volume{0a1b2c3d-1111-2222-3333-444455556666}\\",
    "@",
    "@@",
    "=@",
    '@"',
    "-d @",
  ];
  const HIVES = [
    "HKCU:",
    "HKLM",
    "hkcu:",
    "HKEY_CURRENT_USER",
    "Registry::HKEY_LOCAL_MACHINE",
    "HKEY_USERS",
    "HKU:",
    "HKLMX",
  ];
  const TYPED = [
    "user-1",
    "name",
    "name-1 length=5-8 kind=letters random=no",
    "name-2 length=5-8 kind=letters random=no like=svchost.exe",
    "text length=5-8 kind=letters entropy=low",
    "redacted",
    "own",
    "sid-1 local-system",
    "path extension=.exe",
  ];
  const PIECES: (() => string)[] = [
    word,
    word,
    () => caseOf(word()),
    () => word() + word(),
    () => `${word()}${int(1000)}`,
    () => word().slice(0, 1 + int(9)),
    () => pick(tools),
    () => `${pick(tools)} ${word()} ${word()}`,
    () => {
      const [c, p] = pick(cmdlets);
      const other = pick(cmdlets)[1];
      return `powershell ${c} -${pick(p.split(" "))} -${pick(other.split(" "))}`;
    },
    () => `-${random(1)} /${random(1)} -${random(1)}`,
    () => String(int(1000)),
    () => `${random(1)}:`,
    () =>
      `${pick(["password", "--password", "/p", "-pw", "api_key", "$secret", "token"])}${pick(["=", ":", " ", "= "])}${word()}`,
    () => `C:\\${near()}\\${near()}`,
    near,
    () => random(1 + int(24)),
    () => random(1 + int(12), "0123456789"),
    () => random(1 + int(8), SIGNS),
    () => pick(ODD),
    () => pick(ODD) + word(),
    () => {
      const w = word();
      const k = int(w.length);
      return w.slice(0, k) + pick([...ODD, "^", "`", '"', "'"]) + w.slice(k);
    },
    () => `<${pick([...TYPED, random(5)])}>`,
    () => "<redacted>",
    () => `%${pick(["WINDIR", "TEMP", "PROFILE", random(6), word()])}%`,
    () =>
      `${pick(["C:", "D:", "\\Device\\HarddiskVolume3", "\\??\\C:", "\\\\?\\C:", "%TEMP%", "\\\\srv", "HKLM", "~", ".."])}\\${pick(["Users", "Windows", "Program Files", random(4)])}\\${random(5)} ${random(3)}\\${word()}`,
    () => {
      const host = pick([
        pick(domains),
        `${random(9)}.${pick(["com", "xyz", "local", random(3)])}`,
        `${int(300)}.${int(300)}.${int(300)}.${int(300)}`,
        "[::1]",
        String(int(2 ** 32)),
        "micros0ft.com",
      ]);
      const who = pick(["", "u:p@", `${random(8)}@`, `u:${int(100)}#`]);
      return `${pick(["http", "https", "ftp", "file", random(4)])}://${who}${host}${pick(["", `:${int(70000)}`])}/${random(6)}${pick(["", ".ps1", `?${random(5)}=${random(9)}`])}`;
    },
    () => Array.from({ length: 8 }, () => int(65536).toString(16)).join(":"),
    () => `S-1-5-21-${int(1e9)}-${int(1e9)}-${int(1e9)}-${int(5000)}`,
    () => {
      // A script holds a secret of its own, which only its decoded text could let out.
      const s = secret();
      scripts.push(s);
      return encoded(`${word()} ${s}; ${word()}`);
    },
    () => encoded(`${word()} ${random(9)}; ${word()}`),
    () => `${random(3)}@${random(5)}.com`,
    () => "\\".repeat(1 + int(40)),
    () => "(".repeat(int(30)),
    () => "a ".repeat(int(60)),
    () => `${word()}.${random(3)}.${word()}`,
    () => pick(["!", "@"]).repeat(int(40)),
    // Blanks, brackets and doubled separators in a path, accounts, and secrets in other forms.
    () =>
      `"C:\\${pick(["Users", "Program Files", random(4)])}\\${random(4)} ${word()} ${random(3)}\\${word()}${pick(['"', "", " "])}`,
    () =>
      `C:\\Users\\${random(3)}${pick(["$(", "(", "{", " ", "@(", "%"])}${word()}${pick([")", "}", "", "%"])}\\${word()}`,
    () => `C:\\\\Users\\\\${random(5)}\\\\${word()}`,
    () =>
      `${pick(tools)} ${pick(["-u ", "/user:", "--user ", "-username ", "/ru "])}${pick([random(4), word(), `${random(3)}:${word()}`, `${random(3)}\\${word()}`])} -p ${word()}`,
    () => `{\\"${pick(["password", "token", random(4)])}\\":\\"${word()} ${word()}\\"}`,
    () =>
      `${pick(["--password", "-Token", "/pin", `--contrase${TILDE_N}a`, "pwd="])} ${pick(["@", "{", "[", "@'", "@{", '\\"', "-", "12 "])}${word()}${pick(["", "}", "]", "'@", " 34"])}`,
    // What stands before a path: the kernel's signs, an `@`, a hive of the registry, with either separator.
    () =>
      `${pick(LEADS)}${pick(["", "", "@", String(int(1000)), "C:", "E:\\", "%TEMP%\\", "..\\", "\\\\", word(), random(4)])}${separator()}${pick(["Users", word(), random(4)])}${separator()}${pick([random(6), word(), `${random(3)} ${word()}`])}`,
    () =>
      `${pick(["", "", "@", "'", '"'])}${pick(HIVES)}${pick([separator(), separator(), ""])}${pick([word(), random(5), "Software"])}${separator()}${word()}${separator()}${pick([random(5), word()])}`,
    // Ports and numbers on both sides of what the list holds, and shares.
    () =>
      `${pick(["10.0.0.7", "h.example", "[::1]"])}:${pick(["443", "4444", "7391", "49151", "49152"])}`,
    () => `\\\\${random(6)}\\${pick(["C$", "ADMIN$", random(4)])}\\${word()}`,
  ];
  const launch = (line: string): AiEvent => ({
    class_uid: 1007,
    activity_id: 1,
    image_file_name: "C:\\Windows\\System32\\cmd.exe",
    process_name: "cmd.exe",
    parent_image: "C:\\Windows\\explorer.exe",
    computer: "WS-01",
    process_user_uid: "S-1-5-21-1-2-3-1001",
    process_command_line: line,
    process_cmd_line_redacted: rnd() < 0.2,
  });
  /** The same with names of the event's own, which may be words of the list. */
  const named = (line: string): AiEvent => ({
    ...launch(line),
    image_file_name: `C:\\Users\\${pick([random(5), word(), `${random(3)} ${random(4)}`])}\\${near()}`,
    process_name: pick(["", near(), word()]),
    user_name: pick([word(), random(5), `${random(3)} ${word()}`]),
    user_domain: pick([word(), random(6), `${random(4)}.${pick(domains)}`]),
    computer: `${pick([random(6), word()])}.${pick([random(5), "microsofx"])}.${pick(["local", "com", random(3)])}`,
  });
  const everywhere = (line: string): AiEvent => ({
    class_uid: 1007,
    activity_id: 1,
    image_file_name: line.slice(0, 1500),
    process_name: line.slice(0, 60),
    parent_image: line.slice(0, 1500),
    computer: random(8),
    process_user_uid: line.slice(0, 40),
    process_command_line: line,
  });
  /** Inside the bound of a short field, but for one in fifty. */
  const short = (line: string): string => (rnd() < 0.02 ? line : line.slice(0, 256));
  const logon = (line: string): AiEvent => ({
    class_uid: 3002,
    activity_id: 1,
    computer: random(8),
    logon_type_id: int(100),
    status_id: int(4),
    status_code: line.slice(0, 20),
    status_detail: short(line),
    auth_protocol: line.slice(0, 40),
    src_ip: line.slice(0, 40),
    src_hostname: line.slice(0, 64),
    user_name: line.slice(0, 64),
    user_domain: line.slice(8, 40),
    user_uid: line.slice(0, 60),
  });
  const connection = (line: string): AiEvent => ({
    class_uid: 4001,
    activity_id: 1,
    computer: line.slice(0, 15),
    image_file_name: line,
    process_name: pick(["", line.slice(0, 60)]),
    net_direction: pick(["inbound", "outbound", line.slice(0, 8)]),
    net_protocol: pick(["tcp", "udp", line.slice(0, 5)]),
    src_ip: short(line),
    src_port: int(65536),
    dst_ip: "2001:db8::1",
    dst_port: int(65536),
  });
  return (k) => {
    // Each event has a seed of its own, so that the parts of a run can go side by side.
    seed = Math.imul(from ^ Math.imul(k + 1, 0x9e3779b1), 0x85ebca6b) | 0;
    seed ^= seed >>> 13;
    scripts = [];
    const planted = secret();
    let line = "";
    const n = 1 + int(24);
    const where = int(n);
    for (let i = 0; i < n; i += 1)
      line += `${pick(PIECES)()}${rnd() < 0.7 ? " " : pick(["", "", pick(SIGNS)])}${i === where ? `${planted} ` : ""}`;
    if (k % 500 === 0) line = line.repeat(1 + int(40));
    line = line.slice(0, 4096);
    const event = pick([launch, named, everywhere, logon, connection])(line);
    const facts: Facts = {
      seen: pick(["never", "here", "few", "many"] as const),
      part_of_day: pick(["working-hours", "night", "weekend"] as const),
    };
    return { event, facts, secrets: [planted, ...scripts] };
  };
}

/** What a run of hostile events found: counts, and the numbers of the first events of each fault. */
export interface Run {
  seed: number;
  faults: Record<string, number[]>;
  sent: number;
  tooLong: number;
  /** Events with a script that nobody can read, which give no text either. */
  unread: number;
}

/**
 * The same event with no switch for a script: every `e` after a dash or a slash is another letter. An event that
 * gives none for its script gives one now, and one that the filter fails on still does not.
 */
function noScript(event: AiEvent): AiEvent {
  const out = Object.entries(event).map(([field, x]) => [
    field,
    typeof x === "string"
      ? x.normalize("NFKC").replace(/(?<=[/\p{Pd}\u2212][^\p{L}\p{N}]{0,9})e/giu, "x")
      : x,
  ]);
  return Object.fromEntries(out) as AiEvent;
}

/** Whether an event gives no text for its script alone. */
function isScripts(event: AiEvent, facts: Facts): boolean {
  const r = filterEvent(noScript(event), facts);
  return r.sent || r.reason === "too_long";
}

/** Events `from` to `from + count` of a seed through the filter, and their texts through the checker. */
export function run(seed: number, from: number, count: number): Run {
  const next = hostile(seed);
  const faults: Record<string, number[]> = {};
  const fault = (what: string, k: number): void => {
    faults[what] ??= [];
    faults[what].push(k);
  };
  let sentCount = 0;
  let tooLong = 0;
  let unread = 0;
  for (let k = from; k < from + count; k += 1) {
    const { event, facts, secrets } = next(k);
    let r: ReturnType<typeof filterEvent>;
    try {
      r = filterEvent(event, facts);
    } catch (error) {
      fault(`an exception, ${error instanceof Error ? error.name : "of no name"}`, k);
      continue;
    }
    if (!r.sent) {
      if (r.reason === "too_long") tooLong += 1;
      else if (r.reason === "filter_failed" && isScripts(event, facts)) unread += 1;
      else fault(`the reason ${r.reason}`, k);
      continue;
    }
    sentCount += 1;
    // Asked again here: that the filter ran its checker is not taken from its word.
    if (whyNotClosed(r.text) !== null) fault("a text the checker refuses", k);
    if (misnumbered(r.text) !== null) fault("a number out of its order", k);
    const low = r.text.toLowerCase();
    if (secrets.some((s) => low.includes(s.toLowerCase()))) fault("a planted secret", k);
  }
  return { seed, faults, sent: sentCount, tooLong, unread };
}

/** The faults of a run in words: how many of each, the seed and the first events' numbers. */
export const faultsOf = (r: Run): string[] =>
  Object.entries(r.faults).map(
    ([what, ks]) =>
      `${ks.length} times ${what}: seed ${r.seed}, events ${ks.slice(0, 8).join(" ")}`,
  );

/** Texts made to be slow: units repeated up to the longest that is read. */
export function slowUnits(): Record<string, string> {
  const W = readList();
  return {
    backslashes: "\\",
    "open brackets": "(",
    quotes: '"',
    "one letter": "a",
    "letters and blanks": "a ",
    dots: "a.",
    "dots alone": ".",
    digits: "1",
    colons: "a:",
    paths: "\\a b",
    "a drive": "C:\\a ",
    drives: "A: ",
    URLs: "http://a.b/",
    "at signs": "a@",
    "at signs alone": "@",
    "exclamation marks": "!",
    marks: "<redacted>",
    users: "\\users\\a",
    dashes: "-a",
    switches: "-a ",
    "a brand misspelled": "micros0ft.",
    hyphens: "a-",
    percent: "%a",
    carets: "^",
    hidden: ODD[0] as string,
    "a null and a letter": `${String.fromCodePoint(0)}a`,
    "a sign of two units": ODD.at(-1) as string,
    encoded: "-e QQBBAEEA ",
    "known words": "cmd /c ",
    "words of a command": "at ",
    labels: "abcdefghi.",
    "a host of labels": "http://abcdefghi.abcdefghi.abcdefghi.abcdefghi.xyz/ ",
    "users with blanks": "net user a b ",
    "quoted paths with blanks": '"C:\\a b c d" ',
    "a quoted path of words": '"C:\\a b\\',
    "brackets in a path": "C:\\a(b",
    "variables in a path": "C:\\$(a)",
    "separators written twice": "C:\\\\a",
    "a profile of many words": "C:\\Users\\a b ",
    "names of a JSON": '\\"password\\":\\"',
    "accounts and passwords": "-u a -p b ",
    "secrets in braces": "password={a ",
    "folders of the list with a blank": "C:\\Program Files ",
    commas: "a,1,",
    redirections: "> ",
    members: ".a",
    "brackets and letters": "a (",
    "files after the sign": "@a\\b ",
    "signs before files": "=@@C:\\a",
    "keys with slashes": "HKCU:/a/b ",
    "hives alone": "HKCU:",
    "the kernel's signs": "\\\\?\\a ",
    "the kernel's signs alone": "\\\\?\\",
    "shadow copies": "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy77\\a ",
    "scripts after two hyphens": "--e QQBBAEEA ",
    "names near a listed one": "\\svch0st",
    "names of nine letters": "\\abcdefghi",
    passwords: "password=a ",
    "names of secrets apart from their values": "reg add a /v password /d b ",
    "scripts in quotes that nobody closes": '-enc "QQBB AEEA ',
    "scripts in brackets": "-enc ('QQBB'+'AEEA') ",
    "an address and its operators": "http://a/?b&c ",
    "commands after an operator": "sqlcmd&",
    "accounts in quotes": '-u "a b:c d" ',
    "variables of cmd's": "set token=reg&",
    "names that are secrets, in keys": "HKCU:/a/token b ",
    "shells one after another": "cmd & powershell & bash ; ",
    "quotes after cmd's switch": 'cmd /c "a" ',
    "quotes inside a switch": '-"e"nc ',
    "names apart and signs in quotes": 'reg /d "a&b" /v token ',
    "signs that are escaped": "a^&",
    "accounts and signs": '-u "a&b:c" ',
    "every command": `${Object.keys(W.bare).slice(0, 300).join(" ")} `,
  };
}

/** The second attacker's slow shapes, and others: long lines of many different names. */
export function slowShapes(): Record<string, string> {
  const word = (k: number, n: number): string => {
    let s = "";
    let x = k * 7919 + 13;
    for (let i = 0; i < n; i += 1) {
      s += "etaoinsrhldcumfpgwybvk"[x % 22];
      x = Math.floor(x / 22) + (i + 1) * (k + 3);
    }
    return s;
  };
  const fill = (make: (k: number) => string): string => {
    let s = "";
    for (let k = 0; s.length < 4096; k += 1) s += make(k);
    return s.slice(0, 4096);
  };
  return {
    "folders of nine letters": fill((k) => `${word(k, 9)}\\`),
    "programs of ten letters": fill((k) => `${word(k, 10)}.exe `),
    "short paths": fill((k) => `a\\${word(k, 9)} `),
    "folders of twelve letters": fill((k) => `${word(k, 12)}\\`),
    "folders of seven letters": fill((k) => `${word(k, 7)}\\`),
    "domains of labels": fill(
      (k) => `${word(k, 8)}.${word(k + 1, 8)}.${word(k + 2, 8)}.${word(k + 3, 8)}.net `,
    ),
    "a domain of many short labels": fill((k) => `${"abcdefg.".repeat(30)}x${k}.com `),
    "a domain of brands misspelled": fill((k) => `${"gogle.".repeat(40)}x${k}.com `),
    "a domain of a longer brand misspelled": fill((k) => `${"microsofx.".repeat(24)}x${k}.com `),
    addresses: fill((k) => `http://${word(k, 6)}.io/a?b `),
    "a variable's folders": fill((k) => `%windir%\\${word(k, 11)}\\`),
    "quoted names with blanks": fill(
      (k) => `"C:\\${word(k, 5)} ${word(k + 1, 4)} ${word(k + 2, 4)}" `,
    ),
    "one long quote": fill((k) => `${k === 0 ? '"C:\\' : ""}${word(k, 3)} `),
    "brackets inside names": fill((k) => `C:\\${word(k, 3)}(${word(k, 3)}`),
    "names with two separators": fill((k) => `\\\\${word(k, 4)}`),
    "a folder of the list and a word": fill((k) => `C:\\Program Files ${word(k, 2)}`),
    "single quotes of PowerShell's": fill((k) => (k === 0 ? "powershell '" : "'")),
    "a table of secrets": fill((k) => `${k === 0 ? "powershell @{" : ""}password='a';`),
    "a secret of many sums": fill((k) => `${k === 0 ? "powershell $pw = " : ""}$pw + ([a]`),
    "secrets of many quotes": fill(() => 'password="a""b\\\\\\"'),
  };
}
