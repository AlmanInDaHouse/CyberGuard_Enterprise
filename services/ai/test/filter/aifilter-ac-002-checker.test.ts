import { existsSync, readFileSync, readdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, test } from "vitest";
import { isClosed, whyNotClosed } from "../../src/closed/index.js";
import {
  ACCEPTED,
  type Class,
  FIELD_VALUES,
  ORDER,
  insert,
  keyOf,
  put,
  without,
} from "./accepted.js";

// SPEC-038, aifilter_ac_002: the checker alone. Each case is an accepted text with one change, and has
// a twin: the nearest text that is allowed. So what is refused is refused for what its name says.

interface Case {
  name: string;
  refused: string;
  /** What stands beside it and passes. */
  twin: string;
  /** What the case put in, for the test that no reason holds a part of it. */
  put: string;
}

const P = ACCEPTED.process;
const inLine = (name: string, refused: string, twin: string): Case => ({
  name,
  refused: put(P, "command_line", refused),
  twin: put(P, "command_line", twin),
  put: refused,
});
const inField = (
  name: string,
  c: Class,
  key: string,
  refused: string,
  twin: string,
  twinKey = key,
): Case => ({
  name,
  refused: put(ACCEPTED[c], key, refused),
  twin: put(ACCEPTED[c], twinKey, twin),
  put: refused,
});
const wide = (code: number): string => String.fromCodePoint(code);

const UNKNOWN_WORDS: Case[] = [
  inLine("a word that is not in the list", "whoami qzvortex", "whoami tasklist"),
  inLine("a word of the list with a letter more", "whoamiz", "whoami"),
  inLine("a word of the list with a letter before", "zwhoami", "whoami"),
  inLine(
    "a word of the list in another case than the list's",
    "powershell get-date",
    "powershell Get-Date",
  ),
  inField(
    "a word that is not in the list, in a path",
    "process",
    "image",
    "C:\\qzvortex\\cmd.exe",
    "C:\\Windows\\cmd.exe",
  ),
  inField(
    "a word that is not in the list, in the name",
    "process",
    "name",
    "qzvortex.exe",
    "cmd.exe",
  ),
  inField(
    "a word that is not in the list, in a script",
    "process",
    "decoded",
    "Get-Date qzvortex",
    "Get-Date",
  ),
  inField("a value outside seen's set", "process", "seen", "often", "many"),
  inField("a value outside part_of_day's set", "process", "part_of_day", "unknown", "weekend"),
  inField("a flag outside the set", "process", "flags", "mixed_case, qzvortex", "mixed_case"),
  inField(
    "a flag for a line that was cut",
    "process",
    "flags",
    "command_line_truncated",
    "command_line_redacted",
  ),
  inField("a value outside the directions", "network", "direction", "sideways", "other"),
  inField("a value outside the protocols", "network", "protocol", "icmp", "other"),
  inField("a value outside the outcomes", "logon", "outcome", "partial", "success"),
  inField("a logon type outside the schema", "logon", "logon_type", "77 qzvortex", "other"),
  inField("an authentication package outside the list", "logon", "auth", "Qzvortex", "Kerberos"),
  inField("a computer in clear", "process", "computer", "WS-01", "<host-1>"),
  inField("an account in clear", "logon", "account", "qzuser", "<user-1>"),
  inField("an address in clear", "network", "source", "10.0.0.5", "<address-1 loopback>"),
  inField("a SID in clear", "process", "user", "S-1-5-18", "<sid-1 service>"),
];

/** One case for each kind of §1's table: the word outside its place, and in it. */
const MISPLACED: Case[] = [
  inField(
    "a program's name where no text stands",
    "process",
    "computer",
    "cmd.exe",
    "cmd.exe",
    "command_line",
  ),
  inLine("a command where no command begins", "whoami net", "whoami & net"),
  inLine("a tool's own word after another tool", "whoami shadows", "vssadmin shadows"),
  inLine("a switch that reads as a word after another tool", "vssadmin /priv", "whoami /priv"),
  inLine("a technical switch glued to a word", "whoami-nop", "whoami -nop"),
  inLine("a one-letter switch without its dash", "whoami l", "whoami -l"),
  inLine(
    "a parameter after no command of PowerShell's",
    "whoami -Recurse",
    "powershell Get-ChildItem -Recurse",
  ),
  inLine(
    "a parameter after another command",
    "powershell Get-Date -Recurse",
    "powershell Get-ChildItem -Recurse",
  ),
  inLine("a member with no dot before it", "powershell $_ OpenRead", "powershell $_.OpenRead"),
  // A word that says yes or no to the model stands in the list with what it is given to, as one entry.
  inLine(
    "a setting's yes without its parameter",
    "powershell Set-NetFirewallProfile Allow",
    "powershell Set-NetFirewallProfile -DefaultInboundAction Allow",
  ),
  inLine(
    "a setting's yes with its parameter, and no command that takes it",
    "powershell Get-Date -DefaultInboundAction Allow",
    "powershell Set-NetFirewallProfile -DefaultInboundAction Allow",
  ),
  inLine(
    "a tool's word after no word that tells the tool",
    "whoami state off",
    "advfirewall state off",
  ),
  inLine("an operator between no values", "whoami -eq $true", "powershell $_ -eq $true"),
  inLine("a variable without its sign", "powershell matches", "powershell $matches"),
  inLine("a folder beside no separator", "whoami System32", "whoami C:\\Windows\\System32"),
  inLine(
    "a registry key's part beside no separator",
    "whoami CurrentVersion",
    "whoami HKLM\\CurrentVersion",
  ),
  inLine("a domain glued to a word", "whoami whoami.github.com", "whoami github.com"),
  inLine(
    "a domain where its last label is said",
    "PING <domain tld=github.com length=9-16 digits=no>",
    "PING <domain tld=.com length=9-16 digits=no looks-like=github.com>",
  ),
  inLine(
    "a file's ending where a domain's last label is said",
    "PING <domain tld=.docx length=9-16 digits=no>",
    "PING <domain tld=.xyz length=9-16 digits=no>",
  ),
  inLine(
    "a domain's last label where a file's ending is said",
    "curl https://github.com/<path extension=.xyz>",
    "curl https://github.com/<path extension=.docx>",
  ),
  inLine("a number of the list glued to a word", "whoami4444", "whoami 4444"),
  inField(
    "a status code where an authentication package is said",
    "logon",
    "auth",
    "0xc000006d",
    "NTLM",
  ),
  inLine("a scheme with no address after it", "whoami jdbc", "whoami jdbc://github.com"),
  inLine("a share in no network path", "whoami ADMIN$", "whoami \\\\<host-2>\\ADMIN$"),
  inLine("an environment variable without its signs", "whoami USERNAME", "whoami %USERNAME%"),
  inLine(
    "the start of a temporary folder's name alone",
    "whoami 7zO",
    "whoami C:\\7zO<name-1 length=5-8 kind=mixed random=no>",
  ),
];

const NUMBERS: Case[] = [
  inLine("a number of four digits that the list lacks", "whoami 7391", "whoami 739"),
  inLine(
    "a number of four digits that the list lacks, where another passes",
    "whoami 7391",
    "whoami 4444",
  ),
  inField(
    "a port of four digits that the list lacks",
    "network",
    "destination_port",
    "7391",
    "4444",
  ),
  inField("the same as the other port", "network", "source_port", "7391", "dynamic"),
  inField(
    "a port of five digits that the list lacks",
    "network",
    "destination_port",
    "51515",
    "dynamic",
  ),
  // The side that asks never answers (ADR-0018 §4): §2 has the word for the port that answers.
  inField("unlisted for the port that asks", "network", "source_port", "unlisted", "dynamic"),
  inField("a port with a zero before it", "network", "destination_port", "04444", "4444"),
  inLine("two numbers side by side", "whoami 12 34", "whoami 12 & whoami 34"),
  inLine("two numbers with a sign between", "whoami 12.34", "whoami 12 & whoami 34"),
  inLine("two numbers of the list side by side", "whoami 4444 8080", "whoami 4444 & whoami 8080"),
  inLine(
    "two numbers with a placeholder between",
    "whoami 12 <newline> 34",
    "whoami 12 <newline> whoami 34",
  ),
  // It says that a switch stood there, and is no word of the list (F4).
  inLine(
    "two numbers with a switch that the list lacks between",
    "whoami 12 <switch> 34",
    "whoami 12 /all 34",
  ),
  inLine(
    "seven digits in all",
    "whoami 123 & whoami 456 & whoami 7",
    "whoami 123 & whoami 456 & whoami",
  ),
  {
    name: "seven digits in all, in several fields",
    refused: put(put(P, "command_line", "whoami 123 & whoami 456"), "decoded", "Get-Date 7"),
    twin: put(put(P, "command_line", "whoami 123 & whoami 45"), "decoded", "Get-Date 7"),
    put: "whoami 123 & whoami 456",
  },
  inLine("a number glued to a word", "whoami12", "whoami 12"),
];

const LETTERS: Case[] = [
  inLine("seven one-letter switches", "whoami -a -b -c -d -e -f -g", "whoami -a -b -c -d -e -f"),
  {
    name: "seven one-letter switches, in several fields",
    refused: put(put(P, "command_line", "whoami -a -b -c -d -e -f"), "decoded", "whoami -g"),
    twin: put(put(P, "command_line", "whoami -a -b -c -d -e"), "decoded", "whoami -g"),
    put: "whoami -g",
  },
  inLine(
    "seven one-letter switches, the last of them one that its program takes",
    "cipher /a /b /c /d /e /f /w",
    "cipher /a /b /c /d /e /w",
  ),
  inLine("one-letter switches out of the alphabet's order", "whoami -r -b -q", "whoami -b -q -r"),
  inLine("one-letter switches that spell a word in order", "whoami -n -o -w", "whoami -n -o -v"),
  inLine(
    "one-letter switches that spell a word with values between",
    "whoami -s 1 & whoami -a 2 & whoami -y",
    "whoami -s 1 & whoami -a 2 & whoami -x",
  ),
  inLine("drives that are not the system's", "whoami R: A:", "whoami <drive-1> <drive-2>"),
];

const SIGNS: Case[] = [
  inLine("nine signs in a row", `whoami ${"!".repeat(9)}`, `whoami ${"!".repeat(8)}`),
  inLine("nine different signs in a row", "whoami !#(,;)&|=", "whoami !#(,;)&|"),
  inLine("a sign of a placeholder that is none", "whoami <qzvortex>", "whoami <newline>"),
];

const ASCII: Case[] = [
  ["a letter that looks like another", wide(0x435)],
  ["a letter with an accent", wide(0xe1)],
  ["a blank that is not the plain one", wide(0xa0)],
  ["a character that shows nothing", wide(0x200b)],
  ["a sign of two units", wide(0x1f600)],
  ["half of a sign", wide(0xd800)],
  ["a control character", wide(7)],
  ["a tab", wide(9)],
  ["a carriage return", wide(13)],
  ["a deleted character", wide(0x7f)],
].map(([name, c]) => inLine(`${name}, between words`, `whoami ${c} whoami`, "whoami whoami"));

/** What the filter never writes, and would leave a compromised reader a way to say more (R27). */
const BLANKS: Case[] = [
  inLine("two blanks together", "whoami  whoami", "whoami whoami"),
  inLine("a blank before the first word", " whoami", "whoami"),
  inLine("a blank after the last word", "whoami ", "whoami"),
  inField(
    "two blanks together in a path",
    "process",
    "image",
    "C:\\Windows  \\cmd.exe",
    "C:\\Windows \\cmd.exe",
  ),
  inField("a blank after a placeholder", "process", "computer", "<host-1> ", "<host-1>"),
];
const FLAGS: Case[] = [
  inField(
    "two flags out of the alphabet's order",
    "process",
    "flags",
    "mixed_case, hidden_characters",
    "hidden_characters, mixed_case",
  ),
  inField("a flag twice", "process", "flags", "mixed_case, mixed_case", "mixed_case"),
  inField(
    "flags with no blank between",
    "process",
    "flags",
    "mixed_case,non_latin",
    "mixed_case, non_latin",
  ),
];

const PLACEHOLDERS: Case[] = [
  inField("a SID of an unknown kind", "process", "user", "<sid-1 qzvortex>", "<sid-1 account>"),
  inField("a group outside the set", "logon", "account_id", "<sid-1 owners>", "<sid-1 anonymous>"),
  inLine(
    "a group outside the set, in a line",
    "whoami <sid-2 owners>",
    "whoami <sid-2 administrators>",
  ),
  inField(
    "an address of an unknown kind",
    "network",
    "source",
    "<address-1 office>",
    "<address-1 multicast>",
  ),
  inLine(
    "a text of an unknown kind",
    "whoami <text length=5-8 kind=vowels entropy=low>",
    "whoami <text length=5-8 kind=letters entropy=low>",
  ),
  inLine(
    "a text of an unknown length",
    "whoami <text length=5-9 kind=letters entropy=low>",
    "whoami <text length=9-16 kind=letters entropy=low>",
  ),
  inLine(
    "a text of an unknown entropy",
    "whoami <text length=5-8 kind=letters entropy=medium>",
    "whoami <text length=5-8 kind=letters entropy=high>",
  ),
  inLine(
    "a text that says more",
    "whoami <text length=5-8 kind=letters entropy=low note=qzvortex>",
    "whoami <text length=5-8 kind=letters entropy=low>",
  ),
  inLine(
    "a name of an unknown kind",
    "<name-1 length=5-8 kind=vowels random=no>.exe",
    "<name-1 length=5-8 kind=hex random=no>.exe",
  ),
  inLine(
    "a name that may be random",
    "<name-1 length=5-8 kind=letters random=perhaps>.exe",
    "<name-1 length=5-8 kind=letters random=yes>.exe",
  ),
  inLine(
    "a name that resembles no name of the list",
    "<name-1 length=5-8 kind=letters random=no like=qzvortex.exe>.exe",
    "<name-1 length=5-8 kind=letters random=no like=svchost.exe>.exe",
  ),
  inLine(
    "a name that resembles a listed word outside the set",
    "<name-1 length=5-8 kind=letters random=no like=Get-Date>.exe",
    "<name-1 length=5-8 kind=letters random=no like=System32>.exe",
  ),
  inLine(
    "a domain that looks like none of the list",
    "PING <domain tld=.com length=9-16 digits=no looks-like=qzvortex.com>",
    "PING <domain tld=other length=9-16 digits=no looks-like=microsoft.com>",
  ),
  inLine("a hash of an unknown length", "whoami <hash length=41>", "whoami <hash length=40>"),
  inLine("a placeholder of an unknown name", "whoami <phone-1>", "whoami <guid>"),
  inLine("a number that begins at two", "whoami <user-2>", "whoami <user-1>"),
  inLine("a number that begins at zero", "whoami <user-0>", "whoami <user-1>"),
  inLine("a number with a zero before it", "whoami <user-01>", "whoami <user-1>"),
  inLine("a gap in the numbers of a kind", "whoami <user-1> <user-3>", "whoami <user-1> <user-2>"),
  inLine(
    "two numbers of a kind out of the order of appearance",
    "whoami <user-2> <user-1>",
    "whoami <user-1> <user-2>",
  ),
  inLine(
    "a gap in the names' numbers",
    "<name-1 length=5-8 kind=letters random=no>.exe <name-3 length=5-8 kind=letters random=no>.exe",
    "<name-1 length=5-8 kind=letters random=no>.exe <name-2 length=5-8 kind=letters random=no>.exe",
  ),
  inField("a gap from one field to another", "logon", "workstation", "<host-3>", "<host-2>"),
  inLine(
    "a gap in the drives' numbers",
    "whoami <drive-1>\\ <drive-3>\\",
    "whoami <drive-1>\\ <drive-2>\\",
  ),
  inLine(
    "two meanings for the number of a name",
    "<name-1 length=5-8 kind=letters random=no>.exe <name-1 length=1-4 kind=letters random=no>.exe",
    "<name-1 length=5-8 kind=letters random=no>.exe <name-1 length=5-8 kind=letters random=no>.exe",
  ),
  inField(
    "two meanings for the number of an address",
    "network",
    "destination",
    "<address-1 public>",
    "<address-1 private>",
  ),
  inLine(
    "two meanings for the number of a SID",
    "whoami <sid-1 service>",
    "whoami <sid-1 local-system>",
  ),
];

// The words of each: 6 and 7 characters with a blank between them, which add up to any length.
const filler = (n: number): string => {
  for (let b = 0; b < 7; b += 1)
    if ((n + 1 - 8 * b) % 7 === 0 && n + 1 >= 8 * b)
      return ("cmd.exe ".repeat(b) + "whoami ".repeat((n + 1 - 8 * b) / 7)).trimEnd();
  throw new Error("no such length");
};
/** A process's text of `n` characters, each of its fields inside its own bound. */
const long = (n: number): string => {
  const most = put(put(P, "image", filler(2000)), "parent_image", filler(2000));
  const bare = put(most, "command_line", "");
  return put(most, "command_line", filler(n - bare.length));
};
const BOUNDS: Case[] = [
  { name: "a text of 8,193 characters", refused: long(8193), twin: long(8192), put: "" },
  { ...inLine("a line of 4,097 characters", filler(4097), filler(4096)), put: "" },
  {
    ...inField("a script of 4,097 characters", "process", "decoded", filler(4097), filler(4096)),
    put: "",
  },
  {
    ...inField("a path of 2,049 characters", "process", "image", filler(2049), filler(2048)),
    put: "",
  },
  {
    ...inField("a name of 2,049 characters", "process", "name", filler(2049), filler(2048)),
    put: "",
  },
];

/** The line with numbers and meanings that fit the text it goes into, so that its field alone is wrong. */
const inPlace = (c: Class, l: string): string =>
  c === "logon" && keyOf(l) === "user"
    ? "user: <sid-1 other>"
    : l.replace(/<address-2 /, c === "process" ? "<address-1 " : "<address-2 ");
/** Every field in a text of a class that does not have it, at the place §2's order would give it. */
const FOREIGN: Case[] = (Object.keys(ACCEPTED) as Class[]).flatMap((c) =>
  FIELD_VALUES.filter(
    ([, l], k) =>
      !ACCEPTED[c].split("\n").some((x) => keyOf(x) === keyOf(l)) &&
      FIELD_VALUES.findIndex(([, x]) => keyOf(x) === keyOf(l)) === k,
  ).map(([, l]) => ({
    name: `${keyOf(l)} in a ${c}`,
    refused: insert(ACCEPTED[c], inPlace(c, l)),
    twin: ACCEPTED[c],
    put: l.slice(l.indexOf(": ") + 2),
  })),
);
/** Each two fields that follow one another, the other way round. */
const SWAPPED: Case[] = (Object.keys(ACCEPTED) as Class[]).flatMap((c) => {
  const lines = ACCEPTED[c].split("\n");
  return lines.slice(1).flatMap((l, i) => {
    const before = lines[i] as string;
    if (keyOf(before) === keyOf(l)) return [];
    const swapped = [...lines.slice(0, i), l, before, ...lines.slice(i + 2)].join("\n");
    return [
      {
        name: `${keyOf(l)} before ${keyOf(before)} in a ${c}`,
        refused: swapped,
        twin: ACCEPTED[c],
        put: "",
      },
    ];
  });
});
/** Each field twice, one after the other; `decoded` may come twice, and is tried three times. */
const TWICE: Case[] = (Object.keys(ACCEPTED) as Class[]).flatMap((c) =>
  ACCEPTED[c]
    .split("\n")
    .filter((l, k, all) => keyOf(all[k - 1] ?? "") !== keyOf(l))
    .map((l) => ({
      name: `${keyOf(l)} ${keyOf(l) === "decoded" ? "three times" : "twice"} in a ${c}`,
      refused: insert(ACCEPTED[c], l),
      twin: ACCEPTED[c],
      put: "",
    })),
);
const FORM: Case[] = [
  { name: "a field that §2 does not name", refused: `${P}\nnote: whoami`, twin: P, put: "" },
  { name: "a line with no field", refused: `${P}\nwhoami`, twin: P, put: "whoami" },
  { name: "an empty line at the end", refused: `${P}\n`, twin: P, put: "" },
  {
    name: "a class that is none of the three",
    refused: put(P, "class", "file"),
    twin: P,
    put: "file",
  },
  { name: "another class's activity", refused: put(P, "activity", "open"), twin: P, put: "" },
  {
    name: "the end of a process",
    refused: put(P, "activity", "terminate"),
    twin: P,
    put: "terminate",
  },
  { name: "no class", refused: without(P, "class"), twin: P, put: "" },
];

const GROUPS: Record<string, Case[]> = {
  "a word not in the list": UNKNOWN_WORDS,
  "a listed word in a place that is not its own": MISPLACED,
  "a number the list lacks, two side by side, seven digits": NUMBERS,
  "seven one-letter switches, out of order, or that spell a word": LETTERS,
  "nine signs in a row": SIGNS,
  "a character outside ASCII": ASCII,
  "a blank that the filter does not write": BLANKS,
  "flags out of order, or one twice": FLAGS,
  "a placeholder of an unknown kind, with a gap or with two meanings": PLACEHOLDERS,
  "a text over a bound": BOUNDS,
  "a field of another class": FOREIGN,
  "a field out of order": SWAPPED,
  "a field twice": TWICE,
  "a text of another form": FORM,
};

describe("aifilter_ac_002 (the checker alone)", () => {
  test("aifilter_ac_002 (the checker alone): one text of each class with every field is accepted", () => {
    for (const [c, text] of Object.entries(ACCEPTED)) {
      expect(whyNotClosed(text), c).toBeNull();
      expect(isClosed(text), c).toBe(true);
    }
    // Between the three, every field of the table.
    const fields = new Set(FIELD_VALUES.map(([, l]) => keyOf(l)));
    expect([...fields].sort()).toEqual([...ORDER].sort());
  });

  for (const [what, cases] of Object.entries(GROUPS))
    test(`aifilter_ac_002 (the checker alone): refuses ${what}`, () => {
      const faults: string[] = [];
      for (const c of cases) {
        if (typeof whyNotClosed(c.refused) !== "string") faults.push(`${c.name}: accepted`);
        if (whyNotClosed(c.twin) !== null)
          faults.push(`${c.name}: what passes beside it is refused`);
      }
      expect(faults).toEqual([]);
      expect(cases.length).toBeGreaterThan(2);
    });

  test("aifilter_ac_002 (the checker alone): refuses what is no text", () => {
    const values: [string, unknown][] = [
      ["an empty text", ""],
      ["nothing", undefined],
      ["null", null],
      ["a number", 7],
      ["an object that reads as a text", { toString: () => P }],
      ["a list of a text", [P]],
    ];
    expect(values.filter(([, v]) => whyNotClosed(v) === null).map(([n]) => n)).toEqual([]);
    expect(whyNotClosed(P)).toBeNull();
  });

  test("aifilter_ac_002 (the checker alone): no reason holds a part of its case", () => {
    const quoting: string[] = [];
    let judged = 0;
    for (const c of Object.values(GROUPS).flat()) {
      const why = whyNotClosed(c.refused);
      if (why === null) continue; // Judged above.
      judged += 1;
      // The names of §2's fields are the product's own words, and none of the text's.
      const said = why
        .toLowerCase()
        .split(/[^a-z0-9_]+/)
        .filter((w) => !ORDER.some((k) => k === w));
      const parts = c.put.toLowerCase().match(/[a-z_]{3,}[0-9]*|[0-9]{4,}/g) ?? [];
      if (parts.some((p) => said.includes(p)) || /[^\x20-\x7e]/.test(why)) quoting.push(c.name);
      // A long reason is one that carries something.
      if (why.length > 160) quoting.push(`${c.name}, by its length`);
    }
    expect(quoting).toEqual([]);
    expect(judged).toBeGreaterThan(150);
    expect(whyNotClosed(P)).toBeNull();
  });

  test("aifilter_ac_002 (the checker alone): its folder imports the list and nothing of the filter's", () => {
    const src = fileURLToPath(new URL("../../src/", import.meta.url));
    const folder = resolve(src, "closed");
    const words = resolve(src, "words");
    const left: string[] = [];
    const seen = new Set<string>();
    const read = (file: string): void => {
      if (seen.has(file)) return;
      seen.add(file);
      const code = readFileSync(file, "utf8");
      const from = [
        ...code.matchAll(/(?:\bfrom|\bimport|\brequire\s*\(|\bimport\s*\()\s*(["'`])([^"'`]+)\1/g),
      ].map((m) => m[2] as string);
      const name = file.slice(src.length).replaceAll("\\", "/");
      if (/\bimport\s*\(\s*[^"'`\s]|\brequire\s*\(\s*[^"'`\s]|createRequire/.test(code))
        left.push(`${name}: an import that its text does not name`);
      for (const x of from) {
        if (x.startsWith("node:")) continue;
        if (!x.startsWith(".")) {
          left.push(`${name}: ${x}`);
          continue;
        }
        const to = resolve(dirname(file), x);
        const inside = [folder, words].some((d) => to.startsWith(d));
        if (!inside) left.push(`${name}: ${x}`);
        else if (to.endsWith(".js") && existsSync(to.replace(/\.js$/, ".ts")))
          read(to.replace(/\.js$/, ".ts"));
      }
    };
    for (const f of readdirSync(folder, { recursive: true, encoding: "utf8" }))
      if (f.endsWith(".ts")) read(resolve(folder, f));
    expect(left).toEqual([]);
    // It reads the list, or the test would pass over a checker that has none.
    expect(
      [...seen].some((f) => f.startsWith(words)) ||
        [...seen].some((f) => /words\.json/.test(readFileSync(f, "utf8"))),
    ).toBe(true);
  });
});
