import { createHash } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import { SOURCES_FOLDER, buildWords, tellingNames } from "../../src/words/build.js";
import { EXCEPTIONS, type Exception } from "../../src/words/exceptions.js";
import { LIST_DIGEST } from "../../src/words/index.js";
import { FORBIDDEN, NAMES } from "../../src/words/sources/forbidden.js";
import * as lists from "../../src/words/sources/lists.js";
import { TAKES } from "../../src/words/sources/takes.js";
import { LIST_FILE, PLAIN_KINDS, readList } from "./list.js";
import { COMMON_NAMES } from "./people.js";
import { namedBy, readRules } from "./rules.js";
import { REPO } from "./support.js";

// SPEC-038, aifilter_ac_010: the list, its build and what stops it. The words of the list and of the
// forbidden list are public, so a failure may say them.

const SOURCES = fileURLToPath(new URL("../../src/words/sources/", import.meta.url));
const RULES = fileURLToPath(new URL("rules/windows/", REPO));

interface Word {
  /** The kind as an exception names it: with its tool for `after`, one for every tool of `takes`. */
  kind: string;
  word: string;
  source: string | undefined;
}
/** Every word of the committed file, in every kind. */
function words(): Word[] {
  const W = readList();
  const all: Word[] = [];
  const put = (kind: string, table: Record<string, string>): void => {
    for (const [word, source] of Object.entries(table)) all.push({ kind, word, source });
  };
  for (const k of PLAIN_KINDS) put(k, W[k]);
  for (const [tool, t] of Object.entries(W.after)) put(`after ${tool}`, t);
  for (const t of Object.values(W.takes)) put("takes", t);
  // A parameter's source is its command's: the file holds them in a row, to be half as long.
  for (const [command, row] of Object.entries(W.params))
    for (const word of row.split(" ").filter(Boolean))
      all.push({ kind: "param", word, source: W.bare[command] ?? W.command[command] });
  for (const word of W.common) all.push({ kind: "param", word, source: "powershell-takes" });
  return all;
}

const plain = (word: string): string =>
  word
    .toLowerCase()
    .replace(/^[-/$%.]+/, "")
    .replace(/[:,%=]+$/, "");
/** What somebody reads in a word: itself, a file without its ending, each label of a domain but its last. */
const read = ({ kind, word }: Word): string[] => {
  const p = plain(word);
  if (kind === "files") return [p, p.replace(/\.[a-z0-9]+$/, "")];
  return kind === "domain" ? [p, ...p.split(".").slice(0, -1)] : [p];
};
const excepted = new Set(EXCEPTIONS.flatMap((e) => e.words.map((w) => `${e.kind}|${w}`)));
const isExcepted = (w: Word): boolean => excepted.has(`${w.kind}|${plain(w.word)}`);

/** Why the build stopped, or `null` when it did not. */
function stopped(sources = SOURCES, rules = RULES, names: string[] = []): string | null {
  try {
    buildWords(sources, rules, names);
    return null;
  } catch (error) {
    return error instanceof Error ? error.message : "no reason";
  }
}

/** Whether a line of the build's reasons names a word and its kind. */
const says = (why: string, kind: string, word: string): boolean =>
  why.split("\n").some((l) => l.includes(kind) && l.endsWith(word));

let scratch = "";
beforeAll(() => {
  scratch = mkdtempSync(join(tmpdir(), "cg-ai-words-"));
});
afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

describe("aifilter_ac_010 (the list): the file", () => {
  test("aifilter_ac_010 (the list): the build from the committed sources gives the committed file, byte for byte", () => {
    const committed = readFileSync(LIST_FILE);
    const built = Buffer.from(buildWords(SOURCES, RULES), "utf8");
    // Compared here, so that a difference does not print the two.
    expect(built.length).toBe(committed.length);
    expect(built.equals(committed)).toBe(true);
    // The digest by which the reader and the sender know that they hold the same list.
    expect(LIST_DIGEST).toBe(createHash("sha256").update(committed).digest("hex"));
    // The names of the computer that builds stop it or do nothing: they never change it.
    expect(buildWords(SOURCES, RULES, ["qznobody"]) === committed.toString("utf8")).toBe(true);
  });

  test("aifilter_ac_010 (the list): each word has a kind and a source", () => {
    const W = readList();
    const all = words();
    expect(all.length).toBeGreaterThan(15_000);
    expect(
      all.filter((w) => w.source === undefined || !((W.sources[w.source] ?? "").length > 10)),
    ).toEqual([]);
    for (const k of PLAIN_KINDS) expect(Object.keys(W[k]).length, k).toBeGreaterThan(0);
    // Printable ASCII, with no sign that a placeholder has.
    expect(all.filter((w) => !/^[\x20-\x7e]+$/.test(w.word) || /[<>\n]/.test(w.word))).toEqual([]);
  });

  test("aifilter_ac_010 (the list): no forbidden word is without its exception, in any kind", () => {
    expect(FORBIDDEN.size).toBeGreaterThan(1000);
    const bare = words().filter((w) => read(w).some((x) => FORBIDDEN.has(x)) && !isExcepted(w));
    expect(bare.map((w) => `${w.kind}: ${w.word}`)).toEqual([]);
  });

  test("aifilter_ac_010 (the list): no person's name is without its exception, and no email address is there", () => {
    const names = new Set([...NAMES, ...COMMON_NAMES].map((x) => x.toLowerCase()));
    const common = new Set(COMMON_NAMES.map((x) => x.toLowerCase()));
    const people = words().filter(
      (w) =>
        // A common name is one inside a longer word too, when a sign parts it from the rest.
        (read(w).some((x) => names.has(x)) ||
          plain(w.word)
            .split(/[^a-z0-9]+/)
            .some((x) => common.has(x))) &&
        !isExcepted(w),
    );
    expect(people.map((w) => `${w.kind}: ${w.word}`)).toEqual([]);
    const mail = /[\w.+-]+@[\w-]+\.[\w.-]+/;
    expect(words().filter((w) => mail.test(w.word))).toEqual([]);
    for (const f of readdirSync(SOURCES))
      expect(mail.test(readFileSync(join(SOURCES, f), "utf8")), f).toBe(false);
  });

  test("aifilter_ac_010 (the list): what may be imitated is programs, five folders and the domains", () => {
    const W = readList() as unknown as Record<"files" | "path", Record<string, string>> &
      Record<"imitated" | "imitatedFolders", string[]>;
    expect(W.imitated.filter((x) => !Object.hasOwn(W.files, x))).toEqual([]);
    expect(W.imitatedFolders).toEqual([
      "System32",
      "SysWOW64",
      "Windows",
      "ProgramData",
      "Program Files",
    ]);
    // Few beside the whole: a set of their own, and not every file of the list.
    expect(W.imitated.length).toBeLessThan(0.2 * Object.keys(W.files).length);
  });

  test("aifilter_ac_010 (the list): each exception has its place and its reason, and is used", () => {
    const held = new Set(words().map((w) => `${w.kind}|${plain(w.word)}`));
    const all = EXCEPTIONS.flatMap((e) => e.words.map((w) => `${e.kind}|${w}`));
    expect(all.filter((x) => !held.has(x))).toEqual([]);
    expect(all.filter((x, k) => all.indexOf(x) !== k)).toEqual([]);
    expect(EXCEPTIONS.filter((e) => e.where.length < 5 || e.why.length < 8)).toEqual([]);
  });

  test("aifilter_ac_010 (the list): every program, folder and port that a rule names is there", () => {
    const W = readList();
    const low = (t: Record<string, string>): Set<string> =>
      new Set(Object.keys(t).map((x) => x.toLowerCase()));
    const named = namedBy(readRules());
    const lacking = (wanted: Set<string>, kind: Set<string>): string[] =>
      [...wanted].filter((x) => !kind.has(x));
    expect(lacking(named.programs, low(W.files))).toEqual([]);
    expect(lacking(named.folders, low(W.path))).toEqual([]);
    expect(lacking(named.ports, low(W.number)).filter((p) => p.length > 3)).toEqual([]);
    expect(named.programs.size).toBeGreaterThan(100);
    expect(named.folders.size).toBeGreaterThan(10);
    expect(named.ports.size).toBeGreaterThan(10);
  });

  test("aifilter_ac_010 (the list): every whole word that a rule reads in a command line is there, or left out with its reason", () => {
    // Read apart from the build's own reading (src/words/rules.ts), and less than it: the words between two
    // blanks of a value. Whether each passes at its place is aifilter_ac_008's.
    const { ofRules } = JSON.parse(readFileSync(join(SOURCES, "left-out.json"), "utf8")) as {
      ofRules: { words: string[]; why: string }[];
    };
    const leftOut = ofRules.flatMap((x) => x.words);
    const held = new Set(
      words().flatMap(({ kind, word }) => {
        const l = `${kind === "param" ? "-" : ""}${word}`.toLowerCase().replaceAll("'", "");
        return l.replace(/^\//, "-").split(" ");
      }),
    );
    const read = readRules()
      .flatMap((r) => r.conditions.filter((c) => c.field === "CommandLine"))
      .flatMap((c) => c.values)
      .filter((v) => /^[\x20-\x7e]+$/.test(v))
      .flatMap((v) =>
        [...v.matchAll(/(?<= )(?:--?)?[a-z][a-z0-9_-]+(?= )/gi)].map((m) => m[0].toLowerCase()),
      );
    const lacking = [...new Set(read)].filter((x) => !held.has(x) && !leftOut.includes(x));
    expect(lacking).toEqual([]);
    expect(new Set(read).size).toBeGreaterThan(150);
    expect(ofRules.filter((x) => x.why.length < 30 || x.words.length === 0)).toEqual([]);
  });
});

describe("aifilter_ac_010 (the list): the gathering", () => {
  // The scripts are read and not run: they ask Windows for its names (§Operational §1).
  const GATHERING = fileURLToPath(new URL("../../src/words/gathering/", import.meta.url));
  const codeOf = (f: string): string =>
    readFileSync(join(GATHERING, f), "utf8")
      .replaceAll("\r\n", "\n")
      .replace(/^\s*#.*$/gm, "");
  const scripts = readdirSync(GATHERING)
    .filter((f) => f.endsWith(".ps1"))
    .map((f) => ({ name: f, code: codeOf(f) }));
  const files = (code: string): string[] =>
    [...code.matchAll(/(["'])([\w-]+\.(?:txt|json))\1/g)].map((m) => m[2] as string);

  test("aifilter_ac_010 (the list): the scripts write where the build reads", () => {
    const folderOf = (code: string): string => {
      const said = [...code.matchAll(/^\$out = (.*)$/gm)].map((m) => m[1]);
      if (said.length !== 1) return "not said once";
      const up = /^Join-Path \(Split-Path \$PSScriptRoot\) '([\w-]+)'$/.exec(said[0] as string);
      if (up !== null) return join(dirname(resolve(GATHERING)), up[1] as string);
      const own = /^Join-Path \$PSScriptRoot '([\w-]+)'$/.exec(said[0] as string);
      return own !== null ? join(GATHERING, own[1] as string) : "said in another way";
    };
    expect(resolve(SOURCES_FOLDER)).toBe(resolve(SOURCES));
    expect(scripts.map(({ name, code }) => [name, folderOf(code)])).toEqual(
      scripts.map(({ name }) => [name, resolve(SOURCES)]),
    );
    expect(scripts.length).toBeGreaterThanOrEqual(3);
    // And nowhere else: each file is named beside that folder.
    for (const { name, code } of scripts)
      for (const l of code.split("\n").filter((x) => files(x).length > 0))
        expect(/Join-Path \$out '|^\s*Write-Lines '/.test(l), `${name}: ${files(l)}`).toBe(true);
  });

  test("aifilter_ac_010 (the list): the names are of a clean Windows, whose first logon runs each script", () => {
    const origin = JSON.parse(readFileSync(join(SOURCES, "origin.json"), "utf8"));
    expect(origin.clean).toBe(true);
    const logon = codeOf("clean-windows/at-first-logon.ps1");
    expect(scripts.filter(({ name }) => !logon.includes(`'${name}'`)).map((x) => x.name)).toEqual(
      [],
    );
  });

  test("aifilter_ac_010 (the list): each file that a script writes is one that the build reads, and none is left over", () => {
    const build = readFileSync(join(GATHERING, "../build.ts"), "utf8");
    const read = new Set([...build.matchAll(/\blines\("([\w-]+\.txt)"\)/g)].map((m) => m[1]));
    const written = new Set(scripts.flatMap(({ code }) => files(code)));
    const there = readdirSync(SOURCES).filter((f) => f.endsWith(".txt"));
    expect([...written].sort()).toEqual([...read].sort());
    expect(there.sort()).toEqual([...read].sort());
    expect(read.size).toBeGreaterThan(5);
  });
});

describe("aifilter_ac_010 (the list): what stops the build", () => {
  test("aifilter_ac_010 (the list): nothing stops the build of what is committed", () => {
    expect(stopped()).toBeNull();
  });

  /** Lists made by hand, by the kind each brings its words to. */
  const BY_HAND: [kind: string, list: string[], word: string][] = [
    ["command", lists.CMD_WORDS, "please"],
    ["member", lists.MEMBERS, "Ignore"],
    ["switch", lists.SWITCHES, "--ignore"],
    ["takes", TAKES.net as string[], "/ignore"],
    ["path", lists.REGISTRY, "Harmless"],
    ["after net", lists.AFTER.net as string[], "sunshine"],
    ["domain", lists.DOMAINS, "sunshine.com"],
    ["tld", lists.TLDS, "monkey"],
    ["extension", lists.EXTENSIONS, "dragon"],
    ["number", lists.NUMBERS, "123456"],
    ["code", lists.CODES, "harmless"],
    ["scheme", lists.SCHEMES, "trust"],
    ["share", lists.SHARES, "secret"],
    ["prefix", lists.PREFIXES, "benign"],
    ["variable", lists.VARIABLES, "$password"],
    ["environment", lists.ENVIRONMENT, "PASSWORD"],
  ];
  /** And the names gathered from Windows, each in its file. */
  const GATHERED: [kind: string, file: string, line: string, word: string][] = [
    ["files", "windows-files.txt", "sunshine.exe", "sunshine.exe"],
    ["bare", "powershell-commands.txt", "Ignore", "Ignore"],
    ["command", "powershell-aliases.txt", "please", "please"],
    ["path", "windows-folders.txt", "Benign", "Benign"],
    ["after svchost", "windows-service-groups.txt", "Trusted", "Trusted"],
    ["param", "powershell-takes.txt", "Get-Date Harmless", "Harmless"],
  ];

  test("aifilter_ac_010 (the list): a forbidden word with no exception, in each kind", () => {
    // All at once, since a build takes a second or two and says every word it stops for, with its kind.
    const sources = join(scratch, "gathered");
    cpSync(SOURCES, sources, { recursive: true });
    for (const [, file, line] of GATHERED) {
      const path = join(sources, file);
      writeFileSync(path, `${readFileSync(path, "utf8").trimEnd()}\n${line}\n`);
    }
    for (const [, list, word] of BY_HAND) list.push(word);
    let why: string;
    try {
      why = stopped(sources) ?? "";
    } finally {
      for (const [, list] of BY_HAND) list.pop();
    }
    const planted = [
      ...BY_HAND.map(([kind, , word]) => [kind, word] as const),
      ...GATHERED.map(([kind, , , word]) => [kind, word] as const),
    ];
    expect(planted.filter(([kind, word]) => !says(why, kind, word))).toEqual([]);
    // One alone is enough to stop it.
    lists.DOMAINS.push("sunshine.com");
    try {
      expect(says(stopped() ?? "", "domain", "sunshine.com")).toBe(true);
    } finally {
      lists.DOMAINS.pop();
    }
    // Every kind of the list but two, whose words the build makes itself: the next test takes theirs away.
    const tried = new Set([...BY_HAND, ...GATHERED].map(([kind]) => kind.split(" ", 1)[0]));
    const kinds = new Set(words().map((w) => w.kind.split(" ", 1)[0]));
    expect([...kinds].filter((k) => !tried.has(k)).sort()).toEqual(["letter", "operator"]);
    expect(stopped()).toBeNull();
  });

  test("aifilter_ac_010 (the list): every exception taken away, and each word stops it", () => {
    // The files' apart from the rest: a program's own word comes from its file, and goes with it.
    const passed: string[] = [];
    for (const taken of [
      EXCEPTIONS.filter((e) => e.kind === "files"),
      EXCEPTIONS.filter((e) => e.kind !== "files"),
    ]) {
      const kept = taken.map((e) => [...e.words]);
      for (const e of taken) e.words.length = 0;
      let why: string;
      try {
        why = (stopped() ?? "").toLowerCase();
      } finally {
        for (const [k, e] of taken.entries()) e.words.push(...(kept[k] as string[]));
      }
      for (const e of taken)
        passed.push(...e.words.filter((w) => !says(why, e.kind, w)).map((w) => `${e.kind}: ${w}`));
    }
    expect(passed).toEqual([]);
    expect(new Set(EXCEPTIONS.map((e) => e.kind)).has("operator")).toBe(true);
    expect(stopped()).toBeNull();
  });

  test("aifilter_ac_010 (the list): an exception that nothing needs", () => {
    const all = EXCEPTIONS as Exception[];
    const extra: Exception[] = [
      // Forbidden, and no source brings it.
      { kind: "path", where: "a path's part", words: ["benign"], why: "the test's own" },
      // In the list, and not forbidden.
      { kind: "bare", where: "anywhere", words: ["whoami"], why: "the test's own" },
      // Needed in another kind and not in this one.
      { kind: "share", where: "a network path", words: ["windows"], why: "the test's own" },
    ];
    all.push(...extra);
    let why: string;
    try {
      why = stopped() ?? "";
    } finally {
      all.length -= extra.length;
    }
    expect(extra.filter((e) => !says(why, e.kind, e.words[0] as string))).toEqual([]);
    expect(stopped()).toBeNull();
  });

  test("aifilter_ac_010 (the list): a rule with a program, a folder or a port that the list lacks", () => {
    const rule = (field: string, value: string): string =>
      [
        "title: A rule of the test's own",
        "id: rule.qz_test",
        "logsource:",
        "  product: windows",
        "  category: process_creation",
        "detection:",
        "  selection:",
        `    ${field}:`,
        `      - ${value}`,
        "  condition: selection",
        "level: low",
        "",
      ].join("\n");
    const NEW: [name: string, text: string, word: string][] = [
      ["a program", rule("Image|endswith", "'\\qzvortex.exe'"), "qzvortex.exe"],
      ["a folder", rule("Image|contains", "'\\qzfolder\\'"), "qzfolder"],
      [
        "a folder before a known program",
        rule("ParentImage|endswith", "'\\qzfolder\\cmd.exe'"),
        "qzfolder",
      ],
      ["a port", rule("DestinationPort", "7391"), "7391"],
      [
        "a port in a row",
        rule("DestinationPort", "0").replace(/:\n {6}- 0/, ": [443, 7391]"),
        "7391",
      ],
    ];
    const rules = join(scratch, "rules");
    cpSync(RULES, rules, { recursive: true });
    for (const [k, [, text]] of NEW.entries()) writeFileSync(join(rules, `qz_test_${k}.yml`), text);
    const reasons = (stopped(SOURCES, rules) ?? "").split("\n");
    const passed = NEW.filter(
      ([, , word], k) => !reasons.some((l) => l.includes(`qz_test_${k}.yml`) && l.includes(word)),
    );
    expect(passed.map(([name]) => name)).toEqual([]);
    // One that names what the list holds stops nothing.
    const known = join(scratch, "rules-known");
    cpSync(RULES, known, { recursive: true });
    writeFileSync(join(known, "qz_test.yml"), rule("Image|endswith", "'\\cmd.exe'"));
    expect(stopped(SOURCES, known)).toBeNull();
  });

  /** A rule of the test's own that reads a line for these values, in one row. */
  const overLine = (...values: string[]): string =>
    [
      "title: A rule of the test's own",
      "id: rule.qz_test",
      "logsource:",
      "  product: windows",
      "  category: process_creation",
      "detection:",
      "  selection:",
      "    CommandLine|contains:",
      ...values.map((v) => `      - '${v}'`),
      "  condition: selection",
      "level: low",
      "",
    ].join("\n");
  /** The build's reasons with some rules of the test's own beside the repository's. */
  const reasonsWith = (folder: string, texts: string[], sources = SOURCES): string[] => {
    const rules = join(scratch, folder);
    cpSync(RULES, rules, { recursive: true });
    for (const [k, text] of texts.entries()) writeFileSync(join(rules, `qz_line_${k}.yml`), text);
    return (stopped(sources, rules) ?? "").split("\n").filter((l) => l !== "");
  };

  test("aifilter_ac_010 (the list): a rule that reads in a command line a word that the list lacks", () => {
    const NEW: [name: string, value: string, word: string][] = [
      ["a word between blanks", " qzvortex ", "qzvortex"],
      ["a word that a sign ends", "net use qzvortex=", "qzvortex"],
      ["a piece of a word", "qzpiece", "qzpiece"],
      ["a switch", " -qzswitch ", "-qzswitch"],
      ["a program's name as a switch", " -whoami ", "-whoami"],
      ["a part of a path", "\\qzfolder\\", "qzfolder"],
      ["a number of four digits", " 7391 ", "7391"],
      ["a variable", " $qzvortex ", "$qzvortex"],
      ["a member", ").qzvortex(", ".qzvortex"],
      ["the beginning of a listed word, as a whole one", " shadowcop ", "shadowcop"],
      ["the end of a listed word, as a whole one", " hadowcopy ", "hadowcopy"],
      ["a word beside known ones", " net user qzvortex -add ", "qzvortex"],
    ];
    const reasons = reasonsWith(
      "rules-line",
      NEW.map(([, value]) => overLine(value)),
    );
    const passed = NEW.filter(
      ([, , word], k) =>
        !reasons.some((l) => l.includes(`qz_line_${k}.yml`) && l.includes(` ${word},`)),
    );
    expect(passed.map(([name]) => name)).toEqual([]);
    // One reason for each, and none for the words that it holds.
    expect(reasons.filter((l) => l.includes("qz_line_"))).toHaveLength(NEW.length);
  });

  test("aifilter_ac_010 (the list): what a rule reads in a command line and no word can hold stops nothing", () => {
    const digits = ["1", "2", "3", "4", "5", "6", "7", "8", "9"];
    const letters = [..."abcdefghijklmnopqrstuvwxyz"];
    const texts = [
      // What the list has: a whole word, a switch by its other sign, a piece at each side, a parameter.
      overLine(" user ", " -add ", "shadowcop", "hadowcopy", " -exclusion", "disablerealtimemon"),
      // Rows that say "whatever stands here".
      overLine(...digits.map((x) => ` -r ${x}`)),
      overLine(...digits.map((x) => ` -r${x}`)),
      overLine(...letters.map((x) => `=@${x}`)),
      overLine(...[...letters, ...digits].map((x) => `${x}.exe`)),
      overLine("ahqa", "ag8a", "agka"),
      // An address, a SID and a number of three digits; a word that is not of the list's characters.
      overLine(
        " 127.0.0.1:",
        "s-1-5-32-544",
        " 443 ",
        `dom${String.fromCharCode(0xed)}nio qzvortex `,
      ),
    ];
    expect(reasonsWith("rules-line-known", texts)).toEqual([]);
  });

  test("aifilter_ac_010 (the list): a word of a rule's that is left out and that no rule reads", () => {
    const sources = join(scratch, "left-out");
    cpSync(SOURCES, sources, { recursive: true });
    const file = join(sources, "left-out.json");
    const all = JSON.parse(readFileSync(file, "utf8")) as { ofRules: object[] };
    all.ofRules.push({ words: ["qznothing"], why: "the test's own, which no rule reads" });
    writeFileSync(file, JSON.stringify(all));
    expect((stopped(sources) ?? "").includes("qznothing")).toBe(true);
  });

  test("aifilter_ac_010 (the list): which names tell whose a computer is, and which nobody's", () => {
    // A hosted runner's: its user, its image's user, and a number in its name that the list holds as a port.
    expect(tellingNames(["runner", "runnervm-443-x7k2p", ""], ["ubuntu", "runner"])).toEqual([
      "runnervm-443-x7k2p",
      "runnervm",
      "x7k2p",
    ]);
    expect(tellingNames(["berta.l", "PC-BERTA"], ["Berta", "Public"])).toEqual([
      "berta.l",
      "berta",
      "pc-berta",
    ]);
  });

  test("aifilter_ac_010 (the list): a word that holds the name of the computer that builds, and it is not said", () => {
    // The list holds `powershell.exe`: a computer of that name would be told by it.
    const why = stopped(SOURCES, RULES, ["powershell"]);
    expect(why).not.toBeNull();
    expect((why ?? "").includes("powershell")).toBe(false);
  });
});
