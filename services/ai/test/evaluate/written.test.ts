import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, test } from "vitest";
import { type AgentFilter, VECTORS, agentFilter } from "../../evaluate/agent-filter.js";
import { decodedIn } from "../../evaluate/decoded.js";
import { DOCUMENTATION, type FormEvent } from "../../evaluate/forms.js";
import {
  type Candidate,
  type Found,
  type Write,
  asRead,
  candidateOf,
  pick,
} from "../../evaluate/pick.js";
import { formRows } from "../../evaluate/rows.js";
import { writer } from "../../evaluate/written.js";
import { addressKind } from "../../src/filter/addresses.js";
import { filterEvent } from "../../src/filter/index.js";
import { form, logon, ping } from "./kit.js";

// triage_ac_024, what the exam's file holds of a recording's event (SPEC-039 Amendment 2026-12-29, point 2):
// what the agent would send of it, with nobody's name or address. Every name and secret here is invented.

type Start = Extract<FormEvent, { class: "process" }>;
const SHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
const SECRET = "Hunter2-7731";
/** In place of the agent's filter, which needs its own program: it hides one invented secret. */
const hides: AgentFilter = (lines) =>
  lines.map((line) => {
    const text = line.replaceAll(SECRET, "<redacted>");
    return { text, redacted: text !== line };
  });
const encode = (script: string): string => Buffer.from(script, "utf16le").toString("base64");
const asFound = (events: FormEvent[], place = 1): Found => {
  const { rule, form: _, ...found } = form("a", events);
  return { ...found, main: events.length - 1, from: { file: "datasets/a.log", place } };
};
const line = (text: string, more: Partial<Start> = {}): Start =>
  ({ ...ping(1), line: text, ...more }) as Start;

let order = 0;
const candidate = (events: FormEvent[], people: string[] = []): Candidate => {
  order += 1;
  return candidateOf(asFound(events, order), String(order).padStart(6, "0"), people);
};
const RULE = "rule.a";
/** What is written of the candidates of one rule, and what is said of it. */
function written(
  candidates: Candidate[],
  raisedBy = (events: readonly FormEvent[]) => [events.length - 1],
  everywhere: string[] = [],
) {
  const engine = { raisedBy: ({ events }: { events: readonly FormEvent[] }) => raisedBy(events) };
  const { write, namesOf, said } = writer(hides, engine, new Set(everywhere));
  const forms = pick(new Map([[RULE, candidates]]), { write });
  return { forms, names: [...namesOf(forms)].sort(), said: said(forms).join("\n") };
}
const main = (events: FormEvent[], people: string[] = []): FormEvent => {
  const [made] = written([candidate(events, people)]).forms;
  return made?.events[made.main] as FormEvent;
};
const lineOf = (text: string, people: string[] = [], more: Partial<Start> = {}): string =>
  (main([line(text, more)], people) as Start).line;

describe("triage_ac_024 (the agent's own first filter, over a recording's lines)", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "cg-agent-filter-"));
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));
  /** A program that answers as the agent's does, of what the vectors say, but for `change`. */
  const program = (change = ""): AgentFilter => {
    const file = join(dir, "filter.mjs");
    writeFileSync(
      file,
      `import { readFileSync } from "node:fs";
const known = new Map(JSON.parse(readFileSync(process.argv[2], "utf8")).map((v) => [v.line, v]));
const hex = (text) => Buffer.from(text, "utf8").toString("hex");
let out = readFileSync(0, "utf8").split("\\n").slice(0, -1).map((h) => {
  const line = Buffer.from(h, "hex").toString("utf8");
  const v = known.get(line) ?? { expected: line, redacted: false };
  return [v.redacted ? "1" : "0", v.expected];
});
${change}
process.stdout.write(out.map(([r, text]) => r + " " + hex(text) + "\\n").join(""));`,
    );
    return agentFilter(process.execPath, [file, VECTORS]);
  };

  test("triage_ac_024: each line goes to it and comes back whole, a line break, a blank at its end and an accent with it", () => {
    const [vector] = (
      JSON.parse(readFileSync(VECTORS, "utf8")) as {
        line: string;
        expected: string;
        redacted: boolean;
      }[]
    ).filter((v) => v.redacted);
    const lines = ["a\r\nb ", "año 😀", "", vector?.line as string];
    expect(program()(lines)).toEqual([
      { text: "a\r\nb ", redacted: false },
      { text: "año 😀", redacted: false },
      { text: "", redacted: false },
      { text: vector?.expected, redacted: true },
    ]);
    expect(program()([])).toEqual([]);
  });

  test("triage_ac_024: a program that is wrong over one of the agent's vectors is refused before a line is given to it, with how many and no line", () => {
    for (const [change, says] of [
      ['out[3] = ["1", "x"];', "1 of 1286"],
      ['out = out.map(([, text]) => ["0", text]);', "833 of 1286"],
      ["out.pop();", "1285"],
      ["process.exit(3);", "3"],
    ] as const) {
      let error = "";
      try {
        program(change);
      } catch (e) {
        error = (e as Error).message;
      }
      expect(error, change).toContain(says);
      expect(error.length).toBeLessThan(120);
    }
    expect(() => agentFilter(join(dir, "none.exe"))).toThrow(/did not run/);
  });

  test("triage_ac_024: what it hides is hidden in the file, and the event says so as the agent's would", () => {
    const [made] = written([
      candidate([line("parent"), line(`tool ${SECRET} b`, { parent: 0 })]),
    ]).forms;
    expect(made?.events.map((e) => (e as Start).line)).toEqual(["parent", "tool <redacted> b"]);
    const given = { seed: "a", place: 0, reference: new Date("2026-12-29T17:20:00Z") };
    const rows = formRows({ ...(made as Found), rule: RULE, form: 1 }, given);
    expect(rows.events.map((r) => r.process_cmd_line_redacted)).toEqual([false, true]);
    const facts = { seen: "never", part_of_day: "night" } as const;
    const text = filterEvent({ ...rows.events[1], class_uid: 1007, activity_id: 1 }, facts);
    expect(text.sent && text.text).toContain("command_line_redacted");
  });
});

describe("triage_ac_024 (nobody's address, name or digest in the exam's file)", () => {
  test("triage_ac_024: a public address becomes one of the documentation's, the same for the same in every field and form, and one of the network's own stays", () => {
    const { forms } = written([
      candidate([{ ...logon(3), src_ip: "8.8.4.4", workstation: "8.8.8.8" }] as FormEvent[]),
      candidate([
        line("tool http://8.8.4.4:80/x,8.8.8.8 10.1.2.3 127.0.0.1 4.18.2203.5 1.2.3.4.5"),
      ]),
      candidate([
        line("tool 2606:4700:4700::1111 ::1 fe80::1 [Convert]::x 12:30:45 ::ffff:8.8.8.8"),
      ]),
    ]);
    const [first, second, third] = forms.map((f) => f.events[0]) as [FormEvent, Start, Start];
    const { src_ip: a, workstation: b } = first as Extract<FormEvent, { class: "logon" }>;
    const V4 = /^(?:192\.0\.2|198\.51\.100|203\.0\.113)\.(?:[1-9]\d?|1\d\d|2[0-4]\d|25[0-4])$/;
    expect(a).toMatch(V4);
    expect(b).toMatch(V4);
    expect(a).not.toBe(b);
    expect(second.line).toBe(`tool http://${a}:80/x,${b} 10.1.2.3 127.0.0.1 4.18.2203.5 1.2.3.4.5`);
    const six =
      /^tool (2001:db8:[0-9a-f:]+) ::1 fe80::1 \[Convert\]::x 12:30:45 ::ffff:(\S+)$/.exec(
        third.line,
      );
    expect(six?.[2]).toBe(b);
    expect(addressKind(six?.[1] as string)).toBe("public");
  });

  test("triage_ac_024: every one of many addresses gets one of its own", () => {
    const { forms } = written([
      candidate(
        Array.from({ length: 40 }, (_, i) => line(`tool 9.9.${i}.1 9.8.${i}.1 9.7.${i}.1`)),
      ),
    ]);
    const lines = forms[0]?.events.map((e) => (e as Start).line).join(" ") ?? "";
    const all = [...lines.matchAll(/\d+\.\d+\.\d+\.\d+/g)].map((m) => m[0]);
    expect(all).toHaveLength(120);
    expect(new Set(all).size).toBe(120);
    expect(all.every((x) => DOCUMENTATION.test(x))).toBe(true);
  });

  test("triage_ac_024: a profile's and an account's name becomes an invented one of its shape, the same for the same in every field, in any case, and as a whole word", () => {
    const image = "C:\\Users\\Maribelo.T42\\Downloads\\a b.exe";
    const said = lineOf(
      '"C:\\Users\\maribelo.t42\\x.txt" MARIBELO.T42 maribelo.t42-notes maribelo.t421 C:/Users/Torvenik/y /u:OFFICE\\torvenik',
      [],
      { image, parent: "C:\\Users\\torvenik\\p.exe" },
    );
    const m =
      /^"C:\\Users\\([a-z]{8}\.[a-z]\d{2})\\x\.txt" ([A-Z]{8}\.[A-Z]\d{2}) (\S+)-notes maribelo\.t421 C:\/Users\/([A-Z][a-z]{7})\/y \/u:OFFICE\\([a-z]{8})$/.exec(
        said,
      );
    expect(m, said).not.toBeNull();
    const [, one, upper, noted, other, account] = m as unknown as string[];
    expect(one).not.toBe("maribelo.t42");
    expect(upper?.toLowerCase()).toBe(one);
    expect(noted).toBe(one);
    expect(other?.toLowerCase()).toBe(account);
    expect(account).not.toBe("torvenik");
    const made = main([line("a", { image, parent: "C:\\Users\\torvenik\\p.exe" })]) as Start;
    expect(made.image.toLowerCase()).toBe(`c:\\users\\${one}\\downloads\\a b.exe`);
    expect(made.image).not.toContain("aribelo");
    expect(made.parent).toBe(`C:\\Users\\${account}\\p.exe`);
    const user = main([{ ...logon(3), account: "torvenik" } as FormEvent]);
    expect(user).toMatchObject({ account });
    // Inside a longer word it is another's, whichever side is longer.
    expect(lineOf("xtorvenik torvenikx C:\\Users\\torvenik\\x")).toMatch(
      /^xtorvenik torvenikx C:\\Users\\(?!torvenik)[a-z]{8}\\x$/,
    );
    // Named by the line alone, as an account and as a profile, also where the second filter says nothing.
    expect(lineOf("runas /user:OFFICE\\torvenik notepad.exe")).toMatch(
      /^runas \/user:OFFICE\\(?!torvenik)[a-z]{8} notepad\.exe$/,
    );
    const folders = Array.from({ length: 150 }, (_, i) => `\\q${i}z`).join("");
    const refused = `tool D:${folders} C:\\Users\\torvenik\\x`;
    const asked = asRead(asFound([line(refused)]));
    expect(filterEvent(asked, { seen: "never", part_of_day: "night" }).sent).toBe(false);
    expect(lineOf(refused)).toMatch(/ C:\\Users\\(?!torvenik)[a-z]{8}\\x$/);
    // One of two letters, or that is a word of the list, is changed where nothing but a name stands.
    for (const name of ["jo", "backup"]) {
      const text = lineOf(`${name} C:\\Users\\${name}\\x ${name}`);
      const now = /\\Users\\([a-z]+)\\/.exec(text)?.[1] as string;
      expect(now).not.toBe(name);
      expect(text).toBe(`${name} C:\\Users\\${now}\\x ${name}`);
    }
  });

  test("triage_ac_024: who ran it, whom the recording names beside the event, is not named by its line either", () => {
    expect(lineOf("tool /out:C:\\data\\torvenik.txt")).toContain("torvenik");
    for (const who of ["OFFICE\\torvenik", "Torvenik", "torvenik@office.org"])
      expect(lineOf("tool /out:C:\\data\\torvenik.txt", [who])).toMatch(
        /^tool \/out:C:\\data\\(?!torvenik)[a-z]{8}\.txt$/,
      );
  });

  test("triage_ac_024: the name of a role, of Windows' own, of a computer or of a test is nobody's, and stays", () => {
    const names = [
      "Administrator",
      "Public",
      "SYSTEM",
      "guest",
      "ADMINI~1",
      "WIN-DC-1$",
      "%USERNAME%",
      "victim",
      "$env",
      "test_user",
      "atomic_1",
      "T1136.001_CMD",
    ];
    for (const name of names) {
      const text = `tool C:\\Users\\${name}\\x ${name}`;
      expect(lineOf(text, [`OFFICE\\${name}`])).toBe(text);
    }
  });

  test("triage_ac_024: a name that one form shows as somebody's is changed in every form, as a word when it is none of the list's, and else where its place says that it is an account", () => {
    const shows = [line("tool C:\\Users\\torvenik\\x"), line("tool /user:OFFICE\\backup b")];
    const first = written([candidate(shows)]);
    expect(first.names).toEqual(["backup", "torvenik"]);
    const texts = [
      "tool torvenik.txt backup",
      "tool -u backup C:\\Users\\backup\\x backup",
      'net user "backup" /domain',
      "net user /add backup",
      "tool OFFICE\\backup 'backup'",
      "tool to:backup@company.net torvenik@company.net",
    ];
    const lines = texts.map((text) => {
      const [made] = written([candidate([line(text)])], undefined, first.names).forms;
      return (made?.events[0] as Start).line;
    });
    const name = /^tool ([a-z]{8})\.txt backup$/.exec(lines[0] as string)?.[1] as string;
    const word = /^tool -u ([a-z]{6}) C:/.exec(lines[1] as string)?.[1] as string;
    expect([name, word]).not.toContain("torvenik");
    expect([name, word]).not.toContain("backup");
    expect(lines.slice(1)).toEqual([
      `tool -u ${word} C:\\Users\\${word}\\x backup`,
      `net user "${word}" /domain`,
      `net user /add ${word}`,
      `tool OFFICE\\${word} 'backup'`,
      `tool to:${word}@company.net ${name}@company.net`,
    ]);
    // And nothing is changed twice: what is given is no name of another's.
    expect(
      written([candidate([line("tool torvenik")])], undefined, ["torvenik", name]).forms,
    ).toEqual([
      expect.objectContaining({ events: [expect.not.objectContaining({ line: `tool ${name}` })] }),
    ]);
  });

  test("triage_ac_024: an account is known by its place in a line alone: a switch, `net user`, its domain, an e-mail; and a file, a host or a folder there is none", () => {
    const people = ["OFFICE\\"];
    const names = (text: string) => written([candidate([line(text)], people)]).names;
    for (const text of [
      "tool --username torvenik",
      "tool /ru:torvenik",
      "net user torvenik /active:no",
      "tool office\\torvenik",
      "tool a:torvenik@company.net",
    ])
      expect(names(text), text).toEqual(["torvenik"]);
    for (const text of [
      "installutil /u torvenik.dll",
      "tool -u torvenik.net",
      "tool folder\\torvenik",
      "tool -u http://torvenik.net/a",
      "net user /domain",
    ])
      expect(names(text), text).toEqual([]);
  });

  test("triage_ac_024: a service account of Windows is nobody's, of one word or two and with quotes or none, and so is what is of its services' own domain", () => {
    const people = [
      "NT AUTHORITY\\SYSTEM",
      "NT SERVICE\\torvenik",
      "nt authority\\network service",
    ];
    for (const text of [
      'tool /RU "NT AUTHORITY\\SYSTEM" b',
      "tool /ru NT AUTHORITY\\SYSTEM b",
      "tool -u:'NT AUTHORITY\\LOCAL SERVICE' b",
      'tool /ru "NT AUTHORITY\\NetworkService"',
      "tool /ru SYSTEM",
      'tool /ru "LOCAL SERVICE"',
      'tool -user "NT SERVICE\\torvenik"',
      "tool NT AUTHORITY nt",
      'tool -username "BUILTIN\\Administrators"',
    ])
      expect(lineOf(text, people), text).toBe(text);
    expect(lineOf('tool /ru "OFFICE\\torvenik"')).toMatch(
      /^tool \/ru "OFFICE\\(?!torvenik)[a-z]{8}"$/,
    );
  });

  test("triage_ac_024: whose a repository is, in the address of a public code host, is somebody's name, and what a test's project is called is not", () => {
    for (const address of [
      "https://github.com/torvenik/tool/a",
      "https://raw.githubusercontent.com/torvenik/tool/master/a",
      "https://gist.github.com/torvenik/0123/raw",
      "git@gitlab.com:torvenik/tool.git",
      "https://api.github.com/repos/torvenik/tool",
    ]) {
      const said = lineOf(`tool ${address} torvenik.txt`);
      expect(said, address).not.toContain("torvenik");
      expect(said.replace(/\b(?:[bcdfghjklmnprstvz][aeiou]){4}\b/g, "torvenik")).toMatch(
        /torvenik\.txt$/,
      );
    }
    for (const address of [
      "https://github.com/redcanaryco/tool/a",
      "https://notgithub.net/torvenik/tool/a",
      "https://github.com/torvenik",
    ])
      expect(lineOf(`tool ${address}`), address).toBe(`tool ${address}`);
  });

  test("triage_ac_024: a role's word before a name is a part of that name", () => {
    for (const name of ["admintorvenik", "admin_torvenik", "svctorvenik", "svc-backups"]) {
      const said = lineOf(`tool C:\\Users\\${name}\\x`);
      expect(said, name).toMatch(/^tool C:\\Users\\[a-z_-]+\\x$/);
      expect(said, name).not.toContain(name);
    }
    for (const name of ["admin", "admin2", "svc", "localadmin", "administrator.office"])
      expect(lineOf(`tool C:\\Users\\${name}\\x`), name).toBe(`tool C:\\Users\\${name}\\x`);
  });

  test("triage_ac_024: 32, 40 or 64 hexadecimal digits that stand alone become others, and no other number of them", () => {
    const digits = (n: number, c = "0123456789abcdef") => c.repeat(5).slice(0, n);
    const said = lineOf(
      `t ${digits(32)}:${digits(32)} /${digits(40)}/ ${digits(64).toUpperCase()} ${digits(33)} x${digits(32)} ${digits(31)}`,
    );
    const m =
      /^t ([0-9a-f]{32}):([0-9a-f]{32}) \/([0-9a-f]{40})\/ ([0-9A-F]{64}) (\w{33}) (\w{33}) (\w{31})$/.exec(
        said,
      );
    expect(m, said).not.toBeNull();
    const [, a, b, c, d, e, f, g] = m as unknown as string[];
    expect(a).toBe(b);
    for (const x of [a, c, d?.toLowerCase()])
      expect(digits(64).startsWith(x as string)).toBe(false);
    expect([e, f, g]).toEqual([digits(33), `x${digits(32)}`, digits(31)]);
  });

  test("triage_ac_024: a script that the line holds in base64 is changed inside it, one with nothing to change stays as it was, and one that cannot be is passed over", () => {
    const image = SHELL;
    const at = (script: string, more = "") =>
      line(`powershell -enc ${encode(script)}${more}`, { image });
    const script = "Get-ChildItem C:\\Users\\torvenik\\Documents";
    const made = main([at(script, " C:\\Users\\torvenik\\a")]) as Start;
    const [inside] = decodedIn(made.line, image);
    const name = /^Get-ChildItem C:\\Users\\([a-z]{8})\\Documents$/.exec(inside as string)?.[1];
    expect(name).not.toBe("torvenik");
    expect(made.line.endsWith(` C:\\Users\\${name}\\a`)).toBe(true);
    // Whoever would run it: the file shows it all the same.
    const given = (main([line(`tool ${encode(script)}`)]) as Start).line.slice("tool ".length);
    expect(Buffer.from(given, "base64").toString("utf16le")).toBe(inside);
    const plain = at("Get-Date -Format yyyy");
    expect((main([plain]) as Start).line).toBe(plain.line);

    // A public address there would become one that tells: the tool puts no other in its place when it runs.
    const cannot = [
      candidate([at("Resolve-DnsName 8.8.8.8")]),
      // PowerShell joins its two parts, and none of them is the script.
      candidate([line(`powershell -enc ${encode(script).replace(/^.{21}/, '$&""')}`, { image })]),
      // Cut inside a character: the filter refuses it, and what is there does not write it again.
      candidate([line(`powershell -enc ${encode(`${script};`)}`.slice(0, -1), { image })]),
    ];
    const { forms, said } = written([...cannot, candidate([at("Get-Date")])]);
    expect(forms).toHaveLength(1);
    expect(forms[0]?.form).toBe(1);
    expect((forms[0]?.events[0] as Start).line).toBe(at("Get-Date").line);
    expect(said).toContain("could not be written, 3");
  });
});

describe("triage_ac_024 (a secret in what a line holds in base64)", () => {
  const script = `Connect-Thing -Name one -Key ${SECRET} -Then two`;
  const hidden = script.replace(SECRET, "<redacted>");

  test("triage_ac_024: it goes through the agent's filter in any base64, of one byte a character or of two, and is written again", () => {
    for (const encoding of ["utf16le", "utf8"] as const) {
      const said = lineOf(`tool '${Buffer.from(script, encoding).toString("base64")}' ${SECRET} b`);
      const token = /^tool '([A-Za-z0-9+/=]+)' <redacted> b$/.exec(said)?.[1] as string;
      expect(Buffer.from(token, "base64").toString(encoding)).toBe(hidden);
    }
    const plain = `tool '${encode("Get-Date; Get-Location")}'`;
    expect(lineOf(plain)).toBe(plain);
  });

  test("triage_ac_024: it is found wherever it begins: after a value's sign, in an address, after a switch and beside another", () => {
    const [wide, narrow] = [encode(script), Buffer.from(script).toString("base64")];
    for (const token of [wide, narrow])
      for (const [before, after] of [
        ["data=", ""],
        ["http://h/", ""],
        ["http://h/a-b_c/", "/more-of/it"],
        ["-x:", ""],
        ["--key=", "&b=1"],
        [`${encode("Get-Date; Get-Location")}/`, ""],
      ]) {
        const said = lineOf(`tool ${before}${token}${after}`);
        expect(said.startsWith(`tool ${before}`), before).toBe(true);
        expect(said.endsWith(after as string), before).toBe(true);
        const inside = said.slice(5 + (before?.length ?? 0), said.length - (after?.length ?? 0));
        const encoding = token === wide ? "utf16le" : "utf8";
        expect(Buffer.from(inside, "base64").toString(encoding), before).toBe(hidden);
      }
    // Two of them with one sign between: neither hides the other, whichever has more text.
    const more = `${script}; Get-Date`;
    for (const [a, b] of [
      [script, more],
      [more, script],
    ] as [string, string][]) {
      const [x, y] = [a, b].map((text) => Buffer.from(text).toString("base64").replace(/=+$/, ""));
      const said = lineOf(`tool ${x}/${y}`).slice("tool ".length).split("/");
      const texts = [a, b].map((text) => text.replace(SECRET, "<redacted>"));
      expect(said.map((token) => Buffer.from(token, "base64").toString("utf8"))).toEqual(texts);
    }
  });

  test("triage_ac_024: one that cannot be written again is passed over, and what the agent itself marked inside is left as it is sent", () => {
    // Cut inside a character.
    const cut = encode(`${script};;`).replace(/=+$/, "").slice(0, -1);
    expect(written([candidate([line(`tool '${cut}'`)])]).forms).toEqual([]);
    // The agent reads what follows PowerShell's switch, and puts its mark among the letters of the base64.
    const whole = encode(script);
    const line64 = (text: string) => line(`powershell -enc ${text}`, { image: SHELL });
    const marks: AgentFilter = (lines) =>
      hides(
        lines.map((x) => x.replace(whole, `${whole.slice(0, 64)}<redacted>${whole.slice(96)}`)),
      );
    const { write } = writer(marks, { raisedBy: () => [0] });
    const made = write(candidate([line64(whole)]), RULE, []);
    expect((made?.events[0] as Start).line).toBe(
      `powershell -enc ${whole.slice(0, 64)}<redacted>${whole.slice(96)}`,
    );
    // With a secret left beside its mark, it is passed over.
    const twice = encode(`${SECRET};${script}`);
    const last: AgentFilter = (lines) =>
      hides(lines.map((x) => x.replace(twice, `${twice.slice(0, 64)}<redacted>`)));
    const other = writer(last, { raisedBy: () => [0] });
    expect(other.write(candidate([line64(twice)]), RULE, [])).toBeNull();
  });
});

describe("triage_ac_024 (which are taken, whatever is written of them)", () => {
  const from = (forms: { from?: { place: number } | undefined }[]) =>
    forms.map((f) => f.from?.place);

  test("triage_ac_024: the same ones in the same order as with nothing changed", () => {
    const many = Array.from({ length: 6 }, (_, i) =>
      candidate([line(`tool C:\\Users\\torvenik${"abcdef"[i]}\\x 8.8.8.${i} ${SECRET}`)]),
    );
    expect(from(written(many).forms)).toEqual(from(pick(new Map([[RULE, many]]))));
    expect(written(many).forms).toHaveLength(3);
  });

  test("triage_ac_024: one that its rule no longer sees, one that became an act already taken, and one whose line is now cut or no longer is, are passed over and counted", () => {
    const good = candidate([line("tool one")]);
    const twin = candidate([line(`tool ${SECRET}`)]);
    const same = candidate([line("tool <redacted>")]);
    const unseen = candidate([line(`tool two ${SECRET}`)]);
    const grown = candidate([line(`tool ${"a ".repeat(505)}8.8.8.8`)]);
    const shrunk = candidate([line(`tool ${SECRET} ${"b ".repeat(600)}`.slice(0, 1024))]);
    const sees = (events: readonly FormEvent[]) =>
      (events[0] as Start).line.includes("two <redacted>") ? [] : [0];
    // It would lose its end and read as whole, since what the agent hides makes it short again.
    const both = candidate([line(`tool ${SECRET} ${"c ".repeat(498)}8.8.8.8`)]);
    const { forms, said } = written([good, twin, same, unseen, grown, shrunk, both], sees);
    expect(from(forms)).toEqual(from([good, twin]));
    expect(said).toContain("could not be written, 5");
    for (const one of ["its rule: 1", "the same act: 1", "the cut: 3"]) expect(said).toContain(one);
  });

  test("triage_ac_024: when one cannot be written, another of the same act can", () => {
    const [first, second] = [candidate([line("tool")]), candidate([line("tool")])];
    const all = new Map([[RULE, [first, second]]]);
    expect(from(pick(all))).toEqual(from([first]));
    const write: Write = ({ act, told, order, people, ...found }) =>
      found.from?.place === first.from?.place ? null : found;
    const taken = pick(all, { write });
    expect(from(taken)).toEqual(from([second]));
    expect(taken[0]?.form).toBe(1);
  });

  test("triage_ac_024: one that says what is known, as it was recorded or as it is written, is passed over", () => {
    const says = ({ events: [e] }: Found) => [(e as Start).line];
    const all = ["tool one", `tool ${SECRET}`, "tool three"].map((x) => candidate([line(x)]));
    const { write } = writer(hides, { raisedBy: () => [0] });
    const taken = (...known: string[]) =>
      pick(new Map([[RULE, all]]), { write, apart: { says, known: new Set(known) } }).flatMap(says);
    expect(taken()).toEqual(["tool one", "tool <redacted>", "tool three"]);
    expect(taken(`tool ${SECRET}`)).toEqual(["tool one", "tool three"]);
    expect(taken("tool <redacted>", "tool one")).toEqual(["tool three"]);
  });

  test("triage_ac_024: a line that was cut stays cut, and is written up to where the agent's source cuts it", () => {
    const cut = lineOf(`tool 8.8.8.8 ${"a ".repeat(600)}`.slice(0, 1024));
    expect(cut).toHaveLength(1024);
    expect(cut).not.toContain("8.8.8.8");
  });

  test("triage_ac_024: what is said of it is counts, with no name, address or word of an event", () => {
    const { said } = written([
      candidate([line(`tool C:\\Users\\torvenik\\x 8.8.8.8 ${SECRET} ${"ab".repeat(16)}`)]),
    ]);
    expect(said).toMatch(/hid something in 1 line/);
    expect(said).toMatch(/1 public address/);
    expect(said).toMatch(/1 name/);
    expect(said).toMatch(/1 .*digits/);
    for (const word of ["torvenik", "8.8.8.8", SECRET, "tool", "abab"])
      expect(said).not.toContain(word);
  });
});
