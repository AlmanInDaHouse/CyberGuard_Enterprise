import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeAll, beforeEach, describe, expect, test } from "vitest";
import type { AgentFilter } from "../../evaluate/agent-filter.js";
import { faults, notSimulated, without } from "../../evaluate/check-forms.js";
import { parseRecord } from "../../evaluate/event-text.js";
import { MOST_CHARACTERS, eventsIn, parseEvent } from "../../evaluate/event-xml.js";
import { CONTRACT, acceptedIn } from "../../evaluate/exam.js";
import { type Attacks, type Form, loadAttacks, tells } from "../../evaluate/forms.js";
import {
  type Found,
  type Input,
  examAttacks,
  fromRecordings,
  loadInput,
  summary,
  withoutShared,
} from "../../evaluate/from-recordings.js";
import { TUNE_FILE, casesKnown, tuneAttacks } from "../../evaluate/from-rules.js";
import { actOf, asText, fileOf, pick } from "../../evaluate/pick.js";
import { type Engine, loadEngine } from "../../evaluate/raises.js";
import { askedOf, knownBy, saysOf } from "../../evaluate/said.js";

// triage_ac_024, where the attacks come from (SPEC-039 Amendment 2026-12-29, point 2). The recordings of
// this file are made by it: of harmless programs, and of the matching cases of rules/tests/, read from
// their files. A failure names a rule and never a line.

const CASES = new URL("../../../../rules/tests/", import.meta.url);
type Fields = Record<string, string | number | null>;
interface CaseFile {
  rule: string;
  cases: { event?: Fields; expected_match?: boolean }[];
}
const caseFiles = (): CaseFile[] =>
  readdirSync(CASES)
    .filter((f) => f.endsWith(".test.json"))
    .map((f) => JSON.parse(readFileSync(new URL(f, CASES), "utf8")) as CaseFile);

let engine: Engine;
let beyond: Set<string>;
beforeAll(async () => {
  engine = await loadEngine();
  beyond = notSimulated();
}, 60_000);

const acts = (forms: readonly Form[]): number => new Set(forms.map(actOf)).size;
/** The picked events as they were recorded: what is written of them is `written.test.ts`'s. */
const attacksOf = (found: Found): Attacks => fileOf("exam", pick(found.candidates), beyond);
/** What the exam reads, as `exam-recordings.json` would say it of a folder whose files are all good. */
const inputOf = (folder: string, outcomes: Record<string, Outcome> = {}): Input => {
  const { commit, files } = JSON.parse(readFileSync(join(folder, "index.json"), "utf8")) as Input;
  return {
    project: "https://example.org/someone/recordings",
    commit,
    files: files.map(({ path, sha256 }) => ({ path, sha256, outcome: outcomes[path] ?? "read" })),
  };
};
type Outcome = Input["files"][number]["outcome"];
const readAll = (folder: string, outcomes?: Record<string, Outcome>): Found =>
  fromRecordings(folder, engine, inputOf(folder, outcomes));
/** In place of the agent's filter, which hides nothing of these lines. */
const asSent: AgentFilter = (lines) => lines.map((text) => ({ text, redacted: false }));

describe("triage_ac_024 (tune's attacks, of the repository's own cases)", () => {
  test("triage_ac_024: the file is what the program makes of rules/tests, and has no other form", () => {
    // Compared as text and told as one word: a difference would print the lines.
    expect(
      asText(tuneAttacks(engine, beyond)) === readFileSync(TUNE_FILE, "utf8"),
      "the same",
    ).toBe(true);
  });

  test("triage_ac_024: each rule has up to three forms of different acts, each a matching case of its own file, and none of the simulator's is without", () => {
    const file = loadAttacks("tune");
    expect(without(file, engine, beyond)).toEqual({ simulated: [], beyond: [] });
    const cases = new Map(caseFiles().map((c) => [c.rule, c]));
    for (const rule of engine.ids) {
      const mine = [...file.attacks, ...file.beyond].filter((f) => f.rule === rule);
      expect(mine.map((f) => f.form)).toEqual(mine.map((_, i) => i + 1));
      expect(acts(mine), rule).toBe(mine.length);
      for (const form of mine) {
        expect(form.from?.file).toBe(`rules/tests/${rule.slice("rule.".length)}.test.json`);
        const from = cases.get(rule)?.cases[(form.from?.place ?? 0) - 1];
        const main = form.events[form.main];
        // What the case says is what the form says; the rest is filled.
        if (from?.event?.CommandLine !== undefined && main?.class === "process")
          expect(main.line === from.event.CommandLine, rule).toBe(true);
        expect(engine.raisedBy(form)).toContain(form.main);
      }
      // One that tells is there only when there were not three that do not.
      const told = mine.map((f) => tells(f).length > 0);
      expect([...told].sort((a, b) => Number(a) - Number(b))).toEqual(told);
    }
  });
});

describe("triage_ac_024 (the exam's committed files)", () => {
  test("triage_ac_024: each of its attacks raises its rule, and the rules that its owner agreed to leave out are those of the simulator with none, and no others", () => {
    const file = loadAttacks("exam");
    expect(faults(file, engine, beyond)).toEqual([]);
    const accepted = acceptedIn(
      fileURLToPath(new URL("../../evaluate/events/exam-without.json", import.meta.url)),
      CONTRACT,
    );
    expect(accepted).toEqual(without(file, engine, beyond).simulated);
  });

  // Counts alone when it fails: whoever tunes reads it, and may read no rule and no form of the exam.
  test("triage_ac_024: no attack of the exam is one of tune's or of rules/tests, no two are one, and no answer is counted for two", () => {
    const { attacks, beyond: others } = loadAttacks("exam");
    const forms = [...attacks, ...others];
    const { attacks: a, beyond: b } = loadAttacks("tune");
    const known = new Set([
      ...casesKnown(engine),
      ...[...a, ...b].flatMap((f) => knownBy(f, engine)),
    ]);
    const mains = forms.map((f) => knownBy(f, engine));
    expect(mains.filter((keys) => keys.some((x) => known.has(x))).length).toBe(0);
    const all = mains.flat();
    expect(all.length - new Set(all).size).toBe(0);
    // Of every event that is asked, those of the parents among them.
    const asked = forms.flatMap((f) => f.events.flatMap((_, i) => askedOf(f, i) ?? []));
    expect(asked.length - new Set(asked).size).toBe(0);
    expect(asked.filter((text) => known.has(text)).length).toBe(0);
  });

  test("triage_ac_024: each form is of a recording that the input names and that was read", () => {
    const { attacks, beyond: others } = loadAttacks("exam");
    const input = loadInput();
    const read = new Set(input.files.filter((f) => f.outcome === "read").map((f) => f.path));
    expect(input.files).toHaveLength(572);
    expect(input.files.filter((f) => f.outcome === "missing")).toHaveLength(2);
    expect([...attacks, ...others].filter((f) => !read.has(f.from?.file ?? ""))).toEqual([]);
  });
});

const escaped = (value: string): string =>
  value.replace(/[&<>"'\r\n]/g, (c) =>
    c === "\r" || c === "\n"
      ? `&#${c.charCodeAt(0)};`
      : ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;" }[c] as string),
  );
/** An event in the shape of Sysmon's or of the Security log's, which differ in their quotes. */
function xml(provider: string, id: number, data: Record<string, unknown>, quote = "'"): string {
  const q = (value: string): string => `${quote}${value}${quote}`;
  const values = Object.entries(data)
    .map(([name, value]) => `<Data Name=${q(name)}>${escaped(String(value))}</Data>`)
    .join("");
  return `<Event xmlns=${q("http://schemas.microsoft.com/win/2004/08/events/event")}><System><Provider Name=${q(provider)} Guid=${q("{5770385f-c22a-43e0-bf4c-06f5698ffbd9}")}/><EventID>${id}</EventID><Version>5</Version><TimeCreated SystemTime=${q("2021-02-12T18:02:41.000000000Z")}/><Correlation/><Execution ProcessID=${q("2912")} ThreadID=${q("3712")}/><Computer>win-dc-1.lab.local</Computer><Security UserID=${q("S-1-5-18")}/></System><EventData>${values}</EventData></Event>`;
}
const SYSMON = "Microsoft-Windows-Sysmon";
const SECURITY = "Microsoft-Windows-Security-Auditing";
const guid = (n: number): string => `{5770385f-c22a-43e0-bf4c-${String(n).padStart(12, "0")}}`;

const start = (
  image: string,
  line: string,
  more: { n?: number; parent?: number; parentImage?: string; time?: string; user?: string } = {},
): string =>
  xml(SYSMON, 1, {
    RuleName: "-",
    UtcTime: more.time ?? "2021-02-12 18:02:41.123",
    ProcessGuid: guid(more.n ?? 1),
    ProcessId: 4000,
    Image: image,
    CommandLine: line,
    User: more.user ?? "WIN-DC-1\\someone",
    ParentProcessGuid: guid(more.parent ?? 0),
    ParentProcessId: 400,
    ParentImage: more.parentImage ?? "C:\\Windows\\explorer.exe",
    ParentCommandLine: "explorer.exe",
  });

/** An event of the Security log as a collector tells it in words. */
function inWords(
  id: number,
  values: Record<string, unknown>,
  at = "02/12/2021 06:02:41 PM",
): string {
  const v = (name: string): string => String(values[name] ?? "-");
  const network = [
    "Network Information:",
    `\tWorkstation Name:\t${v("WorkstationName")}`,
    `\tSource Network Address:\t${v("IpAddress")}`,
    "\tSource Port:\t\t50123",
    "",
    "Detailed Authentication Information:",
    "\tLogon Process:\t\tUser32 ",
    `\tAuthentication Package:\t${v("AuthenticationPackageName")}`,
    "",
    "This event is generated when a logon session is created.",
  ];
  const subject = ["Subject:", "\tSecurity ID:\t\tS-1-0-0", "\tAccount Name:\t\tWIN-DC-1$", ""];
  const messages: Record<number, string[]> = {
    4688: [
      "A new process has been created.",
      "",
      "Creator Subject:",
      `\tAccount Name:\t\t${v("SubjectUserName")}`,
      "\tAccount Domain:\t\tOFFICE",
      "",
      "Target Subject:",
      "\tAccount Name:\t\t-",
      "",
      "Process Information:",
      "\tNew Process ID:\t\t0x1a2c",
      `\tNew Process Name:\t${v("NewProcessName")}`,
      `\tCreator Process Name:\t${v("ParentProcessName")}`,
      `\tProcess Command Line:\t${v("CommandLine")}`,
      "",
      "Token Elevation Type indicates the type of token that was assigned to the new process.",
      "Type 1 is a full token: with no privileges removed.",
    ],
    4624: [
      "An account was successfully logged on.",
      "",
      ...subject,
      "Logon Information:",
      `\tLogon Type:\t\t${v("LogonType")}`,
      "",
      "New Logon:",
      `\tAccount Name:\t\t${v("TargetUserName")}`,
      `\tAccount Domain:\t\t${v("TargetDomainName")}`,
      "",
      ...network,
    ],
    4625: [
      "An account failed to log on.",
      "",
      ...subject,
      `Logon Type:\t\t\t${v("LogonType")}`,
      "",
      "Account For Which Logon Failed:",
      `\tAccount Name:\t\t${v("TargetUserName")}`,
      `\tAccount Domain:\t\t${v("TargetDomainName")}`,
      "",
      "Failure Information:",
      "\tFailure Reason:\t\tUnknown user name or bad password.",
      `\tStatus:\t\t\t${v("Status")}`,
      `\tSub Status:\t\t${v("SubStatus")}`,
      "",
      ...network,
    ],
  };
  return [
    at,
    "LogName=Security",
    "SourceName=Microsoft Windows security auditing.",
    `EventCode=${id}`,
    "EventType=0",
    "Type=Information",
    "ComputerName=win-dc-1.lab.local",
    `Message=${(messages[id] ?? ["Something else."]).join("\r\n")}`,
  ].join("\r\n");
}

/** A case of rules/tests in the shape that a log would give its event. */
function logged(e: Fields, n: number): string {
  const drive = (path: unknown): unknown =>
    typeof path === "string" ? path.replace(/^\\Device\\HarddiskVolume\d+\\/i, "C:\\") : path;
  if (e.EventID != null)
    return xml(SECURITY, Number(e.EventID), {
      TargetUserName: "someone",
      TargetDomainName: "OFFICE",
      Status: e.Status ?? "0x0",
      SubStatus: e.SubStatus ?? "0x0",
      LogonType: e.LogonType,
      AuthenticationPackageName: e.AuthenticationPackageName ?? "-",
      WorkstationName: e.WorkstationName ?? "-",
      IpAddress: e.IpAddress ?? "-",
    });
  if (e.DestinationIp != null)
    return xml(SYSMON, 3, {
      UtcTime: "2021-02-12 18:02:41.123",
      ProcessGuid: guid(n),
      Image: drive(e.Image) ?? "<unknown process>",
      Protocol: e.Protocol,
      Initiated: e.Initiated,
      SourceIp: e.SourceIp,
      SourcePort: e.SourcePort,
      DestinationIp: e.DestinationIp,
      DestinationPort: e.DestinationPort,
    });
  const line = e.CommandLine ?? `"${drive(e.Image)}"`;
  return start(String(drive(e.Image)), String(line), {
    n,
    parentImage: String(drive(e.ParentImage) ?? "-"),
  });
}

describe("triage_ac_024 (the exam's attacks, of public recordings)", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "cg-recordings-"));
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  /** A folder of recordings with its index, as it is downloaded. */
  function recordings(files: Record<string, string>, index: Record<string, string> = {}): string {
    for (const [path, text] of Object.entries(files)) {
      mkdirSync(dirname(join(dir, path)), { recursive: true });
      writeFileSync(join(dir, path), text);
    }
    const digest = (text: string) => createHash("sha256").update(text).digest("hex");
    const named = {
      ...Object.fromEntries(Object.entries(files).map(([p, t]) => [p, digest(t)])),
      ...index,
    };
    writeFileSync(
      join(dir, "index.json"),
      JSON.stringify({
        repo: "someone/recordings",
        commit: "a".repeat(40),
        licence: "Apache-2.0",
        files: Object.entries(named).map(([path, sha256]) => ({ path, bytes: 1, sha256 })),
      }),
    );
    return dir;
  }
  const RULE = "rule.offensive_discovery_tool_names";
  /** A program that its name alone makes one of that rule's, from the rule's own cases. */
  const tool = (): string => {
    const file = caseFiles().find((c) => c.rule === RULE);
    return String(
      file?.cases.find((c) => c.expected_match && /^[A-Z]:/.test(String(c.event?.Image)))?.event
        ?.Image,
    );
  };

  test("triage_ac_024: every matching case of rules/tests, in the shape of a log, is found for its rule, and a case that does not match is not", () => {
    let n = 0;
    const files: Record<string, string> = {};
    const wanted: string[] = [];
    for (const { rule, cases } of caseFiles()) {
      const matching = cases.filter((c) => c.event !== undefined && c.expected_match === true);
      if (matching.length === 0) continue;
      wanted.push(rule);
      files[`datasets/${rule}/log.log`] = matching
        .map((c) => logged(c.event as Fields, ++n))
        .join("\n");
    }
    expect(wanted).toHaveLength(65);
    const found = readAll(recordings(files));
    for (const rule of wanted) {
      const mine =
        found.candidates.get(rule)?.filter((c) => c.from?.file.includes(`/${rule}/`)) ?? [];
      const cases = caseFiles().find((c) => c.rule === rule)?.cases ?? [];
      const matching = cases.filter((c) => c.event !== undefined && c.expected_match === true);
      expect(mine.length, rule).toBe(matching.length);
    }
    const file = attacksOf(found);
    expect(file.part).toBe("exam");
    for (const form of [...file.attacks, ...file.beyond])
      expect(engine.raisedBy(form), form.rule).toContain(form.main);
    expect(file.beyond.every((f) => beyond.has(f.rule))).toBe(true);
    expect(file.attacks.some((f) => beyond.has(f.rule))).toBe(false);
  });

  test("triage_ac_024: a start and a logon that a collector tells in words are found as those of the XML are", () => {
    const files: Record<string, string> = {};
    const wanted: [string, number][] = [];
    const drive = (path: unknown): string =>
      String(path ?? "-").replace(/^\\Device\\HarddiskVolume\d+\\/i, "C:\\");
    for (const { rule, cases } of caseFiles()) {
      const events = cases
        .filter(
          (c) =>
            c.event !== undefined && c.expected_match === true && c.event.DestinationIp == null,
        )
        .map(({ event }) => event as Fields);
      if (events.length === 0) continue;
      wanted.push([rule, events.length]);
      files[`datasets/${rule}/security.log`] = events
        .map((e) =>
          e.EventID == null
            ? inWords(4688, {
                SubjectUserName: "someone",
                NewProcessName: drive(e.Image),
                ParentProcessName: drive(e.ParentImage),
                CommandLine: e.CommandLine ?? `"${drive(e.Image)}"`,
              })
            : inWords(Number(e.EventID), {
                TargetUserName: "someone",
                TargetDomainName: "OFFICE",
                ...e,
                WorkstationName: e.WorkstationName ?? "-",
                IpAddress: e.IpAddress ?? "-",
                AuthenticationPackageName: e.AuthenticationPackageName ?? "-",
              }),
        )
        .join("\r\n");
    }
    const found = readAll(recordings(files));
    expect(wanted.length).toBeGreaterThan(55);
    for (const [rule, n] of wanted)
      expect(
        found.candidates.get(rule)?.filter((c) => c.from?.file.includes(`/${rule}/`)).length,
        rule,
      ).toBe(n);
    expect(found.counts.notUnderstood).toBe(0);
  });

  test("triage_ac_024: what is told in words is read by its form: its log, its first line, each label once, and a command over several lines as one", () => {
    const start = {
      NewProcessName: tool(),
      ParentProcessName: "C:\\Windows\\explorer.exe",
      SubjectUserName: "someone",
    };
    const good = inWords(4688, { ...start, CommandLine: "tool a" });
    const told = parseRecord(good);
    expect(told).toMatchObject({ provider: SECURITY, id: 4688, written: "2021-02-12T18:02:41Z" });
    const line = (text: string) => {
      const record = parseRecord(text);
      return typeof record === "string" ? record : record.data.get("CommandLine");
    };
    expect(line(good)).toBe("tool a");
    // Whatever its lines look like, they are the command's.
    const lines = "tool a\r\nProcess Information:\r\n\tNew Process Name:\tb\r\n\r\nc";
    expect(line(inWords(4688, { ...start, CommandLine: lines }))).toBe(lines.replaceAll("\r", ""));
    for (const [hour, is] of [
      ["12:00:00 AM", "00"],
      ["12:00:00 PM", "12"],
      ["11:59:59 PM", "23"],
    ] as const)
      expect(
        parseRecord(inWords(4688, { ...start, CommandLine: "a" }, `02/12/2021 ${hour}`)),
      ).toMatchObject({
        written: expect.stringContaining(`T${is}:`),
      });
    for (const [text, is] of [
      [good.replace("LogName=Security", "LogName=System"), "other"],
      [good.replace("SourceName=Microsoft Windows", "SourceName=Some"), "other"],
      [good.replace("EventCode=4688", "EventCode=4689"), "other"],
      [good.replace("EventCode=4688", "EventCode=constructor"), "other"],
      [good.replace("A new process", "Another process"), "not understood"],
      [
        good.replace("\tCreator Process Name", "\tNew Process Name:\tx\r\n\tCreator Process Name"),
        "not understood",
      ],
      [`x${good}`, "other"],
    ] as const)
      expect(parseRecord(text)).toBe(is);

    // Both forms in one file, each in its place, and a file of another product.
    const found = readAll(
      recordings({
        "datasets/both.log": `${xml(SYSMON, 1, { Image: tool(), CommandLine: "one" })}\r\n${good}\r\n${xml(SYSMON, 1, { Image: tool(), CommandLine: "three" })}\r\n${inWords(4634, {})}`,
        "datasets/cloud/trail.json": '{"eventName":"x"}\n',
      }),
      { "datasets/cloud/trail.json": "another product's" },
    );
    expect(found.counts).toMatchObject({
      files: { read: 1, "another product's": 1, missing: 0 },
      inWords: 1,
      taken: 3,
      notUnderstood: 0,
    });
    expect(found.candidates.get(RULE)?.map((c) => c.from?.place)).toEqual([1, 2, 3]);
  });

  test("triage_ac_024: a parent that the recording has goes as a start before the event, one that it has not as its image, and what is another program's name or time is not it", () => {
    const shell = "C:\\Windows\\System32\\cmd.exe";
    const parent = start(shell, "cmd.exe", { n: 7, time: "2021-02-12 18:00:00.000" });
    const child = (more: object) =>
      start(tool(), "a", { n: 8, parent: 7, parentImage: shell, ...more });
    const only = (text: string): Form => {
      const found = readAll(recordings({ "datasets/a.log": text }));
      return attacksOf(found).attacks.find((f) => f.rule === RULE) as Form;
    };
    const both = only(`${parent}\n${child({})}`);
    expect(both.main).toBe(1);
    expect(both.events[0]).toMatchObject({
      image: shell,
      line: "cmd.exe",
      parent: "C:\\Windows\\explorer.exe",
    });
    expect(both.events[1]).toMatchObject({ parent: 0, user: "person" });
    expect(both.from).toEqual({ file: "datasets/a.log", place: 2 });
    // Written after its child, as a log may do, and started before it.
    expect(only(`${child({})}\n${parent}`).main).toBe(1);
    for (const text of [
      child({}),
      `${parent}\n${child({ time: "2021-02-12 17:00:00.000" })}`,
      `${parent}\n${child({ parentImage: "C:\\Windows\\System32\\svchost.exe" })}`,
      `${parent}\n${child({ parent: 0 })}`,
    ]) {
      const alone = only(text);
      expect(alone.main).toBe(0);
      expect(alone.events[0]).toMatchObject({ parent: expect.stringMatching(/\.exe$/) });
    }
    expect(only(child({ parentImage: "-" })).events[0]).toMatchObject({ parent: null });
    expect(only(child({ user: "NT AUTHORITY\\SYSTEM" })).events[0]).toMatchObject({
      user: "system",
    });
  });

  test("triage_ac_024: up to three different acts: first those that do not tell, then of recordings not used yet, and then by the event's digest", () => {
    const image = tool();
    const event = (line: string) => start(image, line);
    const digest = (text: string) => createHash("sha256").update(text).digest("hex");
    const plain = ["a", "b", "c", "d"].map((x) => event(`tool ${x}`));
    const told = [event("tool atomic"), event("tool T1087.002")];
    const linesOf = (files: Record<string, string>): string[] =>
      attacksOf(readAll(recordings(files)))
        .attacks.filter((f) => f.rule === RULE)
        .map((f) => (f.events[f.main] as { line: string }).line);
    const lineOf = (text: string): string => /CommandLine'>([^<]*)</.exec(text)?.[1] ?? "";
    const byDigest = [...plain].sort((a, b) => (digest(a) < digest(b) ? -1 : 1)).map(lineOf);

    // Of one recording: by the digest, whatever their order in it, and none that tells while others are left.
    expect(linesOf({ "datasets/a.log": [...told, ...plain].join("\n") })).toEqual(
      byDigest.slice(0, 3),
    );
    expect(linesOf({ "datasets/a.log": [...plain].reverse().join("\n") })).toEqual(
      byDigest.slice(0, 3),
    );
    // Of three: one of each before a second of any.
    const [w, x, y, z] = plain as [string, string, string, string];
    const spread = linesOf({
      "datasets/a.log": `${w}\n${x}`,
      "datasets/b.log": y,
      "datasets/c.log": z,
    });
    expect(spread).toEqual(expect.arrayContaining([lineOf(y), lineOf(z)]));
    // The same act three times is one, and those that tell come when no other is left.
    const [first, second] = told as [string, string];
    const few = linesOf({ "datasets/a.log": [w, w, `${w} `, first, second].join("\n") });
    expect(few).toHaveLength(3);
    expect(few[0]).toBe(lineOf(w));
  });

  test("triage_ac_024: what is not whole, not of the form, too long or of no event is counted and passed over, and a file that the input says is missing is not looked for", () => {
    const good = start(tool(), "good");
    const files = {
      "datasets/a.log": [
        good,
        "Feb 12 18:02:41 a collector's words",
        good.replace("</EventData>", ""),
        `Feb 12 18:02:41 host ${good}`,
        good.replace("good", "on two\nlines"),
        "x".repeat(10),
        start(tool(), "y".repeat(MOST_CHARACTERS)),
        xml("Words of a recording", 1, { Image: "/usr/bin/id", CommandLine: "id" }),
        xml(SYSMON, 7, { Image: tool() }),
        xml(SYSMON, 3, { Image: tool(), Protocol: "udp", DestinationPort: 53 }),
        xml(SECURITY, 4688, { NewProcessName: tool(), CommandLine: "", SubjectUserName: "x" }, '"'),
        xml(
          SECURITY,
          4688,
          { NewProcessName: tool(), CommandLine: "b", SubjectUserName: "PC$" },
          '"',
        ),
      ].join("\r\n"),
      "datasets/gone.log": good,
    };
    const found = readAll(recordings(files), { "datasets/gone.log": "missing" });
    expect(found.counts).toEqual({
      files: { read: 1, "another product's": 0, missing: 1 },
      inWords: 0,
      kinds: {
        [`${SYSMON} 1`]: 3,
        "Words of a recording 1": 1,
        [`${SYSMON} 7`]: 1,
        [`${SYSMON} 3`]: 1,
        [`${SECURITY} 4688`]: 2,
      },
      notUnderstood: 1,
      tooLong: 1,
      otherLines: 2,
      notTcp: 1,
      lacking: 1,
      taken: 4,
    });
    const file = attacksOf(found);
    const mine = file.attacks.filter((f) => f.rule === RULE);
    expect(mine).toHaveLength(3);
    expect(
      mine.some((f) => f.events.some((e) => e.class === "process" && e.user === "system")),
    ).toBe(true);

    // What is said of it holds counts and names of rules and files, and nothing of an event.
    const said = summary(found, file, beyond).join("\n");
    expect(said).toContain(`- ${RULE}: 4 candidates (0 tell), 3 different acts, 3 taken`);
    expect(said).toContain("recordings read: 1. Of other products, passed over: 0. Not there: 1");
    expect(said).toContain("- others: 2, of 2 kinds");
    expect(said).not.toContain("Words of");
    expect(said).toContain("rules of the simulator with none, 53:");
    const name = tool().slice(tool().lastIndexOf("\\") + 1);
    for (const word of [name, "good", "someone", "win-dc-1", "explorer.exe"])
      expect(said).not.toContain(word);
  });

  test("triage_ac_024: a folder with another commit, a file more, less or changed, or one that holds other than the input says is refused, and says which file and nothing of it", () => {
    const files = { "datasets/a.log": start(tool(), "good"), "datasets/b.json": "{}" };
    const good = inputOf(recordings(files), { "datasets/b.json": "another product's" });
    const read = (input: Input) => () => fromRecordings(dir, engine, input);
    expect(read(good)().counts.files).toEqual({ read: 1, "another product's": 1, missing: 0 });
    const [a, b] = good.files as [Input["files"][number], Input["files"][number]];
    const same = (more: object) => ({ ...good, files: [a, { ...b, ...more }] as Input["files"] });
    for (const [input, says] of [
      [{ ...good, commit: "b".repeat(40) }, /of another commit$/],
      [{ ...good, files: [a] }, /0 of them are not named, and 1 others are$/],
      [
        { ...good, files: [...good.files, { ...a, path: "datasets/c.log" }] },
        /1 of them are not named, and 0 others are$/,
      ],
      [same({ sha256: "0".repeat(64) }), /1 of them are not named, and 1 others are$/],
      [same({ outcome: "read" }), /does not hold what the input says: datasets\/b\.json$/],
      [
        { ...good, files: [{ ...a, outcome: "another product's" }, b] },
        /does not hold what the input says: datasets\/a\.log$/,
      ],
    ] as [Input, RegExp][])
      expect(read(input)).toThrow(says);
    writeFileSync(join(dir, "datasets/a.log"), "changed");
    expect(read(good)).toThrow(/a recording is another: datasets\/a\.log$/);
    rmSync(join(dir, "datasets/a.log"));
    expect(read(good)).toThrow(/a recording is not there: datasets\/a\.log$/);
  });

  test("triage_ac_024: an event is in one form of the file, of the rule whose turn comes first, and one that a case of rules/tests says is in none, however it is written and whoever its parent and its user are", () => {
    const image = tool();
    const file = (texts: string[]): Attacks =>
      examAttacks(
        readAll(recordings({ "datasets/a.log": texts.join("\n") })),
        beyond,
        engine,
        asSent,
      ).file;
    const rule = (texts: string[]) => file(texts).attacks.filter((f) => f.rule === RULE);
    // A case with no line has its program's path between quotes, and so has a program that is opened by hand.
    expect(rule([start(image, `"${image}"`)])).toHaveLength(0);
    expect(
      rule([start(image.toUpperCase(), `  '${image}'  `, { user: "NT AUTHORITY\\SYSTEM" })]),
    ).toEqual([]);
    expect(rule([start(image, `"${image}" -other`)])).toHaveLength(1);
    // The same with another parent, with other quotes, blanks and case, and of the 32-bit folder.
    const twice = [
      start(image, "tool one two"),
      start(image, 'TOOL  "One" two', { parentImage: "C:\\Windows\\System32\\services.exe" }),
      start(image, "tool one three"),
    ];
    expect(rule(twice)).toHaveLength(2);
    // Its own name is written in many ways: whole, alone, and of the folder of the 32-bit programs.
    const name = image.slice(image.lastIndexOf("\\") + 1);
    const inSystem = (folder: string) => `C:\\Windows\\${folder}\\${name}`;
    const ways = [
      start(image, `"${image}" one two`),
      start(image, `${name} one  two`),
      start(image, `${name.replace(/\.exe$/i, "").toUpperCase()} one two`),
    ];
    expect(rule(ways)).toHaveLength(1);
    expect(
      rule([
        start(inSystem("System32"), `${name} one`),
        start(inSystem("SysWOW64"), `${name} one`),
        start(inSystem("Temp"), `${name} one`),
      ]),
    ).toHaveLength(2);

    // Of two rules that see one event, the first by name has it, and the other takes its next.
    const seen = caseFiles().flatMap(({ cases }) =>
      cases.flatMap(({ event }) => {
        if (event?.Image == null || event.CommandLine == null) return [];
        const drive = String(event.Image).replace(/^\\Device\\HarddiskVolume\d+\\/i, "C:\\");
        const parentImage = String(event.ParentImage ?? "C:\\Windows\\explorer.exe").replace(
          /^\\Device\\HarddiskVolume\d+\\/i,
          "C:\\",
        );
        const text = start(drive, `${event.CommandLine} zq`, { parentImage });
        return [text];
      }),
    );
    const all = file(seen);
    const says = [...all.attacks, ...all.beyond].map((f) => saysOf(f, engine));
    expect(says.length).toBeGreaterThan(60);
    expect(new Set(says).size).toBe(says.length);
    const found = readAll(recordings({ "datasets/a.log": seen.join("\n") }));
    const several = [...found.candidates.values()].flat();
    expect(new Set(several).size).toBeLessThan(several.length);
  });

  test("triage_ac_024: two lines that the model is asked with one text are one attack, and a start whose text is a case's is none", () => {
    const image = tool();
    const file = (texts: string[]): Form[] =>
      examAttacks(
        readAll(recordings({ "datasets/a.log": texts.join("\n") })),
        beyond,
        engine,
        asSent,
      ).file.attacks.filter((f) => f.rule === RULE);
    // The filter says of a word that it does not know what it is made of, and not which it is.
    const lines = ["zorbel", "quamti", "zorbel quamti drelk"].map((x) =>
      start(image, `"${image}" ${x}`),
    );
    const both = file(lines);
    expect(both).toHaveLength(2);
    expect(new Set(both.map((f) => askedOf(f))).size).toBe(2);
    const [first, second] = lines.slice(0, 2).map((x) => {
      const [form] = file([x]);
      return form as Form;
    }) as [Form, Form];
    expect(askedOf(first)).toBe(askedOf(second));
    expect(saysOf(first, engine)).not.toBe(saysOf(second, engine));
    // What is not sent is known by what it says alone.
    const cut = { ...first, events: [{ ...first.events[0], line: "a".repeat(1024) }] } as Form;
    expect(knownBy(cut, engine)).toEqual([saysOf(cut, engine)]);
    // A logon has no line, and of whom it is and from where the filter says one thing for all.
    const logon = "rule.new_credentials_logon";
    const texts = (caseFiles().find((c) => c.rule === logon)?.cases ?? []).flatMap(
      ({ event, expected_match }) =>
        // Windows writes no status of a logon that went well.
        event && expected_match ? [logged({ ...event, Status: "-", SubStatus: "-" }, 1)] : [],
    );
    expect(texts.length).toBeGreaterThan(0);
    const found = readAll(recordings({ "datasets/a.log": texts.join("\n") }));
    expect(found.candidates.get(logon)?.length).toBeGreaterThan(0);
    const { attacks } = examAttacks(found, beyond, engine, asSent).file;
    expect(attacks.filter((f) => f.rule === logon)).toEqual([]);
  });

  test("triage_ac_024: a parent whose text is asked for another attack, for a case or for another parent is given as the image of what it started, and any other as a start", () => {
    const [shell, other] = ["C:\\Windows\\System32\\cmd.exe", "C:\\Windows\\System32\\net.exe"];
    const program = (image: string, line: string, parent: number | string) =>
      ({ class: "process", image, parent, line, user: "person" }) as const;
    const form = (n: number, parent: string, line: string): Form => ({
      rule: RULE,
      form: n,
      what: "a",
      when: "night",
      events: [program(shell, parent, "C:\\Windows\\explorer.exe"), program(other, line, 0)],
      main: 1,
    });
    const alone: Form = {
      ...form(1, "", "a"),
      events: [program(shell, "cmd /c dir", "C:\\Windows\\explorer.exe")],
      main: 0,
    };
    const forms = [
      alone,
      form(2, "cmd /c dir", "net view"),
      form(3, "cmd /c whoami", "net share"),
      form(1, "cmd /c whoami", "net use"),
      form(2, "cmd /c hostname", "net time"),
    ];
    const known = new Set([askedOf(form(1, "cmd /c hostname", "x"), 0) as string]);
    const { forms: apart, shared } = withoutShared(forms, known);
    expect(shared).toBe(3);
    expect(apart.map((f) => f.main)).toEqual([0, 0, 1, 0, 0]);
    expect(apart.map((f) => f.events.length)).toEqual([1, 1, 2, 1, 1]);
    // What is asked of the attack itself is the same: the reader finds the same parent.
    expect(apart.map((f) => askedOf(f))).toEqual(forms.map((f) => askedOf(f)));
    expect(apart[1]?.events[0]).toMatchObject({ parent: shell });
    const net: Form = {
      ...alone,
      events: [
        program(shell, "cmd /c dir", "C:\\Windows\\explorer.exe"),
        {
          class: "network",
          process: 0,
          direction: "outbound",
          src_ip: "10.0.0.1",
          src_port: 50_000,
          dst_ip: "10.0.0.2",
          dst_port: 445,
        },
      ],
      main: 1,
    };
    expect(withoutShared([alone, net], new Set()).forms[1]?.events).toEqual([
      expect.objectContaining({ class: "network", process: shell }),
    ]);
  });

  test("triage_ac_024: a start of the Security log by one of Windows' own service accounts is a service's", () => {
    const users = ["LOCAL SERVICE", "NETWORK SERVICE", "SYSTEM", "someone"].map((name, i) =>
      xml(SECURITY, 4688, {
        NewProcessName: tool(),
        CommandLine: `tool ${i}`,
        SubjectUserName: name,
        SubjectDomainName: "NT AUTHORITY",
      }),
    );
    const found = readAll(recordings({ "datasets/a.log": users.join("\n") }));
    expect(
      found.candidates
        .get(RULE)
        ?.map(({ events: [e] }) => (e?.class === "process" ? e.user : null)),
    ).toEqual(["service", "service", "system", "person"]);
  });

  test("triage_ac_024: a file is opened under the folder alone, whatever the index says", () => {
    for (const path of [
      "../a.log",
      "datasets/../../a.log",
      "/etc/a.log",
      "C:/a.log",
      "datasets//a.log",
      "a.txt",
    ])
      expect(() => readAll(recordings({}, { [path]: "0".repeat(64) })), path).toThrow();
  });

  test("triage_ac_024: an event's XML is read by its one form: no entity but XML's own, no type, no comment, no name twice", () => {
    const good = xml(SYSMON, 1, { Image: "a & b", CommandLine: "<\"x\" y='z'>\r\n" });
    expect(parseEvent(good)).toMatchObject({
      provider: SYSMON,
      id: 1,
      written: "2021-02-12T18:02:41.000000000Z",
    });
    expect(Object.fromEntries(parseEvent(good)?.data ?? [])).toEqual({
      Image: "a & b",
      CommandLine: "<\"x\" y='z'>\r\n",
    });
    // Once: what an entity gives is not read again.
    expect(parseEvent(good.replace("a &amp; b", "&amp;lt;&#x41;&#66;"))?.data.get("Image")).toBe(
      "&lt;AB",
    );
    const change = (from: string, to: string) => good.replace(from, to);
    for (const bad of [
      `<!DOCTYPE Event [<!ENTITY e SYSTEM "file:///c:/x">]>${good}`,
      change("a &amp; b", "&e;"),
      change("a &amp; b", "a & b"),
      change("a &amp; b", "&#1114112;"),
      change("a &amp; b", "&#xD800;"),
      change("<EventData>", "<EventData><!-- x -->"),
      change("<EventData>", "<EventData><Data Name='Image'>x</Data>"),
      change("<EventData>", "<EventData><Data>x</Data>"),
      change("<EventData>", "<EventData><Other Name='x'>x</Other>"),
      change("a &amp; b", "<![CDATA[x]]>"),
      change("<EventID>1</EventID>", "<EventID>one</EventID>"),
      change("<EventID>1</EventID>", ""),
      change("</System>", ""),
      `${good}x`,
      `<?xml version="1.0"?>${good}`,
      JSON.stringify({ _raw: good }),
      "",
    ])
      expect(parseEvent(bad), bad.slice(0, 40)).toBeNull();
    let other = 0;
    const pieces = [
      ...eventsIn(`${good}${good}\n\nx\n<Event>\n${good}`, () => {
        other += 1;
      }),
    ];
    expect(pieces.map((p) => ("xml" in p ? parseEvent(p.xml) !== null : null))).toEqual([
      true,
      true,
      false,
      true,
    ]);
    expect(other).toBe(1);
  });
});
