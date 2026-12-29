import { BlockList, isIPv6 } from "node:net";
import { expect, test } from "vitest";
import type { AiEvent } from "../../src/filter/index.js";
import { ROOTS, dropped, folded, processOf, range, text } from "./line-words.js";
import { readList } from "./list.js";
import { type Condition, type Raw, type Rule, conditions, readRules, readsLine } from "./rules.js";
import { NotSentHere, field, textOf, told } from "./support.js";

// SPEC-038, aifilter_ac_008: each matching example of the rules' own tests keeps, in its filtered text, the
// value the rule reads. A value is asked for both ways: said when the example has it, and not when it has not.
// SPEC-040 (Effect on other documents): that holds for the image and the parent of every rule. Of the rules
// that read the command line, the test holds each word that the filter drops, with its reason: the evaluation
// of the triage reads the table, since what the filter drops the model does not see.

/** The rules that count several events, which one event cannot show. */
const COUNT_SEVERAL = [
  "failed_logon_burst_from_source",
  "internal_host_sweep",
  "logon_success_after_failures",
  "password_spray_from_source",
];

/** What an example loses on purpose: the words of its rule that its filtered text does not say, and why. */
interface Loss {
  example: string;
  values: string[];
  why: string;
}
const QUOTED =
  "A quote inside a word parts it, and the filter knows neither half. The quote itself stays in the text.";
const RENAMED =
  "The tool has another name, so nothing says whose word this is, and an ordinary word passes after its own tool alone.";
const NOT_ASCII =
  "The group's name has a letter outside ASCII, which no word of the list can have (SPEC-038 F1).";
/**
 * The rules over the command line (SPEC-040 §Data contracts §4) of which some matching example loses, in its
 * filtered text, a word that the rule finds in its line. Exact, example by example and word by word: a word
 * that is lost and is not here fails the test, and so does one that is here and is lost no more.
 */
const DROP_A_WORD: Readonly<Record<string, readonly Loss[]>> = {
  account_added_to_administrators: [
    {
      example: "tricks: two blanks, a caret, quotes inside the words and a quoted slash -> match",
      values: ["localgroup administrators "],
      why: QUOTED,
    },
    {
      example: "the group in French, the switch before it -> match",
      values: ["-add administrateurs "],
      why: "After a switch of net's a password can stand, so its own words pass only right after one another.",
    },
    {
      example: "net group, Domain Admins in Portuguese -> match",
      values: ["admins. do domínio", "group admins. do domínio "],
      why: NOT_ASCII,
    },
    {
      example: "net group, Domain Admins in German -> match",
      values: ["domänen-admins", "group domänen-admins "],
      why: NOT_ASCII,
    },
    {
      example: "Add-LocalGroupMember by the group's SID -> match",
      values: ["s-1-5-32-544"],
      why: "No SID leaves. The placeholder says which group it is: <sid-1 administrators>.",
    },
    {
      example: "ADSI's WinNT provider -> match",
      values: ["administrators,group"],
      why: "The group stands in the path of an address, which reads <path>. That it is a group stays.",
    },
  ],
  account_created_from_command_line: [
    {
      example: "tricks: two blanks, quotes and a caret inside the words, a quoted slash -> match",
      values: [" -add ", "net user "],
      why: QUOTED,
    },
    { example: "a renamed net1 -> match", values: [".exe user "], why: RENAMED },
  ],
  admin_share_used: [
    {
      example: "tricks: two blanks, a caret and quotes inside the share, a slash -> match",
      values: ["\\admin$\\"],
      why: QUOTED,
    },
  ],
  antivirus_exclusion_added: [
    {
      example: "written with blanks, a backtick, quotes and a long dash -> match",
      values: [" -exclusion", "exclusion", "exclusionpath"],
      why: QUOTED,
    },
  ],
  antivirus_turned_off: [
    {
      example: "written with blanks, a backtick, quotes and a long dash -> match",
      values: ["disablerealtimemonitoring", "disablerealtimemonitoring $true"],
      why: QUOTED,
    },
  ],
  autostart_registry_value_set: [
    {
      example: "tricks: two blanks, a caret, quotes inside the key and slashes -> match",
      values: ["currentversion", "currentversion\\run"],
      why: QUOTED,
    },
    {
      example: "a renamed reg writes Winlogon's Userinit -> match",
      values: [" add "],
      why: RENAMED,
    },
  ],
  credential_memory_dump_command: [
    {
      example: "the same tool, its dump made valid -> match",
      values: [" --valid "],
      why: "A verdict's word, left out on purpose (sources/left-out.json). The --write beside it stays.",
    },
  ],
  credential_store_copied: [
    { example: "a renamed copy of reg -> match", values: [" export "], why: RENAMED },
  ],
  data_sent_from_command_line: [
    {
      example: "curl uploads a file in a form -> match",
      values: [" -f file=@"],
      why: "The form's field is named file, a word of a sentence. The sign and the path after it stay.",
    },
    {
      example: "a renamed rclone, by its own switches -> match",
      values: [" copy "],
      why: RENAMED,
    },
  ],
  event_logs_cleared_or_disabled: [
    {
      example: "a renamed copy of wevtutil -> match",
      values: [" cl ", " cl system "],
      why: RENAMED,
    },
  ],
  pasted_command_from_explorer: [
    {
      example: "rundll32.exe is given a DLL behind a web address -> match",
      values: ["@ssl\\"],
      why: "The filter writes @SSL as @<name>. DavWWWRoot, which says the same, stays.",
    },
  ],
  powershell_hidden_window: [
    {
      example: "PowerShell under another name, the switch in full -> match",
      values: ["-windowstyle h"],
      why: RENAMED,
    },
  ],
  recovery_deleted_or_disabled: [
    {
      example: "a renamed copy of vssadmin -> match",
      values: [" delete ", "delete shadows"],
      why: RENAMED,
    },
  ],
  scheduled_task_runs_script: [
    {
      example:
        "tricks: two blanks, a caret and quotes inside the words, dashes and slashes -> match",
      values: [" -tr "],
      why: QUOTED,
    },
  ],
  tunnel_opened_from_command_line: [
    {
      example:
        "tricks: netsh in short words, two blanks, a tab, quotes and a caret inside them -> match",
      values: [" a v4to"],
      why: QUOTED,
    },
    { example: "a renamed chisel client -> match", values: [" client ", " r:4"], why: RENAMED },
    { example: "a renamed chisel server -> match", values: [" server "], why: RENAMED },
    {
      example: "a renamed cloudflared -> match",
      values: [" tunnel ", " tunnel run "],
      why: RENAMED,
    },
    {
      example: "a renamed ligolo-ng agent -> match",
      values: [" -ignore-cert "],
      why: "It holds a verdict's word, and is left out on purpose (sources/left-out.json). -connect stays.",
    },
  ],
};

const number = (v: unknown): number | null => (typeof v === "number" ? v : null);
const EVENT: Record<string, (e: Raw) => AiEvent> = {
  process_creation: processOf,
  network_connection: (e) => ({
    class_uid: 4001,
    activity_id: 1,
    image_file_name: text(e.Image),
    net_direction: e.Initiated === "true" ? "outbound" : "inbound",
    net_protocol: text(e.Protocol) ?? "tcp",
    src_ip: text(e.SourceIp),
    src_port: number(e.SourcePort),
    dst_ip: text(e.DestinationIp),
    dst_port: number(e.DestinationPort),
  }),
  authentication: (e) => ({
    class_uid: 3002,
    activity_id: 1,
    status_id: e.EventID === 4624 ? 1 : 2,
    logon_type_id: number(e.LogonType),
    status_code: text(e.Status),
    status_detail: text(e.SubStatus),
    src_ip: text(e.IpAddress),
    src_hostname: text(e.WorkstationName),
    auth_protocol: text(e.AuthenticationPackageName),
    user_name: text(e.TargetUserName),
  }),
};

/** A filtered path as a reader understands it: each placeholder is some name, and no name of a rule's. */
const reread = (path: string, flags: string): string =>
  path
    .replace(/%([A-Z]+)%/g, (_, r: string) => ROOTS[r] ?? "?")
    .replace(/<[^<>]+>/g, "zzz")
    .toLowerCase() + (flags.includes("hidden_characters") ? String.fromCodePoint(0x202e) : "");

const FIELD_OF: Record<string, string> = {
  Image: "image",
  ParentImage: "parent_image",
  SourceIp: "source",
  DestinationIp: "destination",
  IpAddress: "source",
  SourcePort: "source_port",
  DestinationPort: "destination_port",
  Status: "status",
  SubStatus: "sub_status",
  LogonType: "logon_type",
  EventID: "outcome",
  Initiated: "direction",
};

const holds = (modifier: string, whole: string, part: string): boolean => {
  const [a, b] = [whole.toLowerCase(), part.toLowerCase()];
  if (modifier === "endswith") return a.endsWith(b);
  if (modifier === "startswith") return a.startsWith(b);
  return modifier === "contains" ? a.includes(b) : a === b;
};
const inRange = (address: string, range: string): boolean => {
  const [net = "", bits = "0"] = range.split("/");
  const type = isIPv6(net) ? "ipv6" : "ipv4";
  const list = new BlockList();
  list.addSubnet(net, Number(bits), type);
  return isIPv6(address) === isIPv6(net) && list.check(address, type);
};

/** The values of a condition that the text does not tell apart from their absence. */
function lost(c: Condition, raw: Raw, said: string): string[] {
  const now = field(said, FIELD_OF[c.field] ?? "?");
  const was = raw[c.field] ?? null;
  const name = `${c.field}|${c.modifier}`;
  if (c.modifier === "exists")
    return (was !== null) === (now !== "" && now !== "unknown") ? [] : [name];
  if (c.modifier === "cidr") {
    if (typeof was !== "string") return now === "" ? [] : [name];
    const kind = /^<address-\d+ ([a-z-]+)>$/.exec(now)?.[1];
    // A list of ranges is a rule's way to say "not public", or "private".
    const inside = c.values.some((v) => inRange(was, v));
    return kind !== undefined && inside === (kind !== "public") ? [] : [name];
  }
  const value = (v: string): [boolean, boolean] => {
    if (/Image$/.test(c.field)) {
      const path = now === "unknown" ? "" : reread(now, field(said, "flags"));
      return [typeof was === "string" && holds(c.modifier, was, v), holds(c.modifier, path, v)];
    }
    const before = String(was).toLowerCase() === v.toLowerCase();
    if (c.field === "LogonType") return [before, now.startsWith(`${v} `)];
    if (c.field === "EventID") return [before, now === (v === "4624" ? "success" : "failure")];
    if (c.field === "Initiated") return [before, now === (v === "true" ? "outbound" : "inbound")];
    return [before, now === v];
  };
  const gone = c.values.filter((v) => {
    const [before, after] = value(v);
    return before !== after;
  });
  // A port the rule does not name is said by its number, or as an unusual one.
  if (/Port$/.test(c.field) && was !== null && !c.values.includes(String(was)))
    if (now !== String(was) && now !== "unlisted" && !(Number(was) >= 49_152 && now === "dynamic"))
      gone.push("a port of its own");
  return gone.map((v) => `${name} ${v}`);
}

const judged = (rule: Rule): string[] =>
  rule.examples.flatMap((e) => {
    const make = EVENT[rule.category];
    if (make === undefined) return [`${rule.name}: a category the test does not know`];
    try {
      const said = textOf(make(e.event));
      return rule.conditions
        .filter((c) => c.field !== "CommandLine")
        .flatMap((c) => lost(c, e.event, said))
        .map((what) => `${rule.name}, ${e.name}: ${what}`);
    } catch (error) {
      return [`${rule.name}, ${e.name}: ${told(error)}`];
    }
  });

test("aifilter_ac_008 (the rules' signs): each matching example keeps what its rule reads", () => {
  const rules = readRules();
  expect(rules.filter((r) => r.counts).map((r) => r.name)).toEqual(COUNT_SEVERAL);
  const single = rules.filter((r) => !COUNT_SEVERAL.includes(r.name));
  expect(single.flatMap(judged)).toEqual([]);
  // Every rule has its examples, and the test read them.
  expect(single.filter((r) => r.examples.length < 2).map((r) => r.name)).toEqual([]);
  expect(single.length).toBeGreaterThanOrEqual(42);
  expect(single.reduce((n, r) => n + r.examples.length, 0)).toBeGreaterThanOrEqual(120);
});

test("aifilter_ac_008 (the rules' signs): each matching example of a rule over the command line keeps its words, but for those the table gives a reason for", () => {
  const overLine = readRules().filter(readsLine);
  // Each of their examples has a line, and the rule finds in it a word of its own.
  const unread = overLine.flatMap((r) =>
    r.examples
      .filter((e) => {
        const line = folded(text(e.event.CommandLine) ?? "");
        const values = r.conditions
          .filter((c) => c.field === "CommandLine")
          .flatMap((c) => c.values);
        return !values.some((v) => line.includes(v.toLowerCase()));
      })
      .map((e) => `${r.name}, ${e.name}`),
  );
  expect(unread).toEqual([]);
  expect(overLine.length).toBeGreaterThanOrEqual(23);

  // The names of the examples and how many words, and never the words.
  const wanted = (rule: string, example: string): string[] =>
    (DROP_A_WORD[rule] ?? []).filter((x) => x.example === example).flatMap((x) => x.values);
  const wrongly = overLine.flatMap((r) =>
    r.examples.flatMap((e) => {
      const lost = dropped(r, e.event);
      const known = wanted(r.name, e.name);
      const more = lost.filter((v) => !known.includes(v)).length;
      const less = known.filter((v) => !lost.includes(v)).length;
      return [
        ...(more > 0 ? [`${r.name}, ${e.name}: ${more} lost`] : []),
        ...(less > 0 ? [`${r.name}, ${e.name}: ${less} in the table and not lost`] : []),
      ];
    }),
  );
  const losses = Object.entries(DROP_A_WORD).flatMap(([rule, of]) =>
    of.map((x) => ({ rule, ...x })),
  );
  console.log(
    `aifilter_ac_008: ${overLine.length} rules over the command line; ${Object.keys(DROP_A_WORD).length} lose a word on purpose, in ${losses.length} examples`,
  );
  expect(wrongly).toEqual([]);
  // Nothing in the table that no example is, and a reason for each.
  const names = new Set(overLine.flatMap((r) => r.examples.map((e) => `${r.name}, ${e.name}`)));
  expect(losses.map((x) => `${x.rule}, ${x.example}`).filter((x) => !names.has(x))).toEqual([]);
  expect(losses.filter((x) => x.values.length === 0 || x.why.length < 30)).toEqual([]);
});

/** A rule of the test's own, over the line, with the values of each of its conditions. */
const ofTheTest = (...rows: string[][]): Rule => ({
  name: "a_rule_of_the_test",
  category: "process_creation",
  counts: false,
  conditions: rows.map((values) => ({ field: "CommandLine", modifier: "contains", values })),
  examples: [],
});
const typed = (line: string): Raw => ({
  Image: "C:\\Windows\\System32\\net.exe",
  ParentImage: null,
  CommandLine: line,
});

test("aifilter_ac_008 (the rules' signs): a word of a line that the filter drops is seen, and one it keeps is not", () => {
  const read = conditions(
    [
      "",
      "detection:",
      "  line:",
      "    CommandLine|contains|all:",
      "      - ' -add '",
      "      - 'net'",
      "  condition: line",
    ].join("\n"),
  );
  expect(read.map((c) => [c.field, c.modifier])).toEqual([["CommandLine", "contains|all"]]);
  const raw = typed(`net  "user" qzperson /ADD`);
  expect(dropped(ofTheTest([" -add "]), raw)).toEqual([]);
  expect(dropped(ofTheTest([" user "]), raw)).toEqual([]);
  // A name of a person does not leave.
  expect(dropped(ofTheTest(["qzperson"]), raw)).toEqual(["qzperson"]);
  // A word that the line itself lacks is not one the filter dropped.
  expect(dropped(ofTheTest(["localgroup"]), raw)).toEqual([]);
});

test("aifilter_ac_008 (the rules' signs): what a placeholder tells is read, and no more than that", () => {
  const digits = range("1", "9");
  const letters = range("a", "z");
  const after = (head: string, row: string[]): string[] => row.map((x) => head + x);
  const ends = after("", [...letters, ...digits]).map((x) => `${x}.exe`);
  const cases: [name: string, line: string, row: string[], lost: string[]][] = [
    ["a root of Windows' paths", "net C:\\Users\\Public\\qz.txt", ["\\users\\"], []],
    [
      "a root that is another folder",
      "net C:\\ProgramData\\qz\\Users.qz",
      ["\\users.qz"],
      ["\\users.qz"],
    ],
    ["a path with slashes", "net C:/Windows/System32/qz", ["windows/system32"], []],
    ["an address, whose slashes are its own", "net https://qz.example/a", ["https:/qz"], []],
    ["another drive", "net D:\\qz.txt", ["net d:\\"], []],
    ["the loopback's address", "net qz:127.0.0.1:80", [":127.0.0.1:"], []],
    ["another address", "net qz:10.1.2.3:80", [":10.1.2.3:"], [":10.1.2.3:"]],
    ["a port after a switch", "net -r 4489:127.0.0.1:80", after("-r ", digits), []],
    ["a word after a switch", "net -r 4qzname", after("-r ", digits), ["-r 4"]],
    ["one digit that is no row", "net -r 4489:127.0.0.1:80", ["-r 4"], ["-r 4"]],
    ["a file's name after a sign", "net x=@qzname.csv", after("=@", letters), []],
    ["one letter that is no row", "net -w hqz", ["-w h"], ["-w h"]],
    ["some program's name", "net C:\\Data\\qzname.exe", ends, []],
    ["a program's name that is no row", "net C:\\Data\\qzname.exe", ["me.exe"], ["me.exe"]],
    ["base64 that nothing decodes", "net qz-RwBlAHQALQBE", ["ahqa", "ag8a"], ["ahqa"]],
  ];
  const wrongly = cases.filter(
    ([, line, row, lost]) =>
      JSON.stringify(dropped(ofTheTest(row), typed(line))) !== JSON.stringify(lost),
  );
  expect(wrongly.map(([name]) => name)).toEqual([]);
});

/** The words that one tool alone has, and that tell it whatever the program is named. */
const TELLS: Readonly<Record<string, string>> = {
  advfirewall: "netsh",
  portproxy: "netsh",
  opmode: "netsh",
  binPath: "sc",
  recoveryenabled: "bcdedit",
  bootstatuspolicy: "bcdedit",
  shadowcopy: "wmic",
  shadowstorage: "vssadmin",
  systemstatebackup: "wbadmin",
  deletejournal: "fsutil",
  ntds: "ntdsutil",
  sekurlsa: "mimikatz",
  lsadump: "mimikatz",
};

test("aifilter_ac_008 (the rules' signs): each of the thirteen words that tell their tool brings its words", () => {
  const W = readList();
  const bare = new Set(Object.keys(W.bare).map((x) => x.toLowerCase()));
  for (const [teller, tool] of Object.entries(TELLS)) {
    expect(bare.has(teller.toLowerCase()), teller).toBe(true);
    expect(W.sameAfter[teller.toLowerCase()], teller).toBe(tool);
  }
  const said = (line: string): string =>
    field(textOf(processOf({ CommandLine: line })), "command_line");
  const faults: string[] = [];
  for (const [teller, tool] of Object.entries(TELLS)) {
    // Words that the tool alone brings here: with no program they do not pass.
    const own = Object.keys(W.after[tool] ?? {})
      .filter((x) => /^[a-z:]{4,}$/i.test(x) && x.toLowerCase() !== teller.toLowerCase())
      .filter((x) => !said(`qz.exe ${x}`).includes(x));
    if (own.length === 0) faults.push(`${teller}: no word to try`);
    for (const x of own.slice(0, 12)) {
      if (!said(`qz.exe ${teller} ${x}`).includes(` ${x}`))
        faults.push(`${teller}: a word is not told`);
      if (said(`qz.exe ${x} ${teller}`).includes(`${x} `)) faults.push(`${teller}: told before it`);
    }
  }
  expect(faults).toEqual([]);
});

test("aifilter_ac_008 (the rules' signs): a word of the rules' passes where they read it, and not anywhere", () => {
  const said = (line: string): string =>
    field(textOf(processOf({ CommandLine: line })), "command_line");
  const cases: [name: string, line: string, word: string, passes: boolean][] = [
    // A word that one tool alone has tells that tool, whatever the program is named; no other word does.
    [
      "after the tool's own word",
      "qz.exe advfirewall set allprofiles state off",
      "state off",
      true,
    ],
    ["after none", "qz.exe set allprofiles state off", "off", false],
    ["before the tool's own word", "qz.exe off advfirewall", "off", false],
    // What says yes or no is one entry with the name it is given to.
    [
      "a yes with its parameter",
      "powershell Set-NetFirewallProfile -DefaultInboundAction Allow",
      "Allow",
      true,
    ],
    [
      "a yes with no command that takes it",
      "powershell -DefaultInboundAction Allow",
      "Allow",
      false,
    ],
    ["a yes with another parameter", "powershell -Name Allow", "Allow", false],
    ["a yes by itself", "powershell Allow", "Allow", false],
    [
      "a log's name with its parameter",
      "powershell Clear-EventLog -LogName Security",
      "Security",
      true,
    ],
    ["a log's name by itself", "powershell Security", "Security", false],
    // A switch that the list gained and whose name says that a secret follows hides it.
    ["the value of a new switch", "ngrok --authtoken qzvalue", "qzvalue", false],
    ["a listed word as the value of one", "ngrok --authtoken tunnel", "tunnel", false],
  ];
  const wrongly = cases.filter(([, line, word, passes]) => said(line).includes(word) !== passes);
  expect(wrongly.map(([name]) => name)).toEqual([]);
});

test("aifilter_ac_008 (the rules' signs): a port that no rule names and the list lacks reads as unlisted", () => {
  const said = (port: number): string =>
    field(
      textOf(
        (EVENT.network_connection as (e: Raw) => AiEvent)({
          Initiated: "true",
          DestinationPort: port,
        }),
      ),
      "destination_port",
    );
  expect(said(7391)).toBe("unlisted");
  expect(said(4444)).toBe("4444");
  expect(said(443)).toBe("443");
});
