import { BlockList, isIPv6 } from "node:net";
import { expect, test } from "vitest";
import type { AiEvent } from "../../src/filter/index.js";
import { type Condition, type Raw, type Rule, conditions, readRules, readsLine } from "./rules.js";
import { NotSentHere, field, textOf, told } from "./support.js";

// SPEC-038, aifilter_ac_008: each matching example of the rules' own tests keeps, in its filtered text, the
// value the rule reads. A value is asked for both ways: said when the example has it, and not when it has not.
// SPEC-040 (Effect on other documents): that holds for the image and the parent of every rule. Of the rules
// that read the command line, the test names those of which the filter drops a word, exactly those: the
// evaluation of the triage reads the table, since what the filter drops the model does not see.

/** The rules that count several events, which one event cannot show. */
const COUNT_SEVERAL = [
  "failed_logon_burst_from_source",
  "internal_host_sweep",
  "logon_success_after_failures",
  "password_spray_from_source",
];

/**
 * The rules over the command line (SPEC-040 §Data contracts §4) of which some matching example loses, in its
 * filtered text, a word that the rule finds in its line. Exact: a rule that no longer loses one leaves it.
 */
const DROP_A_WORD: readonly string[] = [
  "account_added_to_administrators",
  "account_created_from_command_line",
  "admin_share_used",
  "antivirus_exclusion_added",
  "antivirus_turned_off",
  "autostart_registry_value_set",
  "command_run_on_another_computer",
  "credential_memory_dump_command",
  "credential_store_copied",
  "data_sent_from_command_line",
  "event_logs_cleared_or_disabled",
  "firewall_turned_off",
  "pasted_command_from_explorer",
  "powershell_downloads_and_runs",
  "powershell_encoded_command",
  "powershell_hidden_window",
  "powershell_runs_decoded_text",
  "recovery_deleted_or_disabled",
  "scheduled_task_runs_script",
  "service_runs_shell_or_user_file",
  "signed_tool_runs_remote_content",
  "tunnel_opened_from_command_line",
  "windows_tool_downloads_file",
];

const text = (v: unknown): string | null => (typeof v === "string" ? v : null);
const number = (v: unknown): number | null => (typeof v === "number" ? v : null);
const EVENT: Record<string, (e: Raw) => AiEvent> = {
  process_creation: (e) => ({
    class_uid: 1007,
    activity_id: 1,
    image_file_name: text(e.Image),
    parent_image: text(e.ParentImage),
    process_command_line: text(e.CommandLine),
  }),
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

const ROOTS: Record<string, string> = {
  WINDIR: "c:\\windows",
  PROGRAMFILES: "c:\\program files",
  PROGRAMDATA: "c:\\programdata",
  PROFILE: "c:\\users",
  TEMP: "c:\\users\\someone\\appdata\\local\\temp",
  PUBLIC: "c:\\users\\public",
  VOLUME: "c:",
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

/** A line as a rule reads it (SPEC-040 §Data contracts §1), written here apart from the evaluator's. */
const QUOTES = new RegExp(
  `["'^\`${String.fromCharCode(0x2018, 0x2019, 0x201a, 0x201b, 0x201c, 0x201d, 0x201e)}]`,
  "g",
);
const DASHES = new RegExp(`[${String.fromCharCode(0x2013, 0x2014, 0x2015)}]`, "g");
const folded = (line: string): string =>
  ` ${line.replace(QUOTES, "").replace(/\s+/g, " ").replace(DASHES, "-").trim()} `
    .replaceAll(" /", " -")
    .toLowerCase();

/**
 * How many values of the rule's conditions over the line an example has and its filtered text lacks: the
 * line's own words, and those of a script the filter read in it. A text that does not leave has none.
 */
function dropped(rule: Rule, raw: Raw): number {
  const make = EVENT[rule.category] as (e: Raw) => AiEvent;
  let said = "";
  try {
    said = folded(field(textOf(make(raw)), "command_line", "decoded"));
  } catch (error) {
    if (!(error instanceof NotSentHere)) throw error;
  }
  const was = folded(text(raw.CommandLine) ?? "");
  return rule.conditions
    .filter((c) => c.field === "CommandLine")
    .flatMap((c) => c.values.map((v) => v.toLowerCase()))
    .filter((v) => was.includes(v) && !said.includes(v)).length;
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

test("aifilter_ac_008 (the rules' signs): the rules over the command line that lose a word are those the table names", () => {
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
  // How many of each one's examples lose a word: what the evaluation of the triage starts from.
  const losing = overLine
    .map((r) => ({ name: r.name, lost: r.examples.filter((e) => dropped(r, e.event) > 0).length }))
    .filter((r) => r.lost > 0);
  console.log(
    `aifilter_ac_008: ${losing.length} of ${overLine.length} rules over the command line lose a word: ${losing.map((r) => `${r.name} in ${r.lost}`).join(", ")}`,
  );
  expect(losing.map((r) => r.name)).toEqual(DROP_A_WORD);
});

test("aifilter_ac_008 (the rules' signs): a word of a line that the filter drops is seen, and one it keeps is not", () => {
  const rule = (value: string): Rule => ({
    name: "a_rule_of_the_test",
    category: "process_creation",
    counts: false,
    conditions: conditions(
      [
        "",
        "detection:",
        "  line:",
        "    CommandLine|contains|all:",
        `      - '${value}'`,
        "      - 'net'",
        "  condition: line",
      ].join("\n"),
    ),
    examples: [],
  });
  const raw = {
    Image: "C:\\Windows\\System32\\net.exe",
    ParentImage: null,
    CommandLine: `net  "user" qzperson /ADD`,
  };
  expect(rule(" -add ").conditions.map((c) => [c.field, c.modifier])).toEqual([
    ["CommandLine", "contains|all"],
  ]);
  expect(dropped(rule(" -add "), raw)).toBe(0);
  expect(dropped(rule(" user "), raw)).toBe(0);
  // A name of a person does not leave.
  expect(dropped(rule("qzperson"), raw)).toBe(1);
  // A word that the line itself lacks is not one the filter dropped.
  expect(dropped(rule("localgroup"), raw)).toBe(0);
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
