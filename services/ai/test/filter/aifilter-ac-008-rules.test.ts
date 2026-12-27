import { BlockList, isIPv6 } from "node:net";
import { expect, test } from "vitest";
import type { AiEvent } from "../../src/filter/index.js";
import { type Condition, type Raw, type Rule, readRules } from "./rules.js";
import { field, textOf, told } from "./support.js";

// SPEC-038, aifilter_ac_008: each matching example of the rules' own tests keeps, in its filtered text, the
// value the rule reads. A value is asked for both ways: said when the example has it, and not when it has not.

/** The rules that count several events, which one event cannot show. */
const COUNT_SEVERAL = [
  "failed_logon_burst_from_source",
  "internal_host_sweep",
  "logon_success_after_failures",
  "password_spray_from_source",
];

const text = (v: unknown): string | null => (typeof v === "string" ? v : null);
const number = (v: unknown): number | null => (typeof v === "number" ? v : null);
const EVENT: Record<string, (e: Raw) => AiEvent> = {
  process_creation: (e) => ({
    class_uid: 1007,
    activity_id: 1,
    image_file_name: text(e.Image),
    parent_image: text(e.ParentImage),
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

const judged = (rule: Rule): string[] =>
  rule.examples.flatMap((e) => {
    const make = EVENT[rule.category];
    if (make === undefined) return [`${rule.name}: a category the test does not know`];
    try {
      const said = textOf(make(e.event));
      return rule.conditions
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
