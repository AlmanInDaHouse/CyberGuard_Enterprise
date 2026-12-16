import { describe, expect, test } from "vitest";
import {
  type EventAttributes,
  type SuppressionRow,
  controlsFrom,
  eventAttributes,
  findSuppression,
} from "../src/detect/controls.js";

// A prefix drawn per run, so this file's ids name no other file's rows (harness-uuid-literals).
const ID_PREFIX = globalThis.crypto.randomUUID().slice(0, 8);

// suppress_ac_002 — SPEC-031 §Data contracts §2: `findSuppression` over a table of cases. A
// suppression applies to a match of its rule when every condition it sets holds; a path or a
// user name equals the event's whole, case-insensitively; an address lies in the network, of the
// same family; a condition the event's class does not carry never holds; of two that apply, the
// earliest created, in the order the controls' read returns them. SPEC-034 corr_ac_007 amends it:
// `image` on a connection's actor, and a correlation's end, for which `user_name` never holds.

const win = (...parts: string[]) => parts.join(String.fromCharCode(92));
const POWERSHELL = win("C:", "Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
const OTHER_POWERSHELL = win("C:", "Users", "Public", "powershell.exe");
const WINWORD = win("C:", "Program Files", "Microsoft Office", "root", "Office16", "winword.exe");

const RULE = "rule.r";
const OTHER_RULE = "rule.s";
const AGENT = "11111111-1111-4111-8111-111111111111";
const OTHER_AGENT = "22222222-2222-4222-8222-222222222222";

let seq = 0;
/** A suppression row of RULE with the conditions given, as the controls' read returns one. */
function row(over: Partial<SuppressionRow> = {}): SuppressionRow {
  seq += 1;
  return {
    suppression_id: `${ID_PREFIX}-0000-4000-8000-${String(seq).padStart(12, "0")}`,
    rule_id: RULE,
    agent_id: null,
    image: null,
    parent_image: null,
    src_ip: null,
    dst_ip: null,
    user_name: null,
    ...over,
  };
}

const PROCESS = eventAttributes(1007, { imageFileName: POWERSHELL, parentImage: WINWORD });
const UNRESOLVED = eventAttributes(1007, { imageFileName: POWERSHELL, parentImage: null });
const LOGON_V4 = eventAttributes(3002, {
  userUid: "S-1-5-21-1-2-3-1001",
  userName: "Alice",
  srcIp: "192.0.2.77",
  dstIp: "198.51.100.1",
});
const LOGON_V6 = eventAttributes(3002, {
  userUid: "S-1-5-21-1-2-3-1001",
  userName: "alice",
  srcIp: "2001:db8:5:7::42",
});
const LOGON_EMPTY = eventAttributes(3002, {
  userUid: "S-1-5-21-1-2-3-1001",
  userName: "alice",
  srcIp: "",
});
const NETWORK = eventAttributes(4001, { srcIp: "10.0.0.5", dstIp: "203.0.113.9" });

// SPEC-034 corr_ac_007 (§Operational §2): `image` applies to a class 4001 rule, read on the
// actor's image, an unresolved one never matching; a correlation alert's conditions hold for
// its end's attributes, but a `user_name` condition, which holds for none.
const CERTUTIL = win("C:", "Windows", "System32", "certutil.exe");
const CONNECTION = eventAttributes(4001, {
  image: CERTUTIL,
  srcIp: "10.0.0.20",
  dstIp: "203.0.113.80",
});
const UNRESOLVED_CONNECTION = eventAttributes(4001, {
  image: null,
  srcIp: "10.0.0.20",
  dstIp: "203.0.113.80",
});
const BURST_END = eventAttributes(
  3002,
  { userUid: "S-1-5-21-1-2-3-1001", userName: "alice", srcIp: "203.0.113.7" },
  true,
);
const SEQUENCE_END = eventAttributes(
  3002,
  { userUid: "S-1-5-21-1-2-3-1001", userName: "alice", srcIp: "10.20.0.15" },
  true,
);

interface Case {
  name: string;
  rows: SuppressionRow[];
  attributes: EventAttributes;
  ruleId?: string;
  agentId?: string;
}

const found: Case[] = [
  {
    name: "an image equal but for case",
    rows: [row({ image: POWERSHELL.toUpperCase() })],
    attributes: PROCESS,
  },
  {
    name: "a parent image equal but for case",
    rows: [row({ parent_image: WINWORD.toLowerCase() })],
    attributes: PROCESS,
  },
  {
    name: "a source address inside an IPv4 /24",
    rows: [row({ src_ip: "192.0.2.0/24" })],
    attributes: LOGON_V4,
  },
  {
    name: "a source address inside an IPv6 /64",
    rows: [row({ src_ip: "2001:db8:5:7::/64" })],
    attributes: LOGON_V6,
  },
  {
    name: "a source address equal to a /32",
    rows: [row({ src_ip: "10.0.0.5/32" })],
    attributes: NETWORK,
  },
  {
    name: "a destination address inside its network",
    rows: [row({ dst_ip: "203.0.113.0/24" })],
    attributes: NETWORK,
  },
  {
    name: "a user name equal but for case",
    rows: [row({ user_name: "ALICE" })],
    attributes: LOGON_V4,
  },
  {
    name: "a suppression of two conditions that both hold",
    rows: [row({ agent_id: AGENT, image: POWERSHELL })],
    attributes: PROCESS,
  },
  { name: "a suppression without conditions, a process match", rows: [row()], attributes: PROCESS },
  { name: "a suppression without conditions, a logon match", rows: [row()], attributes: LOGON_V4 },
  {
    name: "a suppression without conditions, another agent's match",
    rows: [row()],
    attributes: NETWORK,
    agentId: OTHER_AGENT,
  },
  {
    name: "an image equal but for case to a connection's actor's (N1)",
    rows: [row({ image: CERTUTIL.toUpperCase() })],
    attributes: CONNECTION,
  },
  {
    name: "an image and a destination network on a connection (N1)",
    rows: [row({ image: CERTUTIL, dst_ip: "203.0.113.0/24" })],
    attributes: CONNECTION,
  },
  {
    name: "a source network on a correlation's end (L1)",
    rows: [row({ src_ip: "203.0.113.0/24" })],
    attributes: BURST_END,
  },
];

const none: Case[] = [
  {
    name: "the same file name in another directory",
    rows: [row({ image: OTHER_POWERSHELL })],
    attributes: PROCESS,
  },
  {
    name: "an unresolved parent",
    rows: [row({ parent_image: WINWORD })],
    attributes: UNRESOLVED,
  },
  {
    name: "an address outside the network",
    rows: [row({ src_ip: "192.0.3.0/24" })],
    attributes: LOGON_V4,
  },
  {
    name: "an IPv4 network against an IPv6 address",
    rows: [row({ src_ip: "0.0.0.0/0" })],
    attributes: LOGON_V6,
  },
  {
    name: "an IPv6 network against an IPv4 address",
    rows: [row({ src_ip: "::/0" })],
    attributes: LOGON_V4,
  },
  { name: "an empty address", rows: [row({ src_ip: "0.0.0.0/0" })], attributes: LOGON_EMPTY },
  {
    name: "a dst_ip condition against a logon's event",
    rows: [row({ dst_ip: "0.0.0.0/0" })],
    attributes: LOGON_V4,
  },
  {
    name: "a user_name condition against a process's event",
    rows: [row({ user_name: "alice" })],
    attributes: PROCESS,
  },
  {
    name: "one of two conditions false",
    rows: [row({ agent_id: OTHER_AGENT, image: POWERSHELL })],
    attributes: PROCESS,
  },
  { name: "another rule's suppression", rows: [row({ rule_id: OTHER_RULE })], attributes: PROCESS },
  {
    name: "an image against a connection whose actor did not resolve",
    rows: [row({ image: CERTUTIL })],
    attributes: UNRESOLVED_CONNECTION,
  },
  {
    name: "a parent_image condition against a connection",
    rows: [row({ parent_image: CERTUTIL })],
    attributes: CONNECTION,
  },
  {
    name: "a user_name condition naming a correlation's end's account (L3)",
    rows: [row({ user_name: "alice" })],
    attributes: SEQUENCE_END,
  },
  {
    name: "a user_name condition and a source network on a correlation's end (L3)",
    rows: [row({ user_name: "ALICE", src_ip: "10.20.0.0/16" })],
    attributes: SEQUENCE_END,
  },
  {
    name: "a suppression of the rule, asked for another rule's match",
    rows: [row()],
    attributes: PROCESS,
    ruleId: OTHER_RULE,
  },
];

describe("suppress_ac_002 — findSuppression finds the suppression for", () => {
  test.each(found)("$name", ({ rows, attributes, ruleId, agentId }) => {
    const controls = controlsFrom([], rows);
    const s = findSuppression(controls, ruleId ?? RULE, agentId ?? AGENT, attributes);
    expect(s?.suppressionId).toBe(rows[0]?.suppression_id);
  });
});

describe("suppress_ac_002 — findSuppression finds none for", () => {
  test.each(none)("$name", ({ rows, attributes, ruleId, agentId }) => {
    const controls = controlsFrom([], rows);
    expect(findSuppression(controls, ruleId ?? RULE, agentId ?? AGENT, attributes)).toBeNull();
  });
});

test("suppress_ac_002: of two that apply, it returns the earliest created", () => {
  const earliest = row({ image: POWERSHELL });
  const later = row();
  const controls = controlsFrom([], [earliest, later]);
  expect(findSuppression(controls, RULE, AGENT, PROCESS)?.suppressionId).toBe(
    earliest.suppression_id,
  );
  // The order is the read's: the earlier row in it wins, whichever sets more conditions.
  const reversed = controlsFrom([], [later, earliest]);
  expect(findSuppression(reversed, RULE, AGENT, PROCESS)?.suppressionId).toBe(later.suppression_id);
});
