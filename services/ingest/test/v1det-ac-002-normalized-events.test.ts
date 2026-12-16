import { randomUUID } from "node:crypto";
import { beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { evaluateRule, parseRule } from "../src/detect/engine.js";
import { getCursor, readNewEvents } from "../src/detect/read-model.js";
import type { NormalizedEvent } from "../src/detect/types.js";
import { insertCgesEvents, insertLogonEvents, insertNetworkEvents } from "./helpers/db.js";
import { detectConfig, processEvents } from "./helpers/detect.js";
import { IMAGE_PS, IMAGE_WINWORD, rawCategoryRule } from "./helpers/eval.js";

// SPEC-030 v1det_ac_002 — the normalized events (§Data contracts §2, §3). Rows of
// classes 4001 and 3002, stored as the route writes them, are read by the forward
// read; each field of the two vocabularies reads its column, and is absent where the
// table says so. A field is read through a one-block rule that tests it on the event
// read, so what is checked is what a rule sees.

const ORG = "v1det-ac-002";
const AGENT = randomUUID();
const TIME = "2026-12-01 09:00:00.000000000";

/** The agent's logon types (SPEC-020 §Operational §4): Windows' 2-5 and 7-13, 1 for its 0, 99 for others. */
const LOGON_TYPES = [1, 2, 3, 4, 5, 7, 8, 9, 10, 11, 12, 13, 99];

let config: Config;
const ids = {
  outbound: randomUUID(),
  inbound: randomUUID(),
  unparsedPeer: randomUUID(),
  failure: randomUUID(),
  bareSuccess: randomUUID(),
  unparsedLogon: randomUUID(),
  logonTypes: LOGON_TYPES.map(() => randomUUID()),
};
const events = new Map<string, NormalizedEvent>();

beforeAll(async () => {
  config = inject("ingestConfig");
  await insertNetworkEvents(config, [
    {
      agentId: AGENT,
      orgId: ORG,
      eventId: ids.outbound,
      processPid: 5120,
      processUid: "uid-5120",
      srcIp: "192.0.2.10",
      srcPort: 49152,
      dstIp: "198.51.100.7",
      dstPort: 443,
      direction: "outbound",
      time: TIME,
    },
    {
      agentId: AGENT,
      orgId: ORG,
      eventId: ids.inbound,
      processPid: 1188,
      srcIp: "2001:db8::50",
      srcPort: 51515,
      dstIp: "2001:db8::5",
      dstPort: 3389,
      direction: "inbound",
      time: TIME,
    },
    {
      agentId: AGENT,
      orgId: ORG,
      eventId: ids.unparsedPeer,
      processPid: 1188,
      srcIp: "203.0.113.999",
      srcPort: 51516,
      dstIp: "10.0.0.5",
      dstPort: 3389,
      direction: "inbound",
      time: TIME,
    },
  ]);
  const user = { userUid: "S-1-5-21-1111111111-2222222222-3333333333-1001", userName: "alice" };
  await insertLogonEvents(config, [
    {
      ...user,
      agentId: AGENT,
      orgId: ORG,
      eventId: ids.failure,
      statusId: 2,
      logonTypeId: 3,
      statusCode: "0xc000006d",
      statusDetail: "0xc000006a",
      srcIp: "198.51.100.23",
      srcHostname: "WS-TEST-01",
      authProtocol: "NTLM",
      time: TIME,
    },
    {
      ...user,
      agentId: AGENT,
      orgId: ORG,
      eventId: ids.bareSuccess,
      statusId: 1,
      logonTypeId: 2,
      authProtocol: "-",
      time: TIME,
    },
    {
      ...user,
      agentId: AGENT,
      orgId: ORG,
      eventId: ids.unparsedLogon,
      statusId: 1,
      logonTypeId: 3,
      srcIp: "fe80::1%eth0",
      time: TIME,
    },
    ...LOGON_TYPES.map((logonTypeId, i) => ({
      ...user,
      agentId: AGENT,
      orgId: ORG,
      eventId: ids.logonTypes[i] ?? "",
      statusId: 1 as const,
      logonTypeId,
      srcIp: "10.0.0.31",
      time: TIME,
    })),
  ]);
  const cfg = detectConfig(config, ORG);
  const batch = await readNewEvents(cfg, await getCursor(cfg), 1000);
  for (const event of batch.events) events.set(event.eventId, event);
});

/** The event read for `eventId`; fails the test when the read did not return it. */
function read(eventId: string): NormalizedEvent {
  const event = events.get(eventId);
  if (event === undefined) throw new Error(`the forward read did not return ${eventId}`);
  return event;
}

/** Whether the one-block rule of `category` over `block` matches the event read for `eventId`. */
function sees(category: string, block: Record<string, unknown>, eventId: string): boolean {
  const rule = parseRule(rawCategoryRule(category, { selection: block, condition: "selection" }));
  return evaluateRule(rule, read(eventId)) !== null;
}

const net = (block: Record<string, unknown>, eventId: string) =>
  sees("network_connection", block, eventId);
const auth = (block: Record<string, unknown>, eventId: string) =>
  sees("authentication", block, eventId);

test("the read returns each row of classes 4001 and 3002 as an event of its class", () => {
  expect(events.size).toBe(6 + LOGON_TYPES.length);
  for (const id of [ids.outbound, ids.inbound, ids.unparsedPeer]) {
    expect(read(id).classUid, id).toBe(4001);
  }
  for (const id of [ids.failure, ids.bareSuccess, ids.unparsedLogon, ...ids.logonTypes]) {
    expect(read(id).classUid, id).toBe(3002);
  }
  for (const id of events.keys()) {
    expect(read(id).agentId).toBe(AGENT);
    expect(read(id).activityId).toBe(1);
    expect(read(id).time).toBe(TIME);
  }
});

test("network_connection: each field reads its column, Initiated for both directions", () => {
  expect(net({ Initiated: "true" }, ids.outbound)).toBe(true);
  expect(net({ Initiated: "false" }, ids.outbound)).toBe(false);
  expect(net({ Initiated: "false" }, ids.inbound)).toBe(true);
  expect(net({ Initiated: "true" }, ids.inbound)).toBe(false);

  // The initiator and the acceptor, as stored (ADR-0018 §4).
  const outbound = {
    SourceIp: "192.0.2.10",
    SourcePort: 49152,
    DestinationIp: "198.51.100.7",
    DestinationPort: 443,
    Protocol: "tcp",
  };
  expect(net(outbound, ids.outbound)).toBe(true);
  for (const [field, other] of [
    ["SourceIp", "192.0.2.11"],
    ["SourcePort", 49153],
    ["DestinationIp", "198.51.100.8"],
    ["DestinationPort", 80],
    ["Protocol", "udp"],
  ] as const) {
    expect(net({ ...outbound, [field]: other }, ids.outbound), field).toBe(false);
  }
  // On an inbound row the destination port is the host's own.
  expect(
    net(
      { SourceIp: "2001:db8::50", DestinationIp: "2001:db8::5", DestinationPort: 3389 },
      ids.inbound,
    ),
  ).toBe(true);
});

test("network_connection: an address that does not parse is absent", () => {
  expect(net({ DestinationPort: 3389, "SourceIp|exists": false }, ids.unparsedPeer)).toBe(true);
  expect(net({ DestinationPort: 3389, "SourceIp|exists": true }, ids.unparsedPeer)).toBe(false);
  expect(net({ DestinationPort: 3389, "DestinationIp|exists": true }, ids.unparsedPeer)).toBe(true);
  expect(net({ DestinationPort: 3389, "SourceIp|exists": true }, ids.inbound)).toBe(true);
});

test("authentication: each field of a failure reads its column", () => {
  const failure = {
    EventID: 4625,
    LogonType: 3,
    Status: "0xc000006d",
    SubStatus: "0xc000006a",
    IpAddress: "198.51.100.23",
    WorkstationName: "WS-TEST-01",
    AuthenticationPackageName: "NTLM",
  };
  expect(auth(failure, ids.failure)).toBe(true);
  for (const [field, other] of [
    ["EventID", 4624],
    ["LogonType", 10],
    ["Status", "0xc0000234"],
    ["SubStatus", "0xc0000064"],
    ["IpAddress", "198.51.100.24"],
    ["WorkstationName", "WS-TEST-02"],
    ["AuthenticationPackageName", "Kerberos"],
  ] as const) {
    expect(auth({ ...failure, [field]: other }, ids.failure), field).toBe(false);
  }
  // Codes compare without regard to case.
  expect(auth({ EventID: 4625, Status: "0xC000006D" }, ids.failure)).toBe(true);
});

test("authentication: EventID 4624 on a success, and each LogonType value the agent writes", () => {
  for (const [i, logonType] of LOGON_TYPES.entries()) {
    const id = ids.logonTypes[i] ?? "";
    expect(auth({ EventID: 4624, LogonType: logonType }, id), String(logonType)).toBe(true);
    expect(auth({ EventID: 4625 }, id), String(logonType)).toBe(false);
    const another = LOGON_TYPES[(i + 1) % LOGON_TYPES.length];
    expect(auth({ LogonType: another }, id), `${logonType} vs ${another}`).toBe(false);
  }
  expect(auth({ EventID: 4624, AuthenticationPackageName: "-" }, ids.bareSuccess)).toBe(true);
});

test("authentication: the read carries a logon's SID and user name for SPEC-031's conditions, outside the rule vocabulary", () => {
  for (const id of [ids.failure, ids.bareSuccess, ...ids.logonTypes]) {
    const event = read(id) as NormalizedEvent & { userUid: string | null; userName: string | null };
    expect(event.userUid, id).toBe("S-1-5-21-1111111111-2222222222-3333333333-1001");
    expect(event.userName, id).toBe("alice");
  }
});

test("authentication: Status and SubStatus are absent on a success, IpAddress and WorkstationName on a logon without them", () => {
  for (const field of ["Status", "SubStatus"]) {
    expect(auth({ EventID: 4624, [`${field}|exists`]: false }, ids.bareSuccess), field).toBe(true);
    expect(auth({ EventID: 4625, [`${field}|exists`]: true }, ids.failure), field).toBe(true);
  }
  for (const field of ["IpAddress", "WorkstationName"]) {
    expect(auth({ EventID: 4624, [`${field}|exists`]: false }, ids.bareSuccess), field).toBe(true);
    expect(auth({ EventID: 4624, [`${field}|exists`]: true }, ids.bareSuccess), field).toBe(false);
    expect(auth({ EventID: 4625, [`${field}|exists`]: true }, ids.failure), field).toBe(true);
  }
  // An address that does not parse (a zone) is absent.
  expect(auth({ EventID: 4624, "IpAddress|exists": false }, ids.unparsedLogon)).toBe(true);
});

test("1007: each process child resolves its own row's parent, when another row of the batch carries its event id", async () => {
  // SPEC-016 §Operational §1, unchanged (SPEC-030 §Data contracts §1): the parent is
  // resolved per child, from the child's own agent and parent pid. A row of another
  // agent that reuses the child's event id, with a parent pid nothing launched, is read
  // after it and must not lend it its unresolved parent. The two rows differ in `time`,
  // so cges_events never collapses them (ORDER BY org_id, time, event_id).
  const org = "v1det-ac-002-own-parent";
  const agentA = randomUUID();
  const agentB = randomUUID();
  const shared = randomUUID();
  const launch = {
    activityId: 1,
    orgId: org,
    processName: "winword.exe",
    imageFileName: IMAGE_WINWORD,
  };
  await insertCgesEvents(config, [
    {
      ...launch,
      agentId: agentA,
      eventId: randomUUID(),
      processPid: 4100,
      processUid: "uid-4100",
      time: "2026-12-01 09:00:00.000000000",
    },
  ]);
  await insertCgesEvents(config, [
    {
      ...launch,
      agentId: agentA,
      eventId: shared,
      processPid: 4200,
      processParentPid: 4100,
      processName: "powershell.exe",
      imageFileName: IMAGE_PS,
      time: "2026-12-01 09:00:01.000000000",
    },
  ]);
  await insertCgesEvents(config, [
    {
      ...launch,
      agentId: agentB,
      eventId: shared,
      processPid: 4300,
      processParentPid: 4999,
      processName: "notepad.exe",
      imageFileName: "C:\\Windows\\System32\\notepad.exe",
      time: "2026-12-01 09:00:02.000000000",
    },
  ]);

  const cfg = detectConfig(config, org);
  const batch = await readNewEvents(cfg, await getCursor(cfg), 1000);
  const sharing = processEvents(batch.events).filter((e) => e.eventId === shared);
  expect(sharing.map((e) => [e.agentId, e.parentImage])).toEqual([
    [agentA, IMAGE_WINWORD],
    [agentB, null],
  ]);
});
