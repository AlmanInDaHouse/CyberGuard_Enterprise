import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import {
  type EventRow,
  type ExplorerApp,
  HOUR,
  MINUTE,
  chTime,
  explorerApp,
  get,
  idsOf,
  insertEvents,
  isoAt,
  session,
} from "./helpers/explorer.js";

// explore_ac_002 — SPEC-032 §Data contracts §1: over a fixture of the three classes and two
// agents, each parameter selects exactly the rows it names. The range's bounds: a row at `from`
// is in, one at `to` out, one a nanosecond before `to` in. Text is literal (`%`, `_` and a quote
// match as text); an address column that is empty or not an address is in no range and fails no
// query; two parameters select their intersection; a parameter of one class with another class
// asked selects no row.

const ORG = `explore-002-${globalThis.crypto.randomUUID().slice(0, 8)}`;
const FROM = "2026-11-03T10:00:00.000Z";
const TO = isoAt(FROM, HOUR);
const A = globalThis.crypto.randomUUID();
const B = globalThis.crypto.randomUUID();
const at = (minutes: number) => chTime(isoAt(FROM, minutes * MINUTE));

const id = () => globalThis.crypto.randomUUID();
const E = {
  p1: id(),
  p2: id(),
  p3: id(),
  pAtTo: id(),
  pLast: id(),
  pBefore: id(),
  n1: id(),
  n2: id(),
  n3: id(),
  l1: id(),
  l2: id(),
  l3: id(),
};

const ROWS: EventRow[] = [
  {
    eventId: E.p1,
    agentId: A,
    orgId: ORG,
    time: chTime(FROM),
    classUid: 1007,
    processPid: 100,
    processUid: "uid-word",
    processName: "WINWORD.EXE",
    imageFileName: "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
  },
  {
    eventId: E.p2,
    agentId: A,
    orgId: ORG,
    time: at(10),
    classUid: 1007,
    processPid: 101,
    processUid: "uid-odd",
    processName: "odd.exe",
    imageFileName: "C:\\Tools\\100%_sure'x.exe",
  },
  {
    eventId: E.p3,
    agentId: B,
    orgId: ORG,
    time: at(20),
    classUid: 1007,
    processPid: 102,
    processUid: "uid-cmd",
    processName: "cmd.exe",
    imageFileName: "C:\\Windows\\System32\\cmd.exe",
  },
  {
    eventId: E.pAtTo,
    agentId: A,
    orgId: ORG,
    time: chTime(TO),
    classUid: 1007,
    imageFileName: "C:\\Windows\\explorer.exe",
  },
  {
    eventId: E.pLast,
    agentId: A,
    orgId: ORG,
    time: chTime(isoAt(TO, -1), "999999"),
    classUid: 1007,
    imageFileName: "C:\\Windows\\explorer.exe",
  },
  {
    eventId: E.pBefore,
    agentId: A,
    orgId: ORG,
    time: chTime(isoAt(FROM, -1), "999999"),
    classUid: 1007,
    imageFileName: "C:\\Windows\\explorer.exe",
  },
  {
    eventId: E.n1,
    agentId: A,
    orgId: ORG,
    time: at(5),
    classUid: 4001,
    processPid: 100,
    processUid: "uid-word",
    srcIp: "10.1.2.3",
    srcPort: 50000,
    dstIp: "93.184.216.34",
    dstPort: 443,
    netProtocol: "tcp",
    netDirection: "outbound",
  },
  {
    eventId: E.n2,
    agentId: B,
    orgId: ORG,
    time: at(6),
    classUid: 4001,
    processPid: 0,
    processUid: "",
    srcIp: "2001:db8::10",
    srcPort: 51000,
    dstIp: "2001:db8:1::5",
    dstPort: 8443,
    netProtocol: "tcp",
    netDirection: "outbound",
  },
  {
    eventId: E.n3,
    agentId: A,
    orgId: ORG,
    time: at(7),
    classUid: 4001,
    srcIp: "",
    srcPort: 1234,
    dstIp: "not-an-address",
    dstPort: 5678,
  },
  {
    eventId: E.l1,
    agentId: A,
    orgId: ORG,
    time: at(8),
    classUid: 3002,
    srcIp: "10.1.9.9",
    userUid: "S-1-5-21-111-222-333-1001",
    userName: "Alice",
    userDomain: "CORP",
    logonTypeId: 3,
  },
  {
    eventId: E.l2,
    agentId: B,
    orgId: ORG,
    time: at(9),
    classUid: 3002,
    srcIp: "2001:db8::77",
    userUid: "S-1-5-21-111-222-333-1002",
    userName: "bob",
    userDomain: "corp",
    logonTypeId: 10,
  },
  {
    eventId: E.l3,
    agentId: A,
    orgId: ORG,
    time: at(11),
    classUid: 3002,
    srcIp: "-",
    userUid: "S-1-5-18",
    userName: "SYSTEM",
    userDomain: "NT AUTHORITY",
    logonTypeId: 5,
  },
];

const IN_RANGE = [E.p1, E.p2, E.p3, E.pLast, E.n1, E.n2, E.n3, E.l1, E.l2, E.l3];

let config: Config;
let h: ExplorerApp;
let token: string;

beforeAll(async () => {
  config = inject("apiConfig");
  await insertEvents(config, ROWS);
  h = await explorerApp(config);
  ({ token } = await session(config, "analyst", ORG));
});

afterAll(async () => {
  await h?.close();
});

/** The ids `params` select over the range, sorted. */
async function selected(params: Record<string, string | string[]>): Promise<string[]> {
  const res = await get(h.app, token, "/v1/events", { from: FROM, to: TO, ...params });
  expect(res.statusCode, JSON.stringify(params)).toBe(200);
  return idsOf(res.json()).sort();
}

const sorted = (...ids: string[]) => [...ids].sort();

test("the range: a row at from is in, one at to is out, one a nanosecond before to is in", async () => {
  expect(await selected({})).toEqual(sorted(...IN_RANGE));
});

test("one class, and two", async () => {
  expect(await selected({ class_uid: "1007" })).toEqual(sorted(E.p1, E.p2, E.p3, E.pLast));
  expect(await selected({ class_uid: ["4001", "3002"] })).toEqual(
    sorted(E.n1, E.n2, E.n3, E.l1, E.l2, E.l3),
  );
});

test("agent_id, in either case", async () => {
  const ofA = sorted(E.p1, E.p2, E.pLast, E.n1, E.n3, E.l1, E.l3);
  expect(await selected({ agent_id: A })).toEqual(ofA);
  expect(await selected({ agent_id: A.toUpperCase() })).toEqual(ofA);
  expect(await selected({ agent_id: B })).toEqual(sorted(E.p3, E.n2, E.l2));
});

test("image, in another case, and with %, _ and a quote matched as text", async () => {
  expect(await selected({ image: "office16\\winword" })).toEqual([E.p1]);
  expect(await selected({ image: "%" })).toEqual([E.p2]);
  expect(await selected({ image: "_" })).toEqual([E.p2]);
  expect(await selected({ image: "'" })).toEqual([E.p2]);
  expect(await selected({ image: "100%_SURE'X" })).toEqual([E.p2]);
  // A pattern is text: no image holds "%.exe" or "c:\\%".
  expect(await selected({ image: "%.exe" })).toEqual([]);
  expect(await selected({ image: "c:\\_indows" })).toEqual([]);
});

test("ip: an IPv4 and an IPv6 address and range, on src_ip, on dst_ip and on a logon's src_ip", async () => {
  expect(await selected({ ip: "10.1.2.3" })).toEqual([E.n1]);
  expect(await selected({ ip: "93.184.216.34" })).toEqual([E.n1]);
  expect(await selected({ ip: "10.1.0.0/16" })).toEqual(sorted(E.n1, E.l1));
  expect(await selected({ ip: "10.1.9.9/32" })).toEqual([E.l1]);
  expect(await selected({ ip: "2001:db8::10" })).toEqual([E.n2]);
  expect(await selected({ ip: "2001:db8:1::/48" })).toEqual([E.n2]);
  expect(await selected({ ip: "2001:DB8::/32" })).toEqual(sorted(E.n2, E.l2));
  expect(await selected({ ip: "2001:db8::77/128" })).toEqual([E.l2]);
});

test("ip: rows whose address is empty or not an address are in no range, and the query does not fail", async () => {
  expect(await selected({ ip: "0.0.0.0/0" })).toEqual(sorted(E.n1, E.l1));
  expect(await selected({ ip: "2001:db8::/16" })).toEqual(sorted(E.n2, E.l2));
});

test("port, on either end", async () => {
  expect(await selected({ port: "443" })).toEqual([E.n1]);
  expect(await selected({ port: "50000" })).toEqual([E.n1]);
  expect(await selected({ port: "8443" })).toEqual([E.n2]);
  expect(await selected({ port: "1234" })).toEqual([E.n3]);
  expect(await selected({ port: "22" })).toEqual([]);
});

test("process_uid, on a process and on its connections", async () => {
  expect(await selected({ process_uid: "uid-word" })).toEqual(sorted(E.p1, E.n1));
  expect(await selected({ process_uid: "UID-WORD" })).toEqual([]);
});

test("logon_type_id", async () => {
  expect(await selected({ logon_type_id: "3" })).toEqual([E.l1]);
  expect(await selected({ logon_type_id: "10" })).toEqual([E.l2]);
  expect(await selected({ logon_type_id: "2" })).toEqual([]);
});

test("user_uid, user_name and user_domain, in another case and whole", async () => {
  expect(await selected({ user_uid: "s-1-5-21-111-222-333-1001" })).toEqual([E.l1]);
  expect(await selected({ user_uid: "S-1-5-21-111-222-333" })).toEqual([]);
  expect(await selected({ user_name: "ALICE" })).toEqual([E.l1]);
  expect(await selected({ user_name: "ali" })).toEqual([]);
  expect(await selected({ user_domain: "Corp" })).toEqual(sorted(E.l1, E.l2));
  expect(await selected({ user_domain: "nt authority" })).toEqual([E.l3]);
});

test("two parameters select their intersection", async () => {
  expect(await selected({ agent_id: A, class_uid: "3002" })).toEqual(sorted(E.l1, E.l3));
  expect(await selected({ user_domain: "corp", logon_type_id: "10" })).toEqual([E.l2]);
  expect(await selected({ ip: "10.1.0.0/16", class_uid: "4001" })).toEqual([E.n1]);
  expect(await selected({ process_uid: "uid-word", class_uid: "4001" })).toEqual([E.n1]);
});

test("a parameter of one class with another class asked selects no row", async () => {
  expect(await selected({ image: "winword", class_uid: "4001" })).toEqual([]);
  expect(await selected({ port: "443", class_uid: "1007" })).toEqual([]);
  expect(await selected({ user_name: "alice", class_uid: ["1007", "4001"] })).toEqual([]);
  expect(await selected({ logon_type_id: "3", class_uid: "1007" })).toEqual([]);
});

test("each row holds its class's members, the others null", async () => {
  const res = await get(h.app, token, "/v1/events", { from: FROM, to: TO });
  const byId = new Map(
    (res.json().items as Record<string, unknown>[]).map((e) => [e.event_id as string, e]),
  );
  expect(byId.get(E.p1)).toEqual({
    event_id: E.p1,
    agent_id: A,
    class_uid: 1007,
    activity_id: 1,
    event_time: chTime(FROM),
    process_pid: 100,
    process_uid: "uid-word",
    process_name: "WINWORD.EXE",
    image_file_name: "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
    process_parent_pid: null,
    process_exit_code: null,
    src_ip: null,
    dst_ip: null,
    net_protocol: null,
    net_direction: null,
    src_port: null,
    dst_port: null,
    user_uid: null,
    user_name: null,
    user_domain: null,
    status_code: null,
    status_detail: null,
    auth_protocol: null,
    src_hostname: null,
    logon_type_id: null,
    status_id: null,
    auth_protocol_id: null,
    elevated_token: null,
    logon_service: null,
    logon_outcome: null,
    logon_target_user: null,
  });
  expect(byId.get(E.n1)).toMatchObject({
    class_uid: 4001,
    process_pid: 100,
    process_uid: "uid-word",
    process_name: null,
    image_file_name: null,
    src_ip: "10.1.2.3",
    dst_ip: "93.184.216.34",
    src_port: 50000,
    dst_port: 443,
    net_protocol: "tcp",
    net_direction: "outbound",
    user_uid: null,
    logon_type_id: null,
  });
  expect(byId.get(E.l1)).toMatchObject({
    class_uid: 3002,
    process_pid: null,
    process_uid: null,
    src_ip: "10.1.9.9",
    dst_ip: null,
    src_port: null,
    user_uid: "S-1-5-21-111-222-333-1001",
    user_name: "Alice",
    user_domain: "CORP",
    logon_type_id: 3,
    status_id: 0,
    elevated_token: null,
  });
  expect(byId.get(E.pLast)?.event_time).toBe(chTime(isoAt(TO, -1), "999999"));
});
