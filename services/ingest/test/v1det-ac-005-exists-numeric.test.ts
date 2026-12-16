import { expect, test } from "vitest";
import { evaluateRule, parseRule } from "../src/detect/engine.js";
import type { NormalizedEvent, SigmaRule } from "../src/detect/types.js";
import { evt, logonEvt, netEvt, rawCategoryRule } from "./helpers/eval.js";

// SPEC-030 v1det_ac_005 — exists and numbers (§Data contracts §4). `exists: true` and
// `exists: false` on a present and an absent field of each class, ParentImage among
// them; a block that negates an address is true on an absent address, and the rule
// that requires the address with `exists: true` does not fire; a list of ports or of
// logon types is their OR. Each `exists` sits beside a value matcher that the event
// meets, so the rule tests a value (§Data contracts §5).

/** A one-block rule of `category`. */
function rule(category: string, block: Record<string, unknown>): SigmaRule {
  return parseRule(rawCategoryRule(category, { selection: block, condition: "selection" }));
}

const matches = (r: SigmaRule, event: NormalizedEvent): boolean => evaluateRule(r, event) !== null;

test("exists on a process: Image and ParentImage, present and absent", () => {
  const parentPresent = rule("process_creation", {
    "Image|endswith": "\\powershell.exe",
    "ParentImage|exists": true,
  });
  const parentAbsent = rule("process_creation", {
    "Image|endswith": "\\powershell.exe",
    "ParentImage|exists": false,
  });
  expect(matches(parentPresent, evt())).toBe(true);
  expect(matches(parentPresent, evt({ parentImage: null }))).toBe(false);
  expect(matches(parentAbsent, evt())).toBe(false);
  expect(matches(parentAbsent, evt({ parentImage: null }))).toBe(true);

  const imagePresent = rule("process_creation", {
    "ParentImage|endswith": "\\winword.exe",
    "Image|exists": true,
  });
  const imageAbsent = rule("process_creation", {
    "ParentImage|endswith": "\\winword.exe",
    "Image|exists": false,
  });
  expect(matches(imagePresent, evt())).toBe(true);
  expect(matches(imagePresent, evt({ imageFileName: "" }))).toBe(false);
  expect(matches(imageAbsent, evt())).toBe(false);
  expect(matches(imageAbsent, evt({ imageFileName: "" }))).toBe(true);
});

test("exists on a connection: SourceIp and Initiated, present and absent", () => {
  const ipPresent = rule("network_connection", { DestinationPort: 3389, "SourceIp|exists": true });
  const ipAbsent = rule("network_connection", { DestinationPort: 3389, "SourceIp|exists": false });
  expect(matches(ipPresent, netEvt())).toBe(true);
  expect(matches(ipAbsent, netEvt())).toBe(false);
  for (const srcIp of [null, "not-an-address", "10.0.0.256"]) {
    expect(matches(ipPresent, netEvt({ srcIp })), String(srcIp)).toBe(false);
    expect(matches(ipAbsent, netEvt({ srcIp })), String(srcIp)).toBe(true);
  }

  const directed = rule("network_connection", { DestinationPort: 3389, "Initiated|exists": true });
  const undirected = rule("network_connection", {
    DestinationPort: 3389,
    "Initiated|exists": false,
  });
  expect(matches(directed, netEvt({ direction: "outbound" }))).toBe(true);
  expect(matches(directed, netEvt({ direction: "" }))).toBe(false);
  expect(matches(undirected, netEvt({ direction: "inbound" }))).toBe(false);
  expect(matches(undirected, netEvt({ direction: "" }))).toBe(true);
});

test("exists on a logon: Status, IpAddress and WorkstationName, present and absent", () => {
  const failure = logonEvt({
    statusId: 2,
    logonTypeId: 3,
    statusCode: "0xc000006d",
    statusDetail: "0xc000006a",
  });
  const statusPresent = rule("authentication", { LogonType: 3, "Status|exists": true });
  const statusAbsent = rule("authentication", { LogonType: 3, "Status|exists": false });
  expect(matches(statusPresent, failure)).toBe(true);
  expect(matches(statusAbsent, failure)).toBe(false);
  const success = logonEvt({ logonTypeId: 3 });
  expect(matches(statusPresent, success)).toBe(false);
  expect(matches(statusAbsent, success)).toBe(true);

  const ipPresent = rule("authentication", { EventID: 4624, "IpAddress|exists": true });
  const ipAbsent = rule("authentication", { EventID: 4624, "IpAddress|exists": false });
  const hostPresent = rule("authentication", { EventID: 4624, "WorkstationName|exists": true });
  const hostAbsent = rule("authentication", { EventID: 4624, "WorkstationName|exists": false });
  expect(matches(ipPresent, logonEvt())).toBe(true);
  expect(matches(ipAbsent, logonEvt())).toBe(false);
  expect(matches(hostPresent, logonEvt())).toBe(true);
  expect(matches(hostAbsent, logonEvt())).toBe(false);
  const bare = logonEvt({ srcIp: null, srcHostname: null });
  expect(matches(ipPresent, bare)).toBe(false);
  expect(matches(ipAbsent, bare)).toBe(true);
  expect(matches(hostPresent, bare)).toBe(false);
  expect(matches(hostAbsent, bare)).toBe(true);
});

test("a block that negates an address is true on an absent address; requiring the address with exists: true keeps the rule silent", () => {
  const nonPublic = { "SourceIp|cidr": ["10.0.0.0/8", "192.168.0.0/16"] };
  const negated = parseRule(
    rawCategoryRule("network_connection", {
      inbound_rdp: { Initiated: "false", DestinationPort: 3389 },
      non_public_peer: nonPublic,
      condition: "inbound_rdp and not non_public_peer",
    }),
  );
  const required = parseRule(
    rawCategoryRule("network_connection", {
      inbound_rdp: { Initiated: "false", DestinationPort: 3389 },
      peer_present: { "SourceIp|exists": true },
      non_public_peer: nonPublic,
      condition: "inbound_rdp and peer_present and not non_public_peer",
    }),
  );
  // An absent address: `not non_public_peer` is true, so the negation alone fires ...
  expect(matches(negated, netEvt({ srcIp: null }))).toBe(true);
  // ... and the rule that requires the address does not.
  expect(matches(required, netEvt({ srcIp: null }))).toBe(false);
  expect(matches(required, netEvt({ srcIp: "unparsable" }))).toBe(false);
  // Controls: a public peer fires both, a private one neither.
  expect(matches(required, netEvt({ srcIp: "203.0.113.50" }))).toBe(true);
  expect(matches(negated, netEvt({ srcIp: "192.168.1.20" }))).toBe(false);
  expect(matches(required, netEvt({ srcIp: "192.168.1.20" }))).toBe(false);
});

test("a list of ports is their OR, compared as integers", () => {
  const r = rule("network_connection", { DestinationPort: [22, 445, 3389] });
  for (const dstPort of [22, 445, 3389]) {
    expect(matches(r, netEvt({ dstPort })), String(dstPort)).toBe(true);
  }
  for (const dstPort of [0, 23, 3390, 5985]) {
    expect(matches(r, netEvt({ dstPort })), String(dstPort)).toBe(false);
  }
  const source = rule("network_connection", { SourcePort: 0 });
  expect(matches(source, netEvt({ srcPort: 0 }))).toBe(true);
  expect(matches(source, netEvt({ srcPort: 51515 }))).toBe(false);
});

test("a list of logon types is their OR; EventID reads the outcome", () => {
  const r = rule("authentication", { LogonType: [3, 8] });
  expect(matches(r, logonEvt({ logonTypeId: 3 }))).toBe(true);
  expect(matches(r, logonEvt({ logonTypeId: 8 }))).toBe(true);
  for (const logonTypeId of [2, 9, 10, 99]) {
    expect(matches(r, logonEvt({ logonTypeId })), String(logonTypeId)).toBe(false);
  }
  const success = rule("authentication", { EventID: 4624 });
  const failure = rule("authentication", { EventID: 4625 });
  expect(matches(success, logonEvt({ statusId: 1 }))).toBe(true);
  expect(matches(failure, logonEvt({ statusId: 1 }))).toBe(false);
  expect(matches(failure, logonEvt({ statusId: 2 }))).toBe(true);
  // A status the agent never writes is no outcome: EventID is absent.
  expect(matches(success, logonEvt({ statusId: 0 }))).toBe(false);
  expect(matches(failure, logonEvt({ statusId: 0 }))).toBe(false);
});
