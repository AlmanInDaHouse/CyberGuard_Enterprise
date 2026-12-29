import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test } from "vitest";
import { loadRules, parseRule } from "../src/detect/engine.js";
import { UnsupportedRuleError } from "../src/detect/errors.js";
import { rawCategoryRule } from "./helpers/eval.js";

// SPEC-030 v1det_ac_003 — the loader (§Data contracts §3, §4 and §5). A rule of each
// new category, using every field of its vocabulary, loads; each refusal happens at
// load, with UnsupportedRuleError, and its detail names the construct.

const NET = "network_connection";
const AUTH = "authentication";

/** The detail of the UnsupportedRuleError parsing `raw` throws; fails if it loads. */
function refusal(raw: unknown): string {
  try {
    parseRule(raw);
  } catch (err) {
    if (err instanceof UnsupportedRuleError) return err.detail;
    throw err;
  }
  throw new Error("expected an UnsupportedRuleError, but the rule loaded");
}

/** A rule of `category` whose one block, `probe`, is `block`. */
function oneBlock(category: string, block: Record<string, unknown>): unknown {
  return rawCategoryRule(category, { probe: block, condition: "probe" });
}

test("a network_connection rule using every field of its vocabulary loads", () => {
  const rule = parseRule(
    rawCategoryRule(NET, {
      selection: {
        Initiated: "false",
        SourceIp: "203.0.113.50",
        SourcePort: 51515,
        "DestinationIp|cidr": ["10.0.0.0/8", "fd00::/8"],
        DestinationPort: [22, 3389],
        Protocol: "tcp",
      },
      condition: "selection",
    }),
  );
  expect(rule.logsourceCategory).toBe(NET);
  expect(rule.blocks[0]?.fields.map((f) => f.field)).toEqual([
    "Initiated",
    "SourceIp",
    "SourcePort",
    "DestinationIp",
    "DestinationPort",
    "Protocol",
  ]);
});

test("an authentication rule using every field of its vocabulary loads", () => {
  const rule = parseRule(
    rawCategoryRule(AUTH, {
      selection: {
        EventID: 4625,
        LogonType: [3, 10],
        Status: "0xC000006D",
        SubStatus: "0xc000006a",
        "IpAddress|cidr": ["198.51.100.0/24", "2001:db8::/32"],
        "WorkstationName|endswith": "-01",
        AuthenticationPackageName: "NTLM",
      },
      condition: "selection",
    }),
  );
  expect(rule.logsourceCategory).toBe(AUTH);
  expect(rule.blocks[0]?.fields.map((f) => f.field)).toEqual([
    "EventID",
    "LogonType",
    "Status",
    "SubStatus",
    "IpAddress",
    "WorkstationName",
    "AuthenticationPackageName",
  ]);
});

// SPEC-034 amends the Image case (§Data contracts §1): a network_connection rule reads Image, the
// process of its connection (corr_ac_002); an authentication rule still does not.
test("a field of another category is refused: Image in an authentication rule", () => {
  expect(refusal(oneBlock(AUTH, { "Image|endswith": "\\svchost.exe", EventID: 4624 }))).toMatch(
    /field "Image" in block "probe" is a "process_creation" field, not a "authentication" one/,
  );
  expect(refusal(oneBlock(AUTH, { SourceIp: "10.0.0.1", EventID: 4624 }))).toMatch(
    /field "SourceIp" in block "probe" is a "network_connection" field/,
  );
});

test("a logon's account is refused: TargetUserName, TargetUserSid, TargetDomainName", () => {
  for (const field of ["TargetUserName", "TargetUserSid", "TargetDomainName"]) {
    expect(refusal(oneBlock(AUTH, { EventID: 4624, [field]: "alice" })), field).toMatch(
      new RegExp(`field "${field}" in block "probe" names a logon's account`),
    );
  }
});

// SPEC-040 §Data contracts §1: a process_creation rule reads it (cmdrule_ac_001 to 005).
test("CommandLine is refused outside process_creation, whose field it is", () => {
  for (const category of [NET, AUTH]) {
    expect(refusal(oneBlock(category, { "CommandLine|contains": "alpha" })), category).toMatch(
      /field "CommandLine" in block "probe" is a "process_creation" field/,
    );
  }
});

test("a quoted number on a port, and an unquoted true on Initiated, are refused", () => {
  expect(refusal(oneBlock(NET, { DestinationPort: "3389" }))).toMatch(
    /value "3389" of port field "DestinationPort" in block "probe" is not a YAML integer/,
  );
  expect(refusal(oneBlock(NET, { Initiated: true, DestinationPort: 3389 }))).toMatch(
    /value true of flag field "Initiated" in block "probe" is not a YAML string/,
  );
});

/**
 * Load `rule.test` from a rule file whose one block, `probe`, has `field: <yamlValue>`,
 * written as YAML text: a YAML float of an integer's value parses to the same JS number,
 * so only the file tells `3389.0` from `3389`.
 */
function loadOneField(category: string, field: string, yamlValue: string): unknown {
  const dir = mkdtempSync(join(tmpdir(), "cg-v1det-ac-003-"));
  writeFileSync(
    join(dir, "test.yml"),
    [
      "id: rule.test",
      "title: Test rule",
      "level: medium",
      "logsource:",
      "  product: windows",
      `  category: ${category}`,
      "detection:",
      "  probe:",
      `    ${field}: ${yamlValue}`,
      "  condition: probe",
      "cg:",
      "  heuristic_score: 0.5",
      "  severity_id: 3",
      "  cg_detection_source: rule",
      "  cg_mitre:",
      "    tactics: [initial-access]",
      "    techniques: [T1133]",
      "",
    ].join("\n"),
  );
  return loadRules(dir);
}

/** The detail of the UnsupportedRuleError loading that file throws; fails if it loads. */
function fileRefusal(category: string, field: string, yamlValue: string): string {
  try {
    loadOneField(category, field, yamlValue);
  } catch (err) {
    if (err instanceof UnsupportedRuleError) return err.detail;
    throw err;
  }
  throw new Error("expected an UnsupportedRuleError, but the rule loaded");
}

test("a YAML float on a number or port field is refused, whatever its value", () => {
  for (const [category, field, type, value] of [
    [NET, "DestinationPort", "port", "3389.0"],
    [NET, "SourcePort", "port", "1e3"],
    [AUTH, "LogonType", "number", "10.0"],
    [AUTH, "EventID", "number", "4624.0"],
  ] as const) {
    expect(fileRefusal(category, field, value), `${field}: ${value}`).toMatch(
      new RegExp(
        `value ${value.replace(".", "\\.")} of ${type} field "${field}" in block "probe" is not a YAML integer`,
      ),
    );
  }
  // Control: the same values written as YAML integers load.
  expect(() => loadOneField(NET, "DestinationPort", "3389")).not.toThrow();
  expect(() => loadOneField(NET, "SourcePort", "1000")).not.toThrow();
  expect(() => loadOneField(AUTH, "LogonType", "10")).not.toThrow();
  expect(() => loadOneField(AUTH, "EventID", "4624")).not.toThrow();
});

test("a modifier the field's type does not allow is refused", () => {
  expect(refusal(oneBlock(NET, { "DestinationPort|endswith": 89 }))).toMatch(
    /modifier "endswith" is not allowed on port field "DestinationPort" in block "probe"/,
  );
  expect(refusal(oneBlock(NET, { "SourceIp|endswith": ".50", DestinationPort: 3389 }))).toMatch(
    /modifier "endswith" is not allowed on address field "SourceIp" in block "probe"/,
  );
  expect(refusal(oneBlock(NET, { "Protocol|cidr": "10.0.0.0/8" }))).toMatch(
    /modifier "cidr" is not allowed on string field "Protocol" in block "probe"/,
  );
  expect(refusal(oneBlock("process_creation", { "Image|cidr": "10.0.0.0/8" }))).toMatch(
    /modifier "cidr" is not allowed on string field "Image" in block "probe"/,
  );
});

test("a value outside its field's range is refused: port 65536, LogonType 0 and 6, EventID 4648", () => {
  expect(refusal(oneBlock(NET, { DestinationPort: 65536 }))).toMatch(
    /value 65536 of port field "DestinationPort" in block "probe" is not a port \(0 to 65535\)/,
  );
  for (const logonType of [0, 6]) {
    expect(refusal(oneBlock(AUTH, { LogonType: logonType })), String(logonType)).toMatch(
      new RegExp(
        `value ${logonType} of number field "LogonType" in block "probe" is not a logon type the agent writes`,
      ),
    );
  }
  expect(refusal(oneBlock(AUTH, { EventID: 4648 }))).toMatch(
    /value 4648 of number field "EventID" in block "probe" is not 4624 or 4625/,
  );
});

test("a status code not in the agent's form is refused", () => {
  expect(refusal(oneBlock(AUTH, { EventID: 4625, Status: "0xC000006X" }))).toMatch(
    /value "0xC000006X" of code field "Status" in block "probe" is not a status code/,
  );
});

test("a cidr value with a bit set past its prefix, or an IPv4-mapped prefix, is refused", () => {
  expect(refusal(oneBlock(NET, { "SourceIp|cidr": "10.0.0.1/8", DestinationPort: 22 }))).toMatch(
    /value "10\.0\.0\.1\/8" of address field "SourceIp" in block "probe" has a bit set past its prefix length/,
  );
  expect(
    refusal(oneBlock(NET, { "SourceIp|cidr": "::ffff:10.0.0.0/104", DestinationPort: 22 })),
  ).toMatch(
    /value "::ffff:10\.0\.0\.0\/104" of address field "SourceIp" in block "probe" is IPv4-mapped/,
  );
});

test("an exists value that is not one boolean is refused", () => {
  for (const value of ["true", 1, [true], null]) {
    expect(
      refusal(oneBlock(NET, { "SourceIp|exists": value, DestinationPort: 22 })),
      JSON.stringify(value),
    ).toMatch(/exists on field "SourceIp" in block "probe" takes one YAML boolean/);
  }
});

test("a rule that tests no value is refused", () => {
  expect(refusal(oneBlock(NET, { "SourceIp|exists": true }))).toMatch(
    /condition "probe" is true when no block that tests a value matches/,
  );
});

test("a rule with nine blocks made only of exists is refused", () => {
  const detection: Record<string, unknown> = { selection: { DestinationPort: 22 } };
  const names: string[] = [];
  for (let i = 0; i < 9; i += 1) {
    detection[`present_${i}`] = { "SourceIp|exists": true };
    names.push(`present_${i}`);
  }
  detection.condition = `selection and ${names.join(" and ")}`;
  expect(refusal(rawCategoryRule(NET, detection))).toMatch(
    /has 9 blocks made only of exists matchers \(more than eight\)/,
  );
  // Control: eight of them load.
  const eight: Record<string, unknown> = { selection: { DestinationPort: 22 } };
  for (const name of names.slice(0, 8)) eight[name] = { "SourceIp|exists": true };
  eight.condition = `selection and ${names.slice(0, 8).join(" and ")}`;
  expect(() => parseRule(rawCategoryRule(NET, eight))).not.toThrow();
});

test("a category none of the three, registry_event, is refused", () => {
  expect(refusal(oneBlock("registry_event", { "Image|endswith": "\\reg.exe" }))).toMatch(
    /unsupported logsource\.category "registry_event"/,
  );
});
