import { mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test } from "vitest";
import { parse, stringify } from "yaml";
import { loadRules, parseRule } from "../src/detect/engine.js";
import { UnsupportedRuleError } from "../src/detect/errors.js";
import { COMMAND_LINE_RULES, RULES_WINDOWS_DIR, readsLine } from "./helpers/detect.js";
import { rawRule } from "./helpers/eval.js";

// SPEC-016 rules_ac_001 — the loader contract (§Data contracts §1): each
// rejection happens at load and names the construct in the error's detail; the
// repo's rules load. SPEC-030 v1det_ac_008 amends the rule-set table to the 26
// rules of its §Data contracts §7 and adds §6's non-public list; SPEC-034
// corr_ac_008 to the 34 of its §Data contracts §6, with the list's private prefixes; SPEC-035
// rules3_ac_001 to the 46 of its §Data contracts §1; SPEC-040 cmdrule_ac_007 to those and the
// rules over the command line of its §Data contracts §4, whose rows are helpers/detect.ts's.

const SELECTION = { selection: { "Image|endswith": ["\\a.exe"] }, condition: "selection" };
const CG = {
  heuristic_score: 0.9,
  severity_id: 4,
  cg_detection_source: "rule",
  cg_mitre: { tactics: ["execution"], techniques: ["T1059.001"] },
};

/** A raw rule whose `cg` block is CG with `over` applied (an `undefined` value drops the key). */
function withCg(over: Record<string, unknown>): unknown {
  const cg: Record<string, unknown> = { ...CG, ...over };
  for (const [key, value] of Object.entries(cg)) {
    if (value === undefined) delete cg[key];
  }
  return rawRule(SELECTION, { cg });
}

function withMitre(tactics: string[], techniques: string[]): unknown {
  return withCg({ cg_mitre: { tactics, techniques } });
}

/** The UnsupportedRuleError `fn` throws; fails the test if it throws nothing or something else. */
function rejection(fn: () => unknown): UnsupportedRuleError {
  try {
    fn();
  } catch (err) {
    if (err instanceof UnsupportedRuleError) return err;
    throw err;
  }
  throw new Error("expected an UnsupportedRuleError, but the rule was accepted");
}

const parseDetail = (raw: unknown): string => rejection(() => parseRule(raw)).detail;

/** A fresh rules directory holding `files` (file name → rule document). */
function rulesDir(files: Record<string, unknown>): string {
  const dir = mkdtempSync(join(tmpdir(), "cg-rules-ac-001-"));
  for (const [name, doc] of Object.entries(files)) {
    writeFileSync(join(dir, name), stringify(doc));
  }
  return dir;
}

test("an id that does not match ^rule\\.[a-z0-9_]+$ is rejected", () => {
  for (const id of ["rule.Office", "office_spawns", "rule.a-b", "rule."]) {
    expect(parseDetail(rawRule(SELECTION, { id }))).toMatch(`id "${id}" does not match`);
  }
});

test("in loadRules, an id other than rule.<file name> is rejected", () => {
  const dir = rulesDir({ "foo.yml": rawRule(SELECTION, { id: "rule.bar" }) });
  expect(rejection(() => loadRules(dir)).detail).toMatch(
    'rule file "foo.yml": id "rule.bar" does not match its file name (expected "rule.foo")',
  );
});

test("in loadRules, an id already loaded is rejected", () => {
  const rule = rawRule(SELECTION, { id: "rule.foo" });
  const dir = rulesDir({ "foo.yml": rule, "foo.yaml": rule });
  expect(rejection(() => loadRules(dir)).detail).toMatch('id "rule.foo" is already loaded');
});

test("loadRules names the file of a rejected rule", () => {
  const bad = rawRule(SELECTION, {
    id: "rule.bad",
    logsource: { product: "linux", category: "process_creation" },
  });
  const dir = rulesDir({ "bad.yml": bad });
  expect(rejection(() => loadRules(dir)).detail).toMatch(
    /^rule file "bad\.yml": logsource\.product/,
  );
});

test("a logsource.product other than windows is rejected", () => {
  const linux = rawRule(SELECTION, {
    logsource: { product: "linux", category: "process_creation" },
  });
  expect(parseDetail(linux)).toMatch('logsource.product "linux" is not supported');
  const missing = rawRule(SELECTION, { logsource: { category: "process_creation" } });
  expect(parseDetail(missing)).toMatch("logsource.product missing is not supported");
});

test("a level outside the five Sigma levels is rejected", () => {
  expect(parseDetail(rawRule(SELECTION, { level: "severe" }))).toMatch(
    'level "severe" is not one of',
  );
});

test("a cg.severity_id other than the OCSF value of the level is rejected", () => {
  expect(parseDetail(withCg({ severity_id: 3 }))).toMatch(
    'cg.severity_id 3 does not match level "high" (OCSF severity_id 4)',
  );
  expect(parseDetail(rawRule(SELECTION, { level: "critical" }))).toMatch(
    'cg.severity_id 4 does not match level "critical"',
  );
  // Control: every level with its OCSF value loads.
  const pairs: Array<[string, number]> = [
    ["informational", 1],
    ["low", 2],
    ["medium", 3],
    ["high", 4],
    ["critical", 5],
  ];
  for (const [level, severity_id] of pairs) {
    expect(() =>
      parseRule(rawRule(SELECTION, { level, cg: { ...CG, severity_id } })),
    ).not.toThrow();
  }
});

test("a missing cg.cg_detection_source, or any value but rule, is rejected", () => {
  expect(parseDetail(withCg({ cg_detection_source: undefined }))).toMatch(
    "cg.cg_detection_source missing is not supported",
  );
  for (const source of ["ml", "hybrid", "Rule"]) {
    expect(parseDetail(withCg({ cg_detection_source: source }))).toMatch(
      `cg.cg_detection_source "${source}" is not supported`,
    );
  }
});

test("an unknown key in cg or in cg_mitre is rejected", () => {
  expect(parseDetail(withCg({ detection_source: "rule" }))).toMatch(
    /^cg: Unrecognized key\(s\) in object: 'detection_source'/,
  );
  expect(
    parseDetail(
      withCg({
        cg_mitre: { tactics: ["execution"], techniques: ["T1059.001"], groups: ["G0001"] },
      }),
    ),
  ).toMatch(/^cg\.cg_mitre: Unrecognized key\(s\) in object: 'groups'/);
});

test("a tactic outside the fourteen ATT&CK Enterprise tactics is rejected", () => {
  for (const tactic of ["TA0002", "initial_access", "Execution", "evasion"]) {
    expect(parseDetail(withMitre([tactic], ["T1059.001"]))).toMatch(
      `cg.cg_mitre.tactics "${tactic}" is not a MITRE ATT&CK Enterprise tactic name`,
    );
  }
});

test("a malformed technique id is rejected", () => {
  for (const technique of ["T59", "t1059.001", "T1059.1", "T1059.0011", "TA0002"]) {
    expect(parseDetail(withMitre(["execution"], [technique]))).toMatch(
      `cg.cg_mitre.techniques "${technique}" does not match`,
    );
  }
});

test("a repeated tactic or technique is rejected", () => {
  expect(parseDetail(withMitre(["execution", "execution"], ["T1059.001"]))).toMatch(
    'cg.cg_mitre.tactics "execution" is repeated',
  );
  expect(parseDetail(withMitre(["execution"], ["T1059.001", "T1059.001"]))).toMatch(
    'cg.cg_mitre.techniques "T1059.001" is repeated',
  );
});

test("a value containing an escaped backslash (\\\\) is rejected", () => {
  const detection = { selection: { "Image|contains": ["\\\\temp\\\\"] }, condition: "selection" };
  expect(parseDetail(rawRule(detection))).toMatch(
    /field "Image" in block "selection" value .* contains "\\\\" \(Sigma reads it as one escaped backslash/,
  );
});

test("a condition that is true when every block is false is rejected", () => {
  const filter = { "Image|endswith": ["\\b.exe"] };
  const notFilter = { filter, condition: "not filter" };
  expect(parseDetail(rawRule(notFilter))).toMatch(
    'condition "not filter" is true when no block matches',
  );
  const orNot = { ...SELECTION, filter, condition: "selection or not filter" };
  expect(parseDetail(rawRule(orNot))).toMatch(
    'condition "selection or not filter" is true when no block matches',
  );
  // Control: a condition that needs a block to match loads.
  const andNot = { ...SELECTION, filter, condition: "selection and not filter" };
  expect(() => parseRule(rawRule(andNot))).not.toThrow();
});

test("the repo's rules load, each with the id of its file name", () => {
  const rules = loadRules(RULES_WINDOWS_DIR);
  const files = readdirSync(RULES_WINDOWS_DIR).filter(
    (f) => f.endsWith(".yml") || f.endsWith(".yaml"),
  );
  expect(rules.length).toBeGreaterThan(0);
  expect(rules.map((r) => r.id).sort()).toEqual(
    files.map((f) => `rule.${f.replace(/\.ya?ml$/, "")}`).sort(),
  );
});

// SPEC-030 §Data contracts §7, the v1 rule set (v1det_ac_008, amending SPEC-016
// §Data contracts §2): id, category, level → severity_id, heuristic_score, tactics,
// techniques. Rules 0 to 9 are SPEC-016's; P1 to P11, N5 and L4 to L7 follow.
const RULE_SET: Array<[string, string, string, number, number, string[], string[]]> = [
  [
    "rule.office_spawns_script_host",
    "process_creation",
    "high",
    4,
    0.9,
    ["execution", "initial-access"],
    ["T1059.001", "T1566.001"],
  ],
  [
    "rule.office_spawns_lolbin",
    "process_creation",
    "high",
    4,
    0.8,
    ["execution", "defense-evasion"],
    ["T1204.002", "T1218"],
  ],
  [
    "rule.script_host_spawns_powershell",
    "process_creation",
    "high",
    4,
    0.75,
    ["execution", "defense-evasion"],
    ["T1059.001", "T1059.005", "T1218.005"],
  ],
  [
    "rule.staged_payload_execution",
    "process_creation",
    "high",
    4,
    0.8,
    ["execution", "initial-access"],
    ["T1204.002", "T1566.001"],
  ],
  [
    "rule.deceptive_executable_name",
    "process_creation",
    "high",
    4,
    0.85,
    ["execution", "defense-evasion"],
    ["T1204.002", "T1036.002", "T1036.007"],
  ],
  [
    "rule.system_binary_masquerading",
    "process_creation",
    "high",
    4,
    0.8,
    ["defense-evasion"],
    ["T1036.005"],
  ],
  [
    "rule.exec_from_suspicious_folder",
    "process_creation",
    "medium",
    3,
    0.6,
    ["defense-evasion"],
    ["T1036"],
  ],
  [
    "rule.exec_from_startup_folder",
    "process_creation",
    "medium",
    3,
    0.7,
    ["persistence"],
    ["T1547.001"],
  ],
  [
    "rule.psexec_like_service",
    "process_creation",
    "medium",
    3,
    0.6,
    ["execution", "lateral-movement"],
    ["T1569.002", "T1021.002"],
  ],
  [
    "rule.credential_theft_tool",
    "process_creation",
    "critical",
    5,
    0.9,
    ["credential-access"],
    ["T1003.001", "T1555", "T1558"],
  ],
  [
    "rule.uac_bypass_helper_spawns_child",
    "process_creation",
    "high",
    4,
    0.8,
    ["privilege-escalation", "defense-evasion"],
    ["T1548.002"],
  ],
  [
    "rule.web_or_db_server_spawns_shell",
    "process_creation",
    "high",
    4,
    0.75,
    ["persistence", "initial-access", "execution"],
    ["T1505.003", "T1190", "T1059.003"],
  ],
  [
    "rule.remote_execution_parent_spawns_shell",
    "process_creation",
    "medium",
    3,
    0.55,
    ["execution", "lateral-movement"],
    ["T1047", "T1021.006"],
  ],
  [
    "rule.browser_or_reader_spawns_shell",
    "process_creation",
    "medium",
    3,
    0.6,
    ["execution", "initial-access"],
    ["T1203", "T1189"],
  ],
  [
    "rule.backup_destruction_binary_from_script_parent",
    "process_creation",
    "medium",
    3,
    0.5,
    ["impact"],
    ["T1490"],
  ],
  [
    "rule.anti_forensics_binary_from_remote_parent",
    "process_creation",
    "medium",
    3,
    0.55,
    ["defense-evasion", "impact"],
    ["T1070.001", "T1070.004", "T1485"],
  ],
  [
    "rule.offensive_discovery_tool_names",
    "process_creation",
    "medium",
    3,
    0.55,
    ["discovery"],
    ["T1087.002", "T1482", "T1018", "T1046"],
  ],
  [
    "rule.credential_dumping_dual_use_tools",
    "process_creation",
    "medium",
    3,
    0.5,
    ["credential-access"],
    ["T1003.001", "T1003.003"],
  ],
  [
    "rule.exfiltration_and_tunnel_tool_names",
    "process_creation",
    "medium",
    3,
    0.5,
    ["exfiltration", "command-and-control"],
    ["T1567.002", "T1572", "T1090"],
  ],
  [
    "rule.script_host_spawns_lolbin",
    "process_creation",
    "medium",
    3,
    0.6,
    ["execution", "defense-evasion"],
    ["T1218", "T1059.005", "T1059.007"],
  ],
  [
    "rule.script_host_spawns_persistence_tool",
    "process_creation",
    "medium",
    3,
    0.5,
    ["persistence"],
    ["T1053.005", "T1543.003", "T1547.001"],
  ],
  [
    "rule.inbound_remote_admin_from_public_ip",
    "network_connection",
    "medium",
    3,
    0.6,
    ["initial-access", "lateral-movement"],
    ["T1133", "T1021.001", "T1021.002", "T1021.004", "T1021.006"],
  ],
  [
    "rule.rdp_logon_from_public_ip",
    "authentication",
    "high",
    4,
    0.7,
    ["initial-access", "lateral-movement"],
    ["T1021.001", "T1133", "T1078"],
  ],
  [
    "rule.network_logon_from_public_ip",
    "authentication",
    "medium",
    3,
    0.6,
    ["initial-access"],
    ["T1078", "T1133"],
  ],
  [
    "rule.logon_attempt_on_locked_out_account",
    "authentication",
    "medium",
    3,
    0.5,
    ["credential-access"],
    ["T1110"],
  ],
  [
    "rule.new_credentials_logon",
    "authentication",
    "medium",
    3,
    0.5,
    ["defense-evasion", "lateral-movement"],
    ["T1550.002", "T1134.003"],
  ],
  // SPEC-034 §Data contracts §6 (corr_ac_008): N1 to N4, N6 and L1 to L3.
  [
    "rule.lolbin_or_script_host_outbound_public",
    "network_connection",
    "medium",
    3,
    0.65,
    ["command-and-control", "defense-evasion"],
    ["T1105", "T1218", "T1071.001"],
  ],
  [
    "rule.office_outbound_nonweb_port_public",
    "network_connection",
    "medium",
    3,
    0.6,
    ["command-and-control", "credential-access"],
    ["T1571", "T1187"],
  ],
  [
    "rule.outbound_to_c2_typical_port",
    "network_connection",
    "low",
    2,
    0.35,
    ["command-and-control"],
    ["T1571", "T1090.003"],
  ],
  [
    "rule.remote_admin_port_from_unexpected_process",
    "network_connection",
    "low",
    2,
    0.4,
    ["lateral-movement"],
    ["T1021.001", "T1021.002", "T1021.006"],
  ],
  [
    "rule.internal_host_sweep",
    "network_connection",
    "medium",
    3,
    0.5,
    ["discovery"],
    ["T1046", "T1018"],
  ],
  [
    "rule.failed_logon_burst_from_source",
    "authentication",
    "medium",
    3,
    0.55,
    ["credential-access"],
    ["T1110.001"],
  ],
  [
    "rule.password_spray_from_source",
    "authentication",
    "medium",
    3,
    0.6,
    ["credential-access"],
    ["T1110.003"],
  ],
  [
    "rule.logon_success_after_failures",
    "authentication",
    "medium",
    3,
    0.65,
    ["credential-access", "initial-access"],
    ["T1110", "T1078"],
  ],
  // SPEC-035 §Data contracts §1 (rules3_ac_001): A1 to A12.
  [
    "rule.proxy_binary_spawns_shell",
    "process_creation",
    "medium",
    3,
    0.6,
    ["defense-evasion", "execution"],
    ["T1218.011", "T1218.010", "T1218.001", "T1218.005", "T1220"],
  ],
  [
    "rule.mmc_spawns_shell",
    "process_creation",
    "medium",
    3,
    0.5,
    ["lateral-movement", "execution"],
    ["T1021.003", "T1218.014"],
  ],
  [
    "rule.office_or_script_host_spawns_compiler",
    "process_creation",
    "medium",
    3,
    0.5,
    ["defense-evasion"],
    ["T1027.004"],
  ],
  [
    "rule.office_or_hta_spawns_discovery_command",
    "process_creation",
    "medium",
    3,
    0.55,
    ["discovery"],
    ["T1033", "T1082", "T1016", "T1087"],
  ],
  [
    "rule.office_or_reader_spawns_from_user_writable_folder",
    "process_creation",
    "medium",
    3,
    0.6,
    ["execution", "command-and-control"],
    ["T1204.002", "T1105"],
  ],
  [
    "rule.browser_launches_downloaded_executable",
    "process_creation",
    "low",
    2,
    0.3,
    ["execution", "initial-access"],
    ["T1204.002", "T1189"],
  ],
  [
    "rule.exec_from_archive_temp_folder",
    "process_creation",
    "low",
    2,
    0.4,
    ["execution", "defense-evasion"],
    ["T1204.002", "T1553.005"],
  ],
  [
    "rule.remote_access_tool_execution",
    "process_creation",
    "low",
    2,
    0.35,
    ["command-and-control"],
    ["T1219"],
  ],
  [
    "rule.powershell_outbound_nonweb_port_public",
    "network_connection",
    "medium",
    3,
    0.55,
    ["execution", "command-and-control"],
    ["T1059.001", "T1571", "T1095"],
  ],
  [
    "rule.non_network_binary_outbound_public",
    "network_connection",
    "medium",
    3,
    0.6,
    ["defense-evasion", "command-and-control"],
    ["T1055", "T1071"],
  ],
  [
    "rule.outbound_smb_to_public_ip",
    "network_connection",
    "medium",
    3,
    0.5,
    ["credential-access", "exfiltration"],
    ["T1187", "T1048"],
  ],
  [
    "rule.failed_logon_restricted_account",
    "authentication",
    "medium",
    3,
    0.5,
    ["initial-access", "defense-evasion"],
    ["T1078"],
  ],
];

test("cmdrule_ac_007: the forty-six rules of the v1 rule set, wave 2 and wave A, and those over the command line load, with the tables' category, level, severity, score and ATT&CK mapping", () => {
  const rules = loadRules(RULES_WINDOWS_DIR);
  expect(RULE_SET).toHaveLength(46);
  const table = [
    ...RULE_SET,
    ...COMMAND_LINE_RULES.map(([id, ...row]) => [id, "process_creation", ...row] as const),
  ];
  expect(rules.map((r) => r.id).sort()).toEqual(table.map(([id]) => id).sort());
  // The rules that read the line are SPEC-040's, and no other.
  expect(
    rules
      .filter(readsLine)
      .map((r) => r.id)
      .sort(),
  ).toEqual(COMMAND_LINE_RULES.map(([id]) => id).sort());
  for (const [id, category, level, severityId, score, tactics, techniques] of table) {
    const rule = rules.find((r) => r.id === id);
    expect(rule, id).toBeDefined();
    expect(rule?.logsourceCategory, id).toBe(category);
    expect(rule?.level, id).toBe(level);
    expect(rule?.severityId, id).toBe(severityId);
    expect(rule?.heuristicScore, id).toBe(score);
    expect(rule?.cgMitre.tactics, id).toEqual(tactics);
    expect(rule?.cgMitre.techniques, id).toEqual(techniques);
  }
});

// SPEC-030 §Data contracts §6: the non-public list, the same in each rule that tests
// for a public address, written as its cidr values, in this order.
const NON_PUBLIC = [
  "0.0.0.0/8",
  "10.0.0.0/8",
  "100.64.0.0/10",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "::/128",
  "::1/128",
  "fc00::/7",
  "fe80::/10",
];

// SPEC-034 §Data contracts §6: its private prefixes, the seven of the list that are RFC 1918,
// 6598, link-local and unique-local, in the list's order; and L1's loopback.
const PRIVATE = [
  "10.0.0.0/8",
  "100.64.0.0/10",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "fc00::/7",
  "fe80::/10",
];
const LOOPBACK = ["127.0.0.0/8", "::1/128"];

test("the nine rules that test a public address carry the non-public list, the two that test a private one its private prefixes, the same in each", () => {
  const publicAddressRules = [
    "inbound_remote_admin_from_public_ip",
    "rdp_logon_from_public_ip",
    "network_logon_from_public_ip",
    "lolbin_or_script_host_outbound_public",
    "office_outbound_nonweb_port_public",
    "outbound_to_c2_typical_port",
    // SPEC-035 §Data contracts §1 (rules3_ac_001): A9 to A11.
    "powershell_outbound_nonweb_port_public",
    "non_network_binary_outbound_public",
    "outbound_smb_to_public_ip",
  ];
  const privateAddressRules = ["remote_admin_port_from_unexpected_process", "internal_host_sweep"];
  const lists = new Map<string, unknown[]>();
  for (const file of readdirSync(RULES_WINDOWS_DIR).filter((f) => /\.ya?ml$/.test(f))) {
    const doc = parse(readFileSync(join(RULES_WINDOWS_DIR, file), "utf-8")) as {
      detection: Record<string, unknown>;
    };
    for (const block of Object.values(doc.detection)) {
      if (block === null || typeof block !== "object") continue;
      for (const [key, values] of Object.entries(block)) {
        if (key.endsWith("|cidr")) lists.set(file.replace(/\.ya?ml$/, ""), values as unknown[]);
      }
    }
  }
  expect([...lists.keys()].sort()).toEqual(
    [...publicAddressRules, ...privateAddressRules, "failed_logon_burst_from_source"].sort(),
  );
  for (const name of publicAddressRules) {
    expect(lists.get(name), name).toEqual(NON_PUBLIC);
  }
  for (const name of privateAddressRules) {
    expect(lists.get(name), name).toEqual(PRIVATE);
  }
  expect(lists.get("failed_logon_burst_from_source")).toEqual(LOOPBACK);
  // The private prefixes are the non-public list's, in its order.
  expect(NON_PUBLIC.filter((p) => PRIVATE.includes(p))).toEqual(PRIVATE);
});
