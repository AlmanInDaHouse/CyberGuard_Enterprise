import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { type Document, isAlias, isMap, isScalar, isSeq, parseDocument } from "yaml";
import { z } from "zod";
import {
  type IpAddress,
  type IpPrefix,
  hasHostBits,
  hostPrefix,
  inPrefix,
  isIpv4Mapped,
  parseAddress,
} from "./address.js";
import { FoldedLine, LineValue, commandLineValueRefusal } from "./command-line.js";
import { IDENTIFIER_RE, RESERVED_WORDS, evaluateCondition, parseCondition } from "./condition.js";
import { UnsupportedRuleError } from "./errors.js";
import type {
  CorrelationType,
  NormalizedEvent,
  NormalizedLogonEvent,
  NormalizedNetworkEvent,
  NormalizedProcessEvent,
  RuleMatch,
  SigmaBlock,
  SigmaCategory,
  SigmaCorrelation,
  SigmaFieldMatcher,
  SigmaFieldType,
  SigmaModifier,
  SigmaRule,
  TextModifier,
} from "./types.js";

// SPEC-015 / SPEC-016 / SPEC-030 — the generalized Sigma-subset rule evaluator and
// its loader. Loads the `*.yml` / `*.yaml` rules directly under rules/windows/ (the
// loader does not recurse), validates each against the SPEC-015 §Scope subset, as
// SPEC-030 §Data contracts §3 and §4 widen it, and the loader contract of SPEC-016
// §Data contracts §1 and SPEC-030 §5, and evaluates normalized events against them.
// The subset:
//   - three logsource categories, each with its class and its fields (SPEC-030 §3):
//     process_creation (class 1007: Image, ParentImage, CommandLine),
//     network_connection (class 4001: Initiated, SourceIp, SourcePort, DestinationIp,
//     DestinationPort, Protocol) and authentication (class 3002: EventID, LogonType,
//     Status, SubStatus, IpAddress, WorkstationName, AuthenticationPackageName).
//     User is rejected (SPEC-040 §Out of scope), and so is a logon's account
//     (TargetUserName, TargetUserSid, TargetDomainName).
//   - each field has a type, which sets its values and its modifiers (§4): a string
//     takes exact match (no modifier), endswith, startswith and contains, all
//     case-insensitive; a flag, a number, a port and a code exact match; an address
//     exact match and cidr; every type `exists`, but the line, which takes contains and
//     contains|all alone (SPEC-040 §Data contracts §2). An explicit `|exact` is rejected
//     (Sigma has none).
//   - one or more named detection blocks (a block is the AND of its fields; a
//     field is the OR of its values) combined by a boolean `condition` over
//     and / or / not / parentheses (parsed by ./condition.js).
// The loader contract, on top of the subset:
//   - `id` is `rule.<file name without extension>` (`^rule\.[a-z0-9_]+$`), and
//     no two files carry the same id;
//   - `logsource.product` is `windows`;
//   - `level` is informational / low / medium / high / critical, and
//     `cg.severity_id` is its OCSF value (1–5);
//   - `cg` holds only heuristic_score, severity_id, cg_detection_source and
//     cg_mitre (tactics, techniques); cg_detection_source is always `rule`
//     (ADR-0012 §Compliance); tactics are ATT&CK Enterprise tactic names and
//     techniques TNNNN[.NNN], none repeated;
//   - no value contains `\\` (one escaped backslash in Sigma; values are
//     matched literally here);
//   - the rule tests a value: its condition is false whenever every block that
//     holds a matcher other than `exists` is false, whatever the blocks made only of
//     `exists` matchers are (at most eight of them). With none, this is SPEC-016's
//     check: a rule must need at least one block to match.
// SPEC-034 widens it: a network_connection rule reads `Image`, the image of its
// connection's process (§Data contracts §1), and a network_connection or authentication
// rule may carry a top-level `correlation` block (§2), which the loader validates whole:
// its type, one to three group-by fields of the correlation vocabulary (the category's
// fields but Image, and ProcessId or TargetUserName), a timespan of 10 s to 1 h, a gte
// from 2 to 1000, value_count's field, temporal_ordered's two-step sequence, no other
// key. A correlation rule raises no alert per event: its `detection` selects what it
// counts, and correlate.ts counts it.
// SPEC-040 widens it: a process_creation rule reads `CommandLine`, the process's line folded
// to one form (./command-line.js, §Data contracts §1). A line that is not known, or empty, is
// absent, and the loader makes sure that no rule that reads the line fires on it (§3): with
// every block that holds a CommandLine matcher false, the condition is false whatever the
// other blocks are, at most eight of them.
// Anything outside is REJECTED at load (UnsupportedRuleError naming the
// construct): a security evaluator that silently accepts a rule it cannot
// evaluate is worse than one that does not detect. The SPEC-006 MVP rule
// (rules/windows/office_spawns_script_host.yml) is valid under all three and
// evaluates identically.
//
// evaluateRule dispatches by the event's class and activity (SPEC-030 §Operational
// §1) and returns a RuleMatch; it does NOT score (scorer) or assemble/persist the
// alert (alerts).

// `UnsupportedRuleError` lives in ./errors.js; re-exported here so existing
// imports from ./engine.js keep working unchanged.
export { UnsupportedRuleError };

/** What a field reads from an event: a string, a number, a parsed address, or null when absent. */
type PlainValue = string | number | IpAddress | null;

/** The same, or a process's folded line (SPEC-040 §Data contracts §1). */
type FieldValue = PlainValue | FoldedLine;

/** A field of a category's vocabulary: its type, how it reads an event, and the integers it admits. */
interface FieldSpec<E, V extends FieldValue = PlainValue> {
  type: SigmaFieldType;
  read: (event: E) => V;
  /** For a number field, the values a rule may test and how an error names them. */
  allowed?: { values: ReadonlySet<number>; describe: string };
}

/** The view of a field the loader needs, whatever its class. */
type FieldDef = Pick<FieldSpec<never>, "type" | "allowed">;

/** A string column's value, or null when it is '' (SPEC-030 §Data contracts §3). */
const nonEmpty = (value: string | null): string | null =>
  value === null || value === "" ? null : value;

/**
 * Each event's folded line, made when the first matcher of a loaded rule reads it, once for the
 * whole rule set, and dropped with the event (SPEC-040 §Data contracts §1, §Operational §2).
 */
const foldedLines = new WeakMap<NormalizedProcessEvent, FoldedLine | null>();

function foldedLine(event: NormalizedProcessEvent): FoldedLine | null {
  if (event.commandLine === null) return null;
  let folded = foldedLines.get(event);
  if (folded === undefined) {
    folded = FoldedLine.of(event.commandLine);
    foldedLines.set(event, folded);
  }
  return folded;
}

/** SPEC-030 §Data contracts §3, `process_creation`, and SPEC-040's CommandLine. */
const PROCESS_FIELDS: ReadonlyMap<string, FieldSpec<NormalizedProcessEvent, FieldValue>> = new Map<
  string,
  FieldSpec<NormalizedProcessEvent, FieldValue>
>([
  ["Image", { type: "string", read: (e) => nonEmpty(e.imageFileName) }],
  ["ParentImage", { type: "string", read: (e) => nonEmpty(e.parentImage) }],
  ["CommandLine", { type: "line", read: foldedLine }],
]);

/** SPEC-030 §Data contracts §3, `network_connection`: the initiator is the source (ADR-0018 §4). */
const NETWORK_FIELDS: ReadonlyMap<string, FieldSpec<NormalizedNetworkEvent>> = new Map<
  string,
  FieldSpec<NormalizedNetworkEvent>
>([
  [
    "Initiated",
    {
      type: "flag",
      read: (e) =>
        e.direction === "outbound" ? "true" : e.direction === "inbound" ? "false" : null,
    },
  ],
  ["SourceIp", { type: "address", read: (e) => parseAddress(e.srcIp) }],
  ["SourcePort", { type: "port", read: (e) => e.srcPort }],
  ["DestinationIp", { type: "address", read: (e) => parseAddress(e.dstIp) }],
  ["DestinationPort", { type: "port", read: (e) => e.dstPort }],
  ["Protocol", { type: "string", read: (e) => nonEmpty(e.protocol) }],
  // SPEC-034 §Data contracts §1: the image of the Launch of the connection's process,
  // absent when it does not resolve.
  ["Image", { type: "string", read: (e) => nonEmpty(e.image) }],
]);

/** SPEC-020 §Operational §4: the logon types the agent writes. */
const LOGON_TYPES: ReadonlySet<number> = new Set([1, 2, 3, 4, 5, 7, 8, 9, 10, 11, 12, 13, 99]);

/** SPEC-030 §Data contracts §3, `authentication`: Windows Security's names for a logon's fields. */
const LOGON_FIELDS: ReadonlyMap<string, FieldSpec<NormalizedLogonEvent>> = new Map<
  string,
  FieldSpec<NormalizedLogonEvent>
>([
  [
    "EventID",
    {
      type: "number",
      read: (e) => (e.statusId === 1 ? 4624 : e.statusId === 2 ? 4625 : null),
      allowed: { values: new Set([4624, 4625]), describe: "4624 or 4625" },
    },
  ],
  [
    "LogonType",
    {
      type: "number",
      read: (e) => e.logonTypeId,
      allowed: {
        values: LOGON_TYPES,
        describe: `a logon type the agent writes (${[...LOGON_TYPES].join(", ")})`,
      },
    },
  ],
  ["Status", { type: "code", read: (e) => nonEmpty(e.statusCode) }],
  ["SubStatus", { type: "code", read: (e) => nonEmpty(e.statusDetail) }],
  ["IpAddress", { type: "address", read: (e) => parseAddress(e.srcIp) }],
  ["WorkstationName", { type: "string", read: (e) => nonEmpty(e.srcHostname) }],
  ["AuthenticationPackageName", { type: "string", read: (e) => nonEmpty(e.authProtocol) }],
]);

/** logsource.category → its fields (SPEC-030 §Data contracts §3). */
const CATEGORY_FIELDS: Readonly<Record<SigmaCategory, ReadonlyMap<string, FieldDef>>> = {
  process_creation: PROCESS_FIELDS,
  network_connection: NETWORK_FIELDS,
  authentication: LOGON_FIELDS,
};

/** Fields that name a logon's account: no rule reads them in v1 (SPEC-030 §Open questions 3). */
const ACCOUNT_FIELDS: ReadonlySet<string> = new Set([
  "TargetUserName",
  "TargetUserSid",
  "TargetDomainName",
]);

/**
 * A logon's user name as Windows writes it for no account: `-`, and `<withheld>`, which the
 * agent writes for a failure whose code names no existing account (SPEC-034 §Data contracts
 * §2). With '' they make TargetUserName absent.
 */
const ABSENT_USER_NAMES: ReadonlySet<string> = new Set(["", "-", "<withheld>"]);

/**
 * SPEC-034 §Data contracts §2, the fields a correlation groups by or counts in a
 * `network_connection` rule: the category's but Image, whose window rows are not joined to
 * their process, and ProcessId, the actor's pid.
 */
const NETWORK_CORRELATION_FIELDS: ReadonlyMap<string, FieldSpec<NormalizedNetworkEvent>> = new Map<
  string,
  FieldSpec<NormalizedNetworkEvent>
>([
  ...[...NETWORK_FIELDS].filter(([field]) => field !== "Image"),
  ["ProcessId", { type: "number", read: (e) => e.pid }],
]);

/**
 * SPEC-034 §Data contracts §2, in an `authentication` rule: the category's, and
 * TargetUserName, the logon's user name, read to group and count alone and absent when it is
 * '', `-` or `<withheld>` (§Open questions 1, answered 2026-12-16).
 */
const LOGON_CORRELATION_FIELDS: ReadonlyMap<string, FieldSpec<NormalizedLogonEvent>> = new Map<
  string,
  FieldSpec<NormalizedLogonEvent>
>([
  ...LOGON_FIELDS,
  [
    "TargetUserName",
    {
      type: "string",
      read: (e) => (e.userName === null || ABSENT_USER_NAMES.has(e.userName) ? null : e.userName),
    },
  ],
]);

/** The categories that correlate, and their correlation fields. */
const CORRELATION_FIELDS: Readonly<Partial<Record<SigmaCategory, ReadonlyMap<string, FieldDef>>>> =
  {
    network_connection: NETWORK_CORRELATION_FIELDS,
    authentication: LOGON_CORRELATION_FIELDS,
  };

/** The keys a `correlation` block takes (SPEC-034 §Data contracts §2). */
const CORRELATION_KEYS: ReadonlySet<string> = new Set([
  "type",
  "group-by",
  "timespan",
  "condition",
  "sequence",
]);

const CORRELATION_TYPES: readonly CorrelationType[] = [
  "event_count",
  "value_count",
  "temporal_ordered",
];

/** A timespan: decimal digits and a unit, seconds, minutes or hours. */
const TIMESPAN_RE = /^([0-9]+)(s|m|h)$/;
const TIMESPAN_UNIT_SECONDS: Readonly<Record<string, number>> = { s: 1, m: 60, h: 3600 };
const MIN_TIMESPAN_SECONDS = 10;
const MAX_TIMESPAN_SECONDS = 3600;
const MIN_GTE = 2;
const MAX_GTE = 1000;
const MAX_GROUP_BY = 3;

/** The explicit modifiers (the no-modifier case is `exact`). */
const SUPPORTED_MODIFIERS: ReadonlySet<string> = new Set([
  "endswith",
  "startswith",
  "contains",
  "cidr",
  "exists",
]);

/** SPEC-030 §Data contracts §4: the modifiers each type takes (`exact` is no modifier). */
const TYPE_MODIFIERS: Readonly<Record<SigmaFieldType, ReadonlySet<SigmaModifier>>> = {
  string: new Set(["exact", "endswith", "startswith", "contains", "exists"]),
  flag: new Set(["exact", "exists"]),
  number: new Set(["exact", "exists"]),
  port: new Set(["exact", "exists"]),
  code: new Set(["exact", "exists"]),
  address: new Set(["exact", "cidr", "exists"]),
  // SPEC-040 §Data contracts §2. Not `exists`: a rule that tests it could fire without a line.
  line: new Set(["contains", "contains|all"]),
};

/** A status code as the agent writes it (SPEC-030 §Data contracts §4), compared ignoring case. */
const CODE_RE = /^0x(0|[1-9a-f][0-9a-f]{0,7})$/i;

/** A cidr prefix length: decimal digits, no sign and no leading zero. */
const PREFIX_LENGTH_RE = /^(0|[1-9][0-9]{0,2})$/;

/** The most blocks made only of `exists` matchers whose assignments the loader checks (§5). */
const MAX_EXISTS_ONLY_BLOCKS = 8;

/** The most blocks that do not read the line in a rule that does (SPEC-040 §Data contracts §3). */
const MAX_BLOCKS_BESIDE_THE_LINE = 8;

/** SPEC-016 §Data contracts §1 — a rule id. */
const RULE_ID_RE = /^rule\.[a-z0-9_]+$/;

/** Sigma `level` → OCSF severity_id (schemas/cges/v0.1/common/ocsf_severity.json). */
const LEVEL_SEVERITY: ReadonlyMap<string, number> = new Map([
  ["informational", 1],
  ["low", 2],
  ["medium", 3],
  ["high", 4],
  ["critical", 5],
]);

/** The fourteen MITRE ATT&CK Enterprise tactics, in the kebab-case names of common/cg_mitre.json. */
const ATTACK_TACTICS: ReadonlySet<string> = new Set([
  "reconnaissance",
  "resource-development",
  "initial-access",
  "execution",
  "persistence",
  "privilege-escalation",
  "defense-evasion",
  "credential-access",
  "discovery",
  "lateral-movement",
  "collection",
  "command-and-control",
  "exfiltration",
  "impact",
]);

/** An ATT&CK technique id, TNNNN or TNNNN.NNN (common/cg_mitre.json). */
const TECHNIQUE_RE = /^T[0-9]{4}(\.[0-9]{3})?$/;

// The stable rule shell: scalar metadata, the logsource, the `cg:` block, and an
// opaque `detection` object whose dynamic keys are hand-validated below. `cg` and
// `cg_mitre` are strict: an unknown key is rejected, not dropped (SPEC-016).
const cgSchema = z
  .object({
    heuristic_score: z.number().min(0).max(1),
    severity_id: z.number().int().min(0).max(6),
    // Checked by hand in checkRuleMetadata, so a missing or wrong value is named. Optional
    // here: zod 4, unlike zod 3, refuses an absent key whose schema is z.unknown().
    cg_detection_source: z.unknown().optional(),
    cg_mitre: z
      .object({
        tactics: z.array(z.string().min(1)).nonempty(),
        techniques: z.array(z.string().min(1)).nonempty(),
      })
      .strict(),
  })
  .strict();

const ruleShellSchema = z
  .object({
    id: z.string().min(1),
    title: z.string().min(1),
    level: z.string().min(1),
    logsource: z.object({ category: z.string().min(1) }).passthrough(),
    detection: z.record(z.string(), z.unknown()),
    cg: cgSchema,
  })
  // Top-level metadata (status, description, references, tags, …) is ignored.
  .passthrough();

type RuleShell = z.infer<typeof ruleShellSchema>;

function zodDetail(error: z.ZodError): string {
  return error.issues.map((i) => `${i.path.join(".") || "(root)"}: ${issueMessage(i)}`).join("; ");
}

/** An issue's message; an unknown key in zod 3's words, which the loader has always given. */
function issueMessage(issue: z.core.$ZodIssue): string {
  if (issue.code === "unrecognized_keys") {
    return `Unrecognized key(s) in object: ${issue.keys.map((k) => `'${k}'`).join(", ")}`;
  }
  return issue.message;
}

/** A metadata value for an error message: `missing`, or its JSON form. */
function describe(value: unknown): string {
  return value === undefined ? "missing" : JSON.stringify(value);
}

/** Reject the first repeated entry of a cg_mitre list. */
function assertNoRepeats(list: readonly string[], where: string): void {
  const seen = new Set<string>();
  for (const item of list) {
    if (seen.has(item)) {
      throw new UnsupportedRuleError(`${where} "${item}" is repeated`);
    }
    seen.add(item);
  }
}

/**
 * The metadata half of the SPEC-016 §Data contracts §1 loader contract: id shape,
 * product, level ↔ severity_id, cg_detection_source, and the ATT&CK vocabulary.
 */
function checkRuleMetadata(r: RuleShell): void {
  if (!RULE_ID_RE.test(r.id)) {
    throw new UnsupportedRuleError(`id "${r.id}" does not match ^rule\\.[a-z0-9_]+$`);
  }
  const product: unknown = r.logsource.product;
  if (product !== "windows") {
    throw new UnsupportedRuleError(
      `logsource.product ${describe(product)} is not supported (only "windows")`,
    );
  }
  const severity = LEVEL_SEVERITY.get(r.level);
  if (severity === undefined) {
    throw new UnsupportedRuleError(
      `level "${r.level}" is not one of ${[...LEVEL_SEVERITY.keys()].join(", ")}`,
    );
  }
  if (r.cg.severity_id !== severity) {
    throw new UnsupportedRuleError(
      `cg.severity_id ${r.cg.severity_id} does not match level "${r.level}" (OCSF severity_id ${severity})`,
    );
  }
  const source = r.cg.cg_detection_source;
  if (source !== "rule") {
    throw new UnsupportedRuleError(
      `cg.cg_detection_source ${describe(source)} is not supported (only "rule": ml and hybrid need a model pairing that no rule can carry)`,
    );
  }
  for (const tactic of r.cg.cg_mitre.tactics) {
    if (!ATTACK_TACTICS.has(tactic)) {
      throw new UnsupportedRuleError(
        `cg.cg_mitre.tactics "${tactic}" is not a MITRE ATT&CK Enterprise tactic name`,
      );
    }
  }
  assertNoRepeats(r.cg.cg_mitre.tactics, "cg.cg_mitre.tactics");
  for (const technique of r.cg.cg_mitre.techniques) {
    if (!TECHNIQUE_RE.test(technique)) {
      throw new UnsupportedRuleError(
        `cg.cg_mitre.techniques "${technique}" does not match ^T[0-9]{4}(\\.[0-9]{3})?$`,
      );
    }
  }
  assertNoRepeats(r.cg.cg_mitre.techniques, "cg.cg_mitre.techniques");
}

/** Whether `category` is one with an evaluator. */
function isCategory(category: string): category is SigmaCategory {
  return Object.hasOwn(CATEGORY_FIELDS, category);
}

/** A field's values as a list: a single value or a non-empty list of them. */
function valueList(field: string, block: string, raw: unknown): unknown[] {
  const list = Array.isArray(raw) ? raw : [raw];
  if (list.length === 0) {
    throw new UnsupportedRuleError(`field "${field}" in block "${block}" has an empty value list`);
  }
  return list;
}

/** Validate a string field's values: non-empty, wildcard-free strings, lowercased. */
function stringValues(field: string, block: string, raw: unknown): string[] {
  const values: string[] = [];
  for (const v of valueList(field, block, raw)) {
    if (typeof v !== "string") {
      throw new UnsupportedRuleError(`field "${field}" in block "${block}" has a non-string value`);
    }
    if (v.length === 0) {
      throw new UnsupportedRuleError(`field "${field}" in block "${block}" has an empty value`);
    }
    if (v.includes("*") || v.includes("?")) {
      throw new UnsupportedRuleError(
        `field "${field}" in block "${block}" value "${v}" contains a wildcard (* or ?)`,
      );
    }
    if (v.includes("\\\\")) {
      throw new UnsupportedRuleError(
        `field "${field}" in block "${block}" value "${v}" contains "\\\\" (Sigma reads it as one escaped backslash; values are matched literally)`,
      );
    }
    values.push(v.toLowerCase());
  }
  return values;
}

/**
 * A line field's values: a string field's, each in the form the folded line has, so that a rule
 * does not hold one that could never be found (SPEC-040 §Data contracts §1); at least two under
 * `contains|all` (§2).
 */
function lineValues(
  modifier: "contains" | "contains|all",
  field: string,
  block: string,
  raw: unknown,
): LineValue[] {
  const values = stringValues(field, block, raw);
  for (const v of valueList(field, block, raw) as string[]) {
    const refusal = commandLineValueRefusal(v);
    if (refusal !== null) {
      throw new UnsupportedRuleError(
        `field "${field}" in block "${block}" value "${v}" ${refusal}`,
      );
    }
  }
  if (modifier === "contains|all" && values.length < 2) {
    throw new UnsupportedRuleError(
      `contains|all on field "${field}" in block "${block}" has one value (it takes at least two)`,
    );
  }
  return values.map((v) => new LineValue(v));
}

/**
 * A YAML float among a rule file's field values, held as its source text. `3389.0` and
 * `1e3` parse to the JS numbers 3389 and 1000, which a number or port field would take
 * for YAML integers; held apart, they are refused as any other YAML type is (SPEC-030
 * §Data contracts §4). Only a rule file can carry one (parseRuleYaml).
 */
class YamlFloat {
  constructor(readonly source: string) {}
}

/** A value as an error message shows it: a YAML float as written, anything else as JSON. */
function shown(value: unknown): string {
  return value instanceof YamlFloat ? value.source : JSON.stringify(value);
}

/** Where a value sits, for an error message: `value <v> of <type> field "<f>" in block "<b>"`. */
function valueAt(value: unknown, type: SigmaFieldType, field: string, block: string): string {
  return `value ${shown(value)} of ${type} field "${field}" in block "${block}"`;
}

/** A value that must be a YAML string, for a flag, code or address field. */
function yamlString(v: unknown, type: SigmaFieldType, field: string, block: string): string {
  if (typeof v !== "string") {
    throw new UnsupportedRuleError(`${valueAt(v, type, field, block)} is not a YAML string`);
  }
  return v;
}

/** A flag's values: `'true'` or `'false'`, quoted. */
function flagValues(field: string, block: string, raw: unknown): string[] {
  return valueList(field, block, raw).map((v) => {
    const s = yamlString(v, "flag", field, block);
    if (s !== "true" && s !== "false") {
      throw new UnsupportedRuleError(
        `${valueAt(v, "flag", field, block)} is not 'true' or 'false'`,
      );
    }
    return s;
  });
}

/** A code's values: the agent's form, `0x` and up to eight hexadecimal digits; lowercased. */
function codeValues(field: string, block: string, raw: unknown): string[] {
  return valueList(field, block, raw).map((v) => {
    const s = yamlString(v, "code", field, block);
    if (!CODE_RE.test(s)) {
      throw new UnsupportedRuleError(
        `${valueAt(v, "code", field, block)} is not a status code (0x and up to eight hexadecimal digits, as the agent writes it)`,
      );
    }
    return s.toLowerCase();
  });
}

/** A number or port field's values: YAML integers in the field's range. */
function numberValues(spec: FieldDef, field: string, block: string, raw: unknown): number[] {
  return valueList(field, block, raw).map((v) => {
    if (typeof v !== "number" || !Number.isInteger(v)) {
      throw new UnsupportedRuleError(
        `${valueAt(v, spec.type, field, block)} is not a YAML integer`,
      );
    }
    if (spec.type === "port" && (v < 0 || v > 65535)) {
      throw new UnsupportedRuleError(
        `${valueAt(v, "port", field, block)} is not a port (0 to 65535)`,
      );
    }
    if (spec.allowed !== undefined && !spec.allowed.values.has(v)) {
      throw new UnsupportedRuleError(
        `${valueAt(v, spec.type, field, block)} is not ${spec.allowed.describe}`,
      );
    }
    return v;
  });
}

/** An address value: an IPv4 or IPv6 address, not IPv4-mapped (the agent writes the IPv4 form). */
function addressValue(v: unknown, text: string, field: string, block: string): IpAddress {
  const address = parseAddress(text);
  if (address === null) {
    throw new UnsupportedRuleError(
      `${valueAt(v, "address", field, block)} is not an IPv4 or IPv6 address`,
    );
  }
  if (isIpv4Mapped(address)) {
    throw new UnsupportedRuleError(
      `${valueAt(v, "address", field, block)} is IPv4-mapped (the agent writes the IPv4 form)`,
    );
  }
  return address;
}

/** An address field's values, each as a prefix: its full length for exact match, as written for cidr. */
function addressValues(
  modifier: "exact" | "cidr",
  field: string,
  block: string,
  raw: unknown,
): IpPrefix[] {
  return valueList(field, block, raw).map((v) => {
    const s = yamlString(v, "address", field, block);
    if (modifier === "exact") return hostPrefix(addressValue(v, s, field, block));
    const slash = s.lastIndexOf("/");
    const lengthText = slash === -1 ? "" : s.slice(slash + 1);
    if (!PREFIX_LENGTH_RE.test(lengthText)) {
      throw new UnsupportedRuleError(
        `${valueAt(v, "address", field, block)} is not an address, "/" and a prefix length`,
      );
    }
    const address = addressValue(v, s.slice(0, slash), field, block);
    const length = Number(lengthText);
    const prefix = { ...address, length };
    if (length > address.bytes.length * 8) {
      throw new UnsupportedRuleError(
        `${valueAt(v, "address", field, block)} has a prefix length past ${address.bytes.length * 8}`,
      );
    }
    if (hasHostBits(prefix)) {
      throw new UnsupportedRuleError(
        `${valueAt(v, "address", field, block)} has a bit set past its prefix length`,
      );
    }
    return prefix;
  });
}

/**
 * Resolve an EXPLICIT `|modifier`. The no-modifier case (`exact`) is the
 * caller's; an explicit `|exact` is rejected — Sigma has no `|exact`, and exact
 * match is written without a modifier (SPEC-015 §Scope).
 */
function resolveModifier(field: string, modifier: string, block: string): SigmaModifier {
  if (SUPPORTED_MODIFIERS.has(modifier)) {
    return modifier as SigmaModifier;
  }
  if (modifier === "exact") {
    throw new UnsupportedRuleError(
      `unsupported modifier "exact" on ${field} in block "${block}" (exact match is written without a modifier)`,
    );
  }
  throw new UnsupportedRuleError(
    `unsupported modifier "${modifier}" on ${field} in block "${block}"`,
  );
}

/** A field outside `category`'s vocabulary, refused with the reason that applies (SPEC-030 §3). */
function refuseField(field: string, block: string, category: SigmaCategory): never {
  if (field === "User") {
    throw new UnsupportedRuleError(
      `field "${field}" in block "${block}" is not in the rule vocabulary: no rule reads the user a process runs as (SPEC-040 §Out of scope)`,
    );
  }
  if (ACCOUNT_FIELDS.has(field)) {
    throw new UnsupportedRuleError(
      `field "${field}" in block "${block}" names a logon's account, which no rule reads in v1 (SPEC-030 §Open questions 3; a correlation may group or count by TargetUserName alone, SPEC-034 §Data contracts §2)`,
    );
  }
  if (field === "ProcessId") {
    throw new UnsupportedRuleError(
      `field "${field}" in block "${block}" is a correlation's group-by or counted key alone, which no detection block reads (SPEC-034 §Data contracts §2)`,
    );
  }
  const owner = (Object.keys(CATEGORY_FIELDS) as SigmaCategory[]).find((c) =>
    CATEGORY_FIELDS[c].has(field),
  );
  if (owner !== undefined) {
    throw new UnsupportedRuleError(
      `field "${field}" in block "${block}" is a "${owner}" field, not a "${category}" one (a rule reads the fields of its own category)`,
    );
  }
  throw new UnsupportedRuleError(
    `unsupported field "${field}" in block "${block}" (the fields of "${category}" are ${[...CATEGORY_FIELDS[category].keys()].join(", ")})`,
  );
}

/** The one key with two modifiers (SPEC-040 §Data contracts §2). */
const LINE_CONTAINS_ALL = "CommandLine|contains|all";

/** Parse one `Field` / `Field|modifier` key + its values into a matcher of `category`. */
function parseFieldMatcher(
  category: SigmaCategory,
  block: string,
  key: string,
  raw: unknown,
): SigmaFieldMatcher {
  const pipeCount = (key.match(/\|/g) ?? []).length;
  // SPEC-040 §Data contracts §2: `all` stands after `contains` on CommandLine alone.
  const containsAll = key === LINE_CONTAINS_ALL;
  if (pipeCount > 1 && !containsAll) {
    throw new UnsupportedRuleError(`field "${key}" in block "${block}" has more than one modifier`);
  }
  const sep = key.indexOf("|");
  const field = sep === -1 ? key : key.slice(0, sep);
  const spec = CATEGORY_FIELDS[category].get(field);
  if (spec === undefined) refuseField(field, block, category);

  // No `|` ⇒ exact (written without a modifier); an explicit `|modifier` must be one
  // of SUPPORTED_MODIFIERS (resolveModifier rejects an explicit exact), and one the
  // field's type takes.
  const modifier = containsAll
    ? "contains|all"
    : sep === -1
      ? "exact"
      : resolveModifier(field, key.slice(sep + 1), block);
  const type = spec.type;
  if (!TYPE_MODIFIERS[type].has(modifier)) {
    throw new UnsupportedRuleError(
      `modifier "${modifier}" is not allowed on ${type} field "${field}" in block "${block}"`,
    );
  }

  if (modifier === "exists") {
    if (typeof raw !== "boolean") {
      throw new UnsupportedRuleError(
        `exists on field "${field}" in block "${block}" takes one YAML boolean, not ${shown(raw)}`,
      );
    }
    return { kind: "exists", field, type, modifier, values: [raw] };
  }
  if (type === "address") {
    const addressModifier = modifier === "cidr" ? "cidr" : "exact";
    return {
      kind: "address",
      field,
      type,
      modifier: addressModifier,
      values: addressValues(addressModifier, field, block, raw),
    };
  }
  if (type === "number" || type === "port") {
    return {
      kind: "number",
      field,
      type,
      modifier: "exact",
      values: numberValues(spec, field, block, raw),
    };
  }
  if (type === "line") {
    const lineModifier = modifier === "contains|all" ? "contains|all" : "contains";
    return {
      kind: "line",
      field,
      type,
      modifier: lineModifier,
      values: lineValues(lineModifier, field, block, raw),
    };
  }
  // A string, flag or code: TYPE_MODIFIERS left only exact and the string modifiers.
  const textModifier = modifier as TextModifier;
  const values =
    type === "flag"
      ? flagValues(field, block, raw)
      : type === "code"
        ? codeValues(field, block, raw)
        : stringValues(field, block, raw);
  return { kind: "text", field, type, modifier: textModifier, values };
}

/** Parse one named detection block (a plain object of at least one field). */
function parseBlock(category: SigmaCategory, name: string, value: unknown): SigmaBlock {
  if (!IDENTIFIER_RE.test(name)) {
    throw new UnsupportedRuleError(`invalid block name "${name}"`);
  }
  if (RESERVED_WORDS.has(name)) {
    throw new UnsupportedRuleError(`block name "${name}" is a reserved word`);
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new UnsupportedRuleError(
      `block "${name}" must be a map of fields (a list, string, or number is unsupported)`,
    );
  }
  const entries = Object.entries(value as Record<string, unknown>);
  if (entries.length === 0) {
    throw new UnsupportedRuleError(`block "${name}" has no fields`);
  }
  return {
    name,
    fields: entries.map(([key, raw]) => parseFieldMatcher(category, name, key, raw)),
  };
}

/**
 * SPEC-030 §Data contracts §5: a rule must test a value. With every block that holds a
 * matcher other than `exists` false, the condition must be false under every
 * assignment of the blocks made only of `exists` matchers — at most eight of them, so
 * at most 256 assignments. With none it is SPEC-016's check: `not filter`, or
 * `selection or not filter`, would fire on almost every event.
 */
function checkTestsAValue(
  blocks: readonly SigmaBlock[],
  condition: SigmaRule["condition"],
  conditionRaw: string,
): void {
  const existsOnly = blocks
    .filter((b) => b.fields.every((f) => f.kind === "exists"))
    .map((b) => b.name);
  if (existsOnly.length > MAX_EXISTS_ONLY_BLOCKS) {
    throw new UnsupportedRuleError(
      `detection has ${existsOnly.length} blocks made only of exists matchers (more than eight)`,
    );
  }
  if (trueForSome(blocks, existsOnly, condition)) {
    throw new UnsupportedRuleError(
      existsOnly.length === 0
        ? `condition "${conditionRaw}" is true when no block matches (a rule must need at least one block to match)`
        : `condition "${conditionRaw}" is true when no block that tests a value matches (a rule must test a value, not only that fields are present)`,
    );
  }
}

/**
 * SPEC-040 §Data contracts §3: a rule that reads the line fires on no event whose line is not
 * known, where each of its CommandLine matchers is false. With every block that holds one false,
 * the condition must be false under every assignment of the other blocks, at most eight of them:
 * `image or line`, or `image and not line`, would fire without having read a line. A rule that
 * reads no line has nothing to check.
 */
function checkNeedsTheLine(
  blocks: readonly SigmaBlock[],
  condition: SigmaRule["condition"],
  conditionRaw: string,
): void {
  const others = blocks.filter((b) => !b.fields.some((f) => f.kind === "line")).map((b) => b.name);
  if (others.length === blocks.length) return;
  if (others.length > MAX_BLOCKS_BESIDE_THE_LINE) {
    throw new UnsupportedRuleError(
      `detection has ${others.length} blocks that do not read CommandLine beside one that does (more than eight)`,
    );
  }
  if (trueForSome(blocks, others, condition)) {
    throw new UnsupportedRuleError(
      `condition "${conditionRaw}" can be true when no block that reads CommandLine matches (a rule that reads the line fires on no event whose line is not known)`,
    );
  }
}

/** Whether `condition` is true for some assignment of the blocks `free`, every other one false. */
function trueForSome(
  blocks: readonly SigmaBlock[],
  free: readonly string[],
  condition: SigmaRule["condition"],
): boolean {
  for (let assignment = 0; assignment < 2 ** free.length; assignment += 1) {
    const results = new Map(blocks.map((b): [string, boolean] => [b.name, false]));
    for (const [i, name] of free.entries()) {
      results.set(name, ((assignment >> i) & 1) === 1);
    }
    if (evaluateCondition(condition, results)) return true;
  }
  return false;
}

/** Whether `value` is a plain map, as YAML parses one. */
function isPlainMap(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** Refuse the first key of `map` that `keys` does not hold. */
function refuseUnknownKeys(map: Record<string, unknown>, keys: readonly string[], where: string) {
  for (const key of Object.keys(map)) {
    if (!keys.includes(key)) {
      throw new UnsupportedRuleError(`${where} has an unknown key "${key}"`);
    }
  }
}

/** A correlation's threshold: a YAML integer from 2 to 1000. */
function correlationGte(value: unknown, where: string): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < MIN_GTE || value > MAX_GTE) {
    throw new UnsupportedRuleError(
      `${where} ${shown(value)} is not an integer from ${MIN_GTE} to ${MAX_GTE}`,
    );
  }
  return value;
}

/** A correlation field of `category`, or a refusal naming `where`. */
function correlationField(
  value: unknown,
  category: SigmaCategory,
  vocabulary: ReadonlyMap<string, FieldDef>,
  where: string,
): string {
  if (typeof value !== "string" || !vocabulary.has(value)) {
    throw new UnsupportedRuleError(
      `${where} ${describe(value)} is not a correlation field of "${category}" (its correlation fields are ${[...vocabulary.keys()].join(", ")})`,
    );
  }
  return value;
}

/**
 * SPEC-034 §Data contracts §2: a rule's `correlation` block, validated whole. Refused, naming
 * the construct: a correlation in a process_creation rule; another type; zero or more than
 * three group-by fields, or one outside the vocabulary; a timespan outside 10 s to 1 h; a gte
 * not an integer from 2 to 1000; a value_count without field, or counting a grouped field;
 * field or sequence where the type takes none; a sequence not of two steps, naming a block the
 * rule lacks or one block twice, with gte on the second step or none on the first; any other
 * key.
 */
function parseCorrelation(
  raw: unknown,
  category: SigmaCategory,
  blocks: readonly SigmaBlock[],
): SigmaCorrelation {
  const vocabulary = CORRELATION_FIELDS[category];
  if (vocabulary === undefined) {
    throw new UnsupportedRuleError(
      `correlation in a "${category}" rule is not supported (a correlation counts the events of a network_connection or authentication rule)`,
    );
  }
  // A correlation counts rows the window read returns, which are not joined to their process.
  for (const block of blocks) {
    if (block.fields.some((f) => f.field === "Image")) {
      throw new UnsupportedRuleError(
        `field "Image" in block "${block.name}" of a correlation rule is refused (its window rows are not joined to their process)`,
      );
    }
  }
  if (!isPlainMap(raw)) {
    throw new UnsupportedRuleError("correlation is not a map");
  }
  refuseUnknownKeys(raw, [...CORRELATION_KEYS], "correlation");

  const type = raw.type;
  if (typeof type !== "string" || !(CORRELATION_TYPES as readonly string[]).includes(type)) {
    throw new UnsupportedRuleError(
      `correlation.type ${describe(type)} is not one of ${CORRELATION_TYPES.join(", ")}`,
    );
  }

  const groupByRaw = raw["group-by"];
  if (!Array.isArray(groupByRaw)) {
    throw new UnsupportedRuleError(
      `correlation.group-by is not a list of field names (${describe(groupByRaw)})`,
    );
  }
  if (groupByRaw.length < 1 || groupByRaw.length > MAX_GROUP_BY) {
    throw new UnsupportedRuleError(
      `correlation.group-by has ${groupByRaw.length} fields (one to three)`,
    );
  }
  const groupBy = groupByRaw.map((f) =>
    correlationField(f, category, vocabulary, "correlation.group-by field"),
  );

  const timespan = raw.timespan;
  const parts = typeof timespan === "string" ? TIMESPAN_RE.exec(timespan) : null;
  if (parts === null) {
    throw new UnsupportedRuleError(
      `correlation.timespan ${describe(timespan)} is not <n>s, <n>m or <n>h`,
    );
  }
  const timespanSeconds = Number(parts[1]) * (TIMESPAN_UNIT_SECONDS[parts[2] ?? "s"] ?? 1);
  if (timespanSeconds < MIN_TIMESPAN_SECONDS || timespanSeconds > MAX_TIMESPAN_SECONDS) {
    throw new UnsupportedRuleError(
      `correlation.timespan ${describe(timespan)} is outside 10s to 1h`,
    );
  }

  if (type === "temporal_ordered") {
    if (raw.condition !== undefined) {
      throw new UnsupportedRuleError(
        "correlation.condition is not taken by temporal_ordered (its sequence holds the steps)",
      );
    }
    const sequence = raw.sequence;
    if (!Array.isArray(sequence)) {
      throw new UnsupportedRuleError(
        `correlation.sequence is required for temporal_ordered, a list of two steps (${describe(sequence)})`,
      );
    }
    if (sequence.length !== 2) {
      throw new UnsupportedRuleError(
        `correlation.sequence has ${sequence.length} step${sequence.length === 1 ? "" : "s"} (two)`,
      );
    }
    const names = new Set(blocks.map((b) => b.name));
    const steps = sequence.map((step, i) => {
      const where = `correlation.sequence[${i}]`;
      if (!isPlainMap(step)) {
        throw new UnsupportedRuleError(`${where} is not a map`);
      }
      refuseUnknownKeys(step, ["block", "gte"], where);
      if (typeof step.block !== "string" || !names.has(step.block)) {
        throw new UnsupportedRuleError(
          `${where}.block ${describe(step.block)} is not a block of the rule`,
        );
      }
      return { block: step.block, gte: step.gte };
    });
    const [first, second] = steps as [(typeof steps)[number], (typeof steps)[number]];
    if (first.block === second.block) {
      throw new UnsupportedRuleError(`correlation.sequence names block "${first.block}" twice`);
    }
    if (second.gte !== undefined) {
      throw new UnsupportedRuleError(
        "correlation.sequence[1].gte is not taken (the second step is one event)",
      );
    }
    if (first.gte === undefined) {
      throw new UnsupportedRuleError("correlation.sequence[0].gte is required");
    }
    return {
      type,
      groupBy,
      timespanSeconds,
      gte: correlationGte(first.gte, "correlation.sequence[0].gte"),
      first: first.block,
      second: second.block,
    };
  }

  if (raw.sequence !== undefined) {
    throw new UnsupportedRuleError(`correlation.sequence is not taken by ${type}`);
  }
  const condition = raw.condition;
  if (!isPlainMap(condition)) {
    throw new UnsupportedRuleError(
      `correlation.condition is required for ${type}, a map with gte (${describe(condition)})`,
    );
  }
  refuseUnknownKeys(condition, ["gte", "field"], "correlation.condition");
  if (condition.gte === undefined) {
    throw new UnsupportedRuleError("correlation.condition.gte is required");
  }
  const gte = correlationGte(condition.gte, "correlation.condition.gte");
  if (type === "event_count") {
    if (condition.field !== undefined) {
      throw new UnsupportedRuleError("correlation.condition.field is not taken by event_count");
    }
    return { type, groupBy, timespanSeconds, gte };
  }
  if (condition.field === undefined) {
    throw new UnsupportedRuleError("correlation.condition.field is required for value_count");
  }
  const field = correlationField(
    condition.field,
    category,
    vocabulary,
    "correlation.condition.field",
  );
  if (groupBy.includes(field)) {
    throw new UnsupportedRuleError(
      `correlation.condition.field "${field}" is a group-by field (a value_count counts a field it does not group by)`,
    );
  }
  return { type: "value_count", groupBy, timespanSeconds, gte, field };
}

/** Validate and narrow a raw parsed rule into a SigmaRule, or throw UnsupportedRuleError. */
export function parseRule(raw: unknown): SigmaRule {
  const shell = ruleShellSchema.safeParse(raw);
  if (!shell.success) {
    throw new UnsupportedRuleError(zodDetail(shell.error));
  }
  const r = shell.data;
  checkRuleMetadata(r);

  const category = r.logsource.category;
  if (!isCategory(category)) {
    throw new UnsupportedRuleError(
      `unsupported logsource.category "${category}" (no evaluator; only "process_creation", "network_connection" and "authentication")`,
    );
  }

  const detection = r.detection;
  const conditionRaw = detection.condition;
  if (typeof conditionRaw !== "string") {
    throw new UnsupportedRuleError("detection.condition is required and must be a string");
  }
  if (Object.hasOwn(detection, "timeframe")) {
    throw new UnsupportedRuleError("detection.timeframe (correlation over time) is not supported");
  }

  const blocks: SigmaBlock[] = [];
  for (const [name, value] of Object.entries(detection)) {
    if (name === "condition") {
      continue;
    }
    blocks.push(parseBlock(category, name, value));
  }
  if (blocks.length === 0) {
    throw new UnsupportedRuleError("detection has no blocks");
  }

  const { ast, identifiers } = parseCondition(conditionRaw);
  const blockNames = new Set(blocks.map((b) => b.name));
  for (const id of identifiers) {
    if (!blockNames.has(id)) {
      throw new UnsupportedRuleError(`condition references undefined block "${id}"`);
    }
  }
  for (const name of blockNames) {
    if (!identifiers.has(name)) {
      throw new UnsupportedRuleError(`block "${name}" is not referenced by the condition`);
    }
  }
  checkTestsAValue(blocks, ast, conditionRaw);
  checkNeedsTheLine(blocks, ast, conditionRaw);

  // SPEC-034 §Data contracts §2: a top-level `correlation` block, when the rule carries one.
  const correlationRaw: unknown = (r as Record<string, unknown>).correlation;
  const correlation =
    correlationRaw === undefined ? undefined : parseCorrelation(correlationRaw, category, blocks);

  return {
    id: r.id,
    title: r.title,
    level: r.level,
    // A string: checkRuleMetadata refuses any product but the ones the engine reads.
    product: r.logsource.product as string,
    logsourceCategory: category,
    blocks,
    condition: ast,
    heuristicScore: r.cg.heuristic_score,
    severityId: r.cg.severity_id,
    cgMitre: { tactics: r.cg.cg_mitre.tactics, techniques: r.cg.cg_mitre.techniques },
    ...(correlation === undefined ? {} : { correlation }),
  };
}

/** The forms of a YAML 1.2 core-schema integer: decimal, octal and hexadecimal. */
const YAML_INT_RE = /^(?:[-+]?[0-9]+|0o[0-7]+|0x[0-9a-fA-F]+)$/;

/** The tag an explicit `!!float` names. */
const YAML_FLOAT_TAG = "tag:yaml.org,2002:float";

/** Hold a field value's YAML floats, itself or the items of its list, as YamlFloat. */
function holdFloats(doc: Document, node: unknown): void {
  if (isAlias(node)) {
    holdFloats(doc, node.resolve(doc));
  } else if (isSeq(node)) {
    for (const item of node.items) holdFloats(doc, item);
  } else if (isScalar(node) && typeof node.value === "number") {
    const source = node.source ?? String(node.value);
    if (node.tag === YAML_FLOAT_TAG || !YAML_INT_RE.test(source)) {
      node.value = new YamlFloat(source);
    }
  }
}

/**
 * Parse a rule file's YAML, throwing its first error as `yaml`'s `parse` does. Every
 * YAML float among the values of a detection block's fields becomes a YamlFloat, so
 * that parseRule refuses it where a YAML integer is due; the rest of the document,
 * `cg.heuristic_score` among it, parses as before.
 */
function parseRuleYaml(text: string): unknown {
  const doc = parseDocument(text);
  const [error] = doc.errors;
  if (error !== undefined) throw error;
  const detection = doc.get("detection", true);
  if (isMap(detection)) {
    for (const block of detection.items) {
      if (!isMap(block.value)) continue;
      for (const field of block.value.items) holdFloats(doc, field.value);
    }
  }
  // A correlation's thresholds are YAML integers too (SPEC-034 §Data contracts §2).
  const correlation = doc.get("correlation", true);
  if (isMap(correlation)) {
    const condition = correlation.get("condition", true);
    if (isMap(condition)) holdFloats(doc, condition.get("gte", true));
    const sequence = correlation.get("sequence", true);
    if (isSeq(sequence)) {
      for (const step of sequence.items) {
        if (isMap(step)) holdFloats(doc, step.get("gte", true));
      }
    }
  }
  return doc.toJS();
}

/**
 * Load + validate every `*.yml` / `*.yaml` rule directly in `rulesDir` (no
 * recursion), in file-name order. On top of parseRule, each `id` must be
 * `rule.<file name without extension>` and unique across the directory
 * (SPEC-016 §Data contracts §1). A rejection names the file and the construct.
 */
export function loadRules(rulesDir: string): SigmaRule[] {
  const rules: SigmaRule[] = [];
  const loaded = new Set<string>();
  const files = readdirSync(rulesDir)
    .filter((f) => f.endsWith(".yml") || f.endsWith(".yaml"))
    .sort();
  for (const file of files) {
    let rule: SigmaRule;
    try {
      rule = parseRule(parseRuleYaml(readFileSync(join(rulesDir, file), "utf-8")));
    } catch (err) {
      if (err instanceof UnsupportedRuleError) {
        throw new UnsupportedRuleError(`rule file "${file}": ${err.detail}`);
      }
      throw err;
    }
    const expectedId = `rule.${file.replace(/\.ya?ml$/, "")}`;
    if (rule.id !== expectedId) {
      throw new UnsupportedRuleError(
        `rule file "${file}": id "${rule.id}" does not match its file name (expected "${expectedId}")`,
      );
    }
    if (loaded.has(rule.id)) {
      throw new UnsupportedRuleError(`rule file "${file}": id "${rule.id}" is already loaded`);
    }
    loaded.add(rule.id);
    rules.push(rule);
  }
  return rules;
}

/** Reads a rule field of one event. */
type FieldReader = (field: string) => FieldValue;

/**
 * SPEC-030 §Operational §1 — dispatch by class: the reader of `event`'s fields when
 * `category`'s rules evaluate it, else null. A `process_creation` rule evaluates class
 * 1007 Launches, a `network_connection` rule class 4001 Opens, an `authentication`
 * rule class 3002 Logons — `activity_id` 1 in each. The class is the event's, never
 * inferred from its members: `activity_id` 1 is a Launch, an Open and a Logon in the
 * three classes (ADR-0018 §9).
 */
function fieldReader(category: SigmaCategory, event: NormalizedEvent): FieldReader | null {
  if (event.activityId !== 1) return null;
  if (category === "process_creation" && event.classUid === 1007) {
    return (field) => PROCESS_FIELDS.get(field)?.read(event) ?? null;
  }
  if (category === "network_connection" && event.classUid === 4001) {
    return (field) => NETWORK_FIELDS.get(field)?.read(event) ?? null;
  }
  if (category === "authentication" && event.classUid === 3002) {
    return (field) => LOGON_FIELDS.get(field)?.read(event) ?? null;
  }
  return null;
}

function matchOne(value: string, modifier: TextModifier, pattern: string): boolean {
  if (modifier === "exact") {
    return value === pattern;
  }
  if (modifier === "endswith") {
    return value.endsWith(pattern);
  }
  if (modifier === "startswith") {
    return value.startsWith(pattern);
  }
  return value.includes(pattern); // contains
}

/**
 * A matcher over an absent (null) field is false, but `exists: false`; otherwise the
 * OR of its values: strings case-insensitively, numbers as integers, addresses by
 * their bytes in one family (SPEC-030 §Data contracts §4). A line matcher under
 * `contains|all` is the AND of its values instead (SPEC-040 §Data contracts §2), both sides
 * folded and lowercased already.
 */
function matcherMatches(matcher: SigmaFieldMatcher, value: FieldValue): boolean {
  if (matcher.kind === "exists") {
    return (value !== null) === matcher.values[0];
  }
  if (value === null) {
    return false;
  }
  if (matcher.kind === "line") {
    if (!(value instanceof FoldedLine)) return false;
    return matcher.modifier === "contains|all"
      ? matcher.values.every((part) => value.holds(part))
      : matcher.values.some((part) => value.holds(part));
  }
  if (value instanceof FoldedLine) {
    return false;
  }
  if (matcher.kind === "text") {
    if (typeof value !== "string") return false;
    const lower = value.toLowerCase();
    return matcher.values.some((pattern) => matchOne(lower, matcher.modifier, pattern));
  }
  if (matcher.kind === "number") {
    return typeof value === "number" && matcher.values.includes(value);
  }
  return typeof value === "object" && matcher.values.some((prefix) => inPrefix(value, prefix));
}

/**
 * Each block's result for `event`, or null when the event is of another platform than `rule`'s
 * product (SPEC-042 §Data contracts §5), or `rule`'s category does not evaluate the event's class
 * and activity. Each block is the AND of its matchers (a matcher over an absent field is
 * false — the documented v0.1 unknown-parent case, which never suppresses — but `exists:
 * false`).
 */
function blockResults(rule: SigmaRule, event: NormalizedEvent): Map<string, boolean> | null {
  if (rule.product !== event.platform) {
    return null;
  }
  const read = fieldReader(rule.logsourceCategory, event);
  if (read === null) {
    return null;
  }
  const results = new Map<string, boolean>();
  for (const block of rule.blocks) {
    results.set(
      block.name,
      block.fields.every((matcher) => matcherMatches(matcher, read(matcher.field))),
    );
  }
  return results;
}

/**
 * Whether `rule`'s detection selects `event`: an event of its category's class and activity,
 * for which its condition holds, and, when `block` is given, that block too (SPEC-034 §Data
 * contracts §3: what a correlation counts, and a temporal_ordered step's events). The same
 * evaluator as a single-event rule's (SPEC-015).
 */
export function ruleSelects(rule: SigmaRule, event: NormalizedEvent, block?: string): boolean {
  const results = blockResults(rule, event);
  if (results === null || !evaluateCondition(rule.condition, results)) return false;
  return block === undefined || results.get(block) === true;
}

/**
 * Evaluate one event against one rule. Returns a RuleMatch on match, else null: an
 * event of another class or activity than the rule's category evaluates matches
 * nothing (SPEC-030 §Operational §1); the parsed condition combines the block results. A
 * rule that carries a correlation raises no alert per event (SPEC-034 §Data contracts §2):
 * correlate.ts counts what it selects.
 */
export function evaluateRule(rule: SigmaRule, event: NormalizedEvent): RuleMatch | null {
  if (rule.correlation !== undefined) {
    return null;
  }
  const results = blockResults(rule, event);
  if (results === null || !evaluateCondition(rule.condition, results)) {
    return null;
  }
  return {
    ruleId: rule.id,
    heuristicScore: rule.heuristicScore,
    severityId: rule.severityId,
    cgMitre: rule.cgMitre,
    sourceEvent: event,
  };
}

/** A correlation field's value: a string, a number, an address, or null when absent. */
export type CorrelationValue = PlainValue;

/**
 * The value of correlation field `field` of `category` on `event` (SPEC-034 §Data contracts
 * §2): null when it is absent, or when `event` is not of the category's class and activity.
 */
export function correlationValue(
  category: SigmaCategory,
  field: string,
  event: NormalizedEvent,
): CorrelationValue {
  if (event.activityId !== 1) return null;
  if (category === "network_connection" && event.classUid === 4001) {
    return NETWORK_CORRELATION_FIELDS.get(field)?.read(event) ?? null;
  }
  if (category === "authentication" && event.classUid === 3002) {
    return LOGON_CORRELATION_FIELDS.get(field)?.read(event) ?? null;
  }
  return null;
}

/**
 * The key a correlation groups or counts a value by (SPEC-034 §Data contracts §3): a string
 * lowercased, an address parsed (its family and bytes: `2001:DB8::5` is `2001:db8::5`), a
 * number as its integer; null when the value is absent.
 */
export function correlationKey(
  category: SigmaCategory,
  field: string,
  event: NormalizedEvent,
): string | null {
  const value = correlationValue(category, field, event);
  if (value === null) return null;
  if (typeof value === "string") return `s:${value.toLowerCase()}`;
  if (typeof value === "number") return `n:${value}`;
  return `a${value.family}:${Buffer.from(value.bytes).toString("hex")}`;
}
