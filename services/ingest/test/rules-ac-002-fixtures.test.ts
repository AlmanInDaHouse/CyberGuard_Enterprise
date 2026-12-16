import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { expect, test } from "vitest";
import { z } from "zod";
import { correlate, correlationEnds } from "../src/detect/correlate.js";
import { evaluateRule, loadRules } from "../src/detect/engine.js";
import type { NormalizedEvent, SigmaRule } from "../src/detect/types.js";
import { NEW_RULES, RULES_WINDOWS_DIR, WAVE2_RULES } from "./helpers/detect.js";
import { evt, logonEvt, netEvt } from "./helpers/eval.js";

// SPEC-016 rules_ac_002 — fixtures wired (§Data contracts §3), as SPEC-030
// v1det_ac_009 amends it (§Data contracts §8): every rule has a
// rules/tests/<name>.test.json that meets the minimums of its category, every case
// evaluates as expected, as an event of the rule's class, every key of a case belongs
// to its rule's category, and every fixture has its rule. No rule sits in a
// subdirectory of rules/windows/: the loader does not recurse, so it would be ignored
// in silence. A new rule's near miss, "the right event with the wrong port, logon
// type, status, range or parent" (§8), is read as a negative case that differs from
// one of the fixture's positive cases in exactly one field.
//
// SPEC-034 corr_ac_009 amends it (§Data contracts §7): a network_connection case takes
// `Image`, the process of its connection; a correlation rule's cases list `events` in arrival
// order and `fires_at`, the indexes of the expanded events at which the rule fires, correlate
// running over them alone. A correlation fixture's minimums are told by the tag that starts a
// case's name (rules/tests/README.md): `met`, `short`, `past timespan`, `two groups`,
// `two agents`, `group-by absent`, and `repeated value` for value_count, `second step first`
// for temporal_ordered; only `met` fires. A rule that groups by ProcessId alone has no
// `group-by absent` case: a stored row's process_pid is never absent.

const RULES_TESTS_DIR = join(RULES_WINDOWS_DIR, "..", "tests");

/** A path in the device form the agent may emit (SPEC-016 §Context, fact 3). */
const DEVICE_FORM = /^\\Device\\HarddiskVolume\d+\\/i;

// The `event` of a case, per category. A process_creation case keeps both of its keys
// (SPEC-016); in the other two a field omitted or null is absent (SPEC-030 §8).
const processCase = z
  .object({ Image: z.string().min(1), ParentImage: z.string().min(1).nullable() })
  .strict();
const networkCase = z
  .object({
    Initiated: z.enum(["true", "false"]).nullable(),
    SourceIp: z.string().min(1).nullable(),
    SourcePort: z.number().int().nullable(),
    DestinationIp: z.string().min(1).nullable(),
    DestinationPort: z.number().int().nullable(),
    Protocol: z.string().min(1).nullable(),
    // SPEC-034 §Data contracts §1: the image of the connection's process; null when it does
    // not resolve.
    Image: z.string().min(1).nullable(),
  })
  .partial()
  .strict();
const authenticationCase = z
  .object({
    EventID: z.union([z.literal(4624), z.literal(4625)]).nullable(),
    LogonType: z.number().int().nullable(),
    Status: z.string().min(1).nullable(),
    SubStatus: z.string().min(1).nullable(),
    IpAddress: z.string().min(1).nullable(),
    WorkstationName: z.string().min(1).nullable(),
    AuthenticationPackageName: z.string().min(1).nullable(),
  })
  .partial()
  .strict();

const EVENT_SCHEMAS = {
  process_creation: processCase,
  network_connection: networkCase,
  authentication: authenticationCase,
} as const;

type Category = keyof typeof EVENT_SCHEMAS;

/** A single-event case (SPEC-016 §3, SPEC-030 §8). */
const singleCase = z
  .object({
    name: z.string().min(1),
    event: z.record(z.string(), z.unknown()),
    expected_match: z.boolean(),
  })
  .strict();

/**
 * One entry of a correlation case's `events` (SPEC-034 §7): its offset, its agent (a name the
 * case gives, `a` when absent), and an optional `repeat` with `every_ms`; its other keys are its
 * fields.
 */
const correlationEntry = z
  .object({
    offset_ms: z.number().int().nonnegative(),
    agent: z.string().min(1).optional(),
    repeat: z.number().int().min(2).optional(),
    every_ms: z.number().int().positive().optional(),
  })
  .catchall(z.unknown());

/** A correlation case: its events in arrival order and the expanded indexes it fires at. */
const correlationCase = z
  .object({
    name: z.string().min(1),
    events: z.array(correlationEntry).nonempty(),
    fires_at: z.array(z.number().int().nonnegative()),
  })
  .strict();

/** A correlation event's fields: the category's, and the key only a correlation takes. */
const CORRELATION_SCHEMAS = {
  network_connection: networkCase.extend({
    ProcessId: z.number().int().nonnegative().nullable().optional(),
  }),
  authentication: authenticationCase.extend({
    TargetUserName: z.string().min(1).nullable().optional(),
  }),
} as const;

const fixtureSchema = z
  .object({
    rule: z.string().min(1),
    description: z.string().min(1),
    cases: z.array(z.union([singleCase, correlationCase])).nonempty(),
  })
  .strict();

type Fixture = z.infer<typeof fixtureSchema>;
type Case = z.infer<typeof singleCase>;
type CorrelationCase = z.infer<typeof correlationCase>;

const rules = loadRules(RULES_WINDOWS_DIR);
const fixtureFiles = readdirSync(RULES_TESTS_DIR).filter((f) => f.endsWith(".test.json"));

const ruleName = (rule: SigmaRule): string => rule.id.replace(/^rule\./, "");

function readFixture(name: string): Fixture {
  const raw: unknown = JSON.parse(
    readFileSync(join(RULES_TESTS_DIR, `${name}.test.json`), "utf-8"),
  );
  return fixtureSchema.parse(raw);
}

function categoryOf(rule: SigmaRule): Category {
  const category = rule.logsourceCategory;
  if (!Object.hasOwn(EVENT_SCHEMAS, category)) throw new Error(`unknown category ${category}`);
  return category as Category;
}

/** A case's event, every key of its rule's category, as an event of the rule's class. */
function caseEvent(category: Category, raw: Record<string, unknown>): NormalizedEvent {
  if (category === "process_creation") {
    const e = processCase.parse(raw);
    return evt({ activityId: 1, imageFileName: e.Image, parentImage: e.ParentImage });
  }
  if (category === "network_connection") {
    const e = networkCase.parse(raw);
    const direction =
      e.Initiated === "true" ? "outbound" : e.Initiated === "false" ? "inbound" : "";
    const image = e.Image ?? null;
    return netEvt({
      activityId: 1,
      direction,
      srcIp: e.SourceIp ?? null,
      srcPort: e.SourcePort ?? null,
      dstIp: e.DestinationIp ?? null,
      dstPort: e.DestinationPort ?? null,
      protocol: e.Protocol ?? null,
      image,
      processName: image === null ? null : image.slice(image.lastIndexOf("\\") + 1),
    });
  }
  const e = authenticationCase.parse(raw);
  return logonEvt({
    activityId: 1,
    statusId: e.EventID === 4624 ? 1 : e.EventID === 4625 ? 2 : 0,
    logonTypeId: e.LogonType ?? null,
    statusCode: e.Status ?? null,
    statusDetail: e.SubStatus ?? null,
    srcIp: e.IpAddress ?? null,
    srcHostname: e.WorkstationName ?? null,
    authProtocol: e.AuthenticationPackageName ?? null,
  });
}

/** The base of a correlation case's offsets. */
const CORRELATION_BASE_MS = Date.parse("2026-12-01T00:00:00Z");

/**
 * A correlation case's events, expanded: each entry once, or `repeat` times `every_ms` apart,
 * in the listed order, as events of the rule's class, each with an id of its own and its
 * agent's id.
 */
function expandEvents(category: Category, c: CorrelationCase): NormalizedEvent[] {
  if (category === "process_creation") throw new Error("a process_creation rule correlates none");
  const agents = new Map<string, string>();
  const events: NormalizedEvent[] = [];
  for (const entry of c.events) {
    const { offset_ms, agent = "a", repeat, every_ms, ...raw } = entry;
    expect(repeat === undefined, `${c.name}: repeat and every_ms go together`).toBe(
      every_ms === undefined,
    );
    let agentId = agents.get(agent);
    if (agentId === undefined) {
      agentId = globalThis.crypto.randomUUID();
      agents.set(agent, agentId);
    }
    const parsed = CORRELATION_SCHEMAS[category].safeParse(raw);
    expect(parsed.success, `${c.name}: ${parsed.error?.message ?? ""}`).toBe(true);
    // The keys only a correlation takes, apart from the category's fields.
    const { ProcessId: pid, TargetUserName: name, ...fields } = raw;
    for (let k = 0; k < (repeat ?? 1); k += 1) {
      const iso = new Date(CORRELATION_BASE_MS + offset_ms + k * (every_ms ?? 0)).toISOString();
      const time = `${iso.slice(0, 10)} ${iso.slice(11, 23)}000000`;
      const base = caseEvent(category, fields);
      const own = { eventId: globalThis.crypto.randomUUID(), agentId, time };
      if (base.classUid === 4001) {
        events.push({ ...base, ...own, pid: typeof pid === "number" ? pid : 0 });
      } else if (base.classUid === 3002) {
        events.push({ ...base, ...own, userName: typeof name === "string" ? name : null });
      }
    }
  }
  return events;
}

/** The tag that starts a correlation case's name, before its `:`. */
const tagOf = (c: CorrelationCase): string => c.name.split(":")[0] ?? "";

/** The fields `rule` reads in any block. */
const fieldsRead = (rule: SigmaRule): Set<string> =>
  new Set(rule.blocks.flatMap((b) => b.fields.map((f) => f.field)));

/** The address fields of the two new vocabularies (SPEC-030 §Data contracts §3). */
const ADDRESS_FIELDS = ["SourceIp", "DestinationIp", "IpAddress"];

/** Whether `rule` holds a cidr matcher, the form the non-public list takes (§6). */
const testsRanges = (rule: SigmaRule): boolean =>
  rule.blocks.some((b) => b.fields.some((f) => f.modifier === "cidr"));

/**
 * Whether `rule`'s cidr matcher holds SPEC-034's private prefixes (seven) rather than SPEC-030
 * §6's non-public list (eleven): its rule matches on the private side of the edge.
 */
const testsPrivateRange = (rule: SigmaRule): boolean =>
  rule.blocks.some((b) => b.fields.some((f) => f.modifier === "cidr" && f.values.length === 7));

/** Whether `rule` tests for a failure: an EventID matcher with 4625. */
const testsFailure = (rule: SigmaRule): boolean =>
  rule.blocks.some((b) =>
    b.fields.some((f) => f.field === "EventID" && (f.values as unknown[]).includes(4625)),
  );

const caseValue = (c: Case, field: string): unknown => c.event[field] ?? null;

/** The fields whose values differ between two cases, a field omitted counting as null. */
function differingFields(a: Case, b: Case): string[] {
  const fields = new Set([...Object.keys(a.event), ...Object.keys(b.event)]);
  return [...fields].filter((f) => caseValue(a, f) !== caseValue(b, f));
}

test("every rule has a fixture, and every fixture has its rule", () => {
  expect(rules.length).toBeGreaterThan(0);
  const fixtureNames = fixtureFiles.map((f) => f.replace(/\.test\.json$/, "")).sort();
  expect(fixtureNames).toEqual(rules.map(ruleName).sort());
  for (const name of fixtureNames) {
    expect(readFixture(name).rule, `${name}.test.json`).toBe(`rule.${name}`);
  }
});

/** The tags a correlation fixture's cases must carry, by its rule's type (SPEC-034 §7). */
function requiredTags(rule: SigmaRule): string[] {
  const correlation = rule.correlation;
  if (correlation === undefined) return [];
  const tags = ["met", "short", "past timespan", "two groups", "two agents"];
  if (correlation.groupBy.some((field) => field !== "ProcessId")) tags.push("group-by absent");
  if (correlation.type === "value_count") tags.push("repeated value");
  if (correlation.type === "temporal_ordered") tags.push("second step first");
  return tags;
}

const correlationRules = rules.filter((rule) => rule.correlation !== undefined);

test.each(correlationRules.map((rule) => [rule.id, rule] as const))(
  "%s: the correlation fixture meets SPEC-034 §7's minimums and every case fires where it says",
  (_id, rule) => {
    const category = categoryOf(rule);
    const fixture = readFixture(ruleName(rule));
    const cases = fixture.cases.map((c) => correlationCase.parse(c));
    const tags = new Set(cases.map(tagOf));
    for (const tag of requiredTags(rule)) {
      expect(tags.has(tag), `a "${tag}:" case`).toBe(true);
    }
    for (const c of cases) {
      // Only the threshold met fires; every other required case is short of it.
      if (tagOf(c) === "met") expect(c.fires_at.length, c.name).toBeGreaterThan(0);
      else if (requiredTags(rule).includes(tagOf(c))) expect(c.fires_at, c.name).toEqual([]);
      const events = expandEvents(category, c);
      const fired = correlate(rule, events, correlationEnds(rule, events)).map((f) =>
        events.indexOf(f.end),
      );
      expect(fired, c.name).toEqual(c.fires_at);
    }
  },
);

test.each(
  rules.filter((rule) => rule.correlation === undefined).map((rule) => [rule.id, rule] as const),
)(
  "%s: the fixture meets the minimums of its category and every case evaluates as expected",
  (_id, rule) => {
    const category = categoryOf(rule);
    const fixture = readFixture(ruleName(rule));
    const cases = fixture.cases.map((c) => singleCase.parse(c));
    const positives = cases.filter((c) => c.expected_match);
    const negatives = cases.filter((c) => !c.expected_match);

    // Every key of a case belongs to the rule's category, with its field's type.
    for (const c of cases) {
      const parsed = EVENT_SCHEMAS[category].safeParse(c.event);
      expect(parsed.success, `${c.name}: ${parsed.error?.message ?? ""}`).toBe(true);
    }

    expect(positives.length, "positive cases").toBeGreaterThanOrEqual(2);
    expect(negatives.length, "negative cases").toBeGreaterThanOrEqual(2);

    // A new rule's fixture has a near miss: a negative one field away from a positive. SPEC-034
    // §7 keeps SPEC-030 §8's single-event cases for N1 to N4.
    if (NEW_RULES.includes(rule.id) || WAVE2_RULES.includes(rule.id)) {
      const nearMiss = negatives.some((n) =>
        positives.some((p) => differingFields(n, p).length === 1),
      );
      expect(nearMiss, "a negative case one field away from a positive (a near miss)").toBe(true);
    }

    if (category === "process_creation") {
      const deviceForm = positives.filter((c) => {
        const image = caseValue(c, "Image");
        const parent = caseValue(c, "ParentImage");
        return (
          typeof image === "string" &&
          DEVICE_FORM.test(image) &&
          (parent === null || (typeof parent === "string" && DEVICE_FORM.test(parent)))
        );
      });
      expect(
        deviceForm.length,
        "positive cases with every path in the device form",
      ).toBeGreaterThan(0);
      if (fieldsRead(rule).has("ParentImage")) {
        const unknownParent = negatives.filter((c) => caseValue(c, "ParentImage") === null);
        expect(unknownParent.length, "negative case with ParentImage null").toBeGreaterThan(0);
      }
    }

    // A rule that tests an address: a positive case with an IPv4 and one with an IPv6
    // address, a negative with the address absent, and, for the non-public list, the
    // two sides of the 172.16.0.0/12 edge.
    for (const field of ADDRESS_FIELDS.filter((f) => fieldsRead(rule).has(f))) {
      const addresses = positives.map((c) => caseValue(c, field));
      expect(
        addresses.some((a) => typeof a === "string" && a.includes(".")),
        `positive with an IPv4 ${field}`,
      ).toBe(true);
      expect(
        addresses.some((a) => typeof a === "string" && a.includes(":")),
        `positive with an IPv6 ${field}`,
      ).toBe(true);
      expect(
        negatives.some((c) => caseValue(c, field) === null),
        `negative with ${field} absent`,
      ).toBe(true);
      if (testsRanges(rule)) {
        // The non-public list's rule matches past the edge; the private prefixes' inside it.
        const [inside, outside] = testsPrivateRange(rule)
          ? [positives, negatives]
          : [negatives, positives];
        expect(
          inside.some((c) => caseValue(c, field) === "172.31.255.255"),
          `${testsPrivateRange(rule) ? "positive" : "negative"} with ${field} 172.31.255.255`,
        ).toBe(true);
        expect(
          outside.some((c) => caseValue(c, field) === "172.32.0.1"),
          `${testsPrivateRange(rule) ? "negative" : "positive"} with ${field} 172.32.0.1`,
        ).toBe(true);
      }
    }

    // A rule over failures has a negative case on a success.
    if (testsFailure(rule)) {
      expect(
        negatives.some((c) => caseValue(c, "EventID") === 4624),
        "negative case on a success (EventID 4624)",
      ).toBe(true);
    }

    for (const c of cases) {
      const matched = evaluateRule(rule, caseEvent(category, c.event)) !== null;
      expect(matched, c.name).toBe(c.expected_match);
    }
  },
);

test("no rule file sits in a subdirectory of rules/windows/", () => {
  const nested: string[] = [];
  const walk = (dir: string, depth: number): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const path = join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(path, depth + 1);
      } else if (depth > 0 && /\.ya?ml$/.test(entry.name)) {
        nested.push(path);
      }
    }
  };
  walk(RULES_WINDOWS_DIR, 0);
  expect(nested).toEqual([]);
});
