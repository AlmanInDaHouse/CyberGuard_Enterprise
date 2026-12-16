import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { expect, test } from "vitest";
import { z } from "zod";
import { evaluateRule, loadRules } from "../src/detect/engine.js";
import type { NormalizedEvent, SigmaRule } from "../src/detect/types.js";
import { NEW_RULES, RULES_WINDOWS_DIR } from "./helpers/detect.js";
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

const fixtureSchema = z
  .object({
    rule: z.string().min(1),
    description: z.string().min(1),
    cases: z
      .array(
        z
          .object({
            name: z.string().min(1),
            event: z.record(z.string(), z.unknown()),
            expected_match: z.boolean(),
          })
          .strict(),
      )
      .nonempty(),
  })
  .strict();

type Fixture = z.infer<typeof fixtureSchema>;
type Case = Fixture["cases"][number];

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
    return netEvt({
      activityId: 1,
      direction,
      srcIp: e.SourceIp ?? null,
      srcPort: e.SourcePort ?? null,
      dstIp: e.DestinationIp ?? null,
      dstPort: e.DestinationPort ?? null,
      protocol: e.Protocol ?? null,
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

/** The fields `rule` reads in any block. */
const fieldsRead = (rule: SigmaRule): Set<string> =>
  new Set(rule.blocks.flatMap((b) => b.fields.map((f) => f.field)));

/** The address fields of the two new vocabularies (SPEC-030 §Data contracts §3). */
const ADDRESS_FIELDS = ["SourceIp", "DestinationIp", "IpAddress"];

/** Whether `rule` holds a cidr matcher, the form the non-public list takes (§6). */
const testsRanges = (rule: SigmaRule): boolean =>
  rule.blocks.some((b) => b.fields.some((f) => f.modifier === "cidr"));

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

test.each(rules.map((rule) => [rule.id, rule] as const))(
  "%s: the fixture meets the minimums of its category and every case evaluates as expected",
  (_id, rule) => {
    const category = categoryOf(rule);
    const fixture = readFixture(ruleName(rule));
    const positives = fixture.cases.filter((c) => c.expected_match);
    const negatives = fixture.cases.filter((c) => !c.expected_match);

    // Every key of a case belongs to the rule's category, with its field's type.
    for (const c of fixture.cases) {
      const parsed = EVENT_SCHEMAS[category].safeParse(c.event);
      expect(parsed.success, `${c.name}: ${parsed.error?.message ?? ""}`).toBe(true);
    }

    expect(positives.length, "positive cases").toBeGreaterThanOrEqual(2);
    expect(negatives.length, "negative cases").toBeGreaterThanOrEqual(2);

    // A new rule's fixture has a near miss: a negative one field away from a positive.
    if (NEW_RULES.includes(rule.id)) {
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
        expect(
          negatives.some((c) => caseValue(c, field) === "172.31.255.255"),
          `negative with ${field} 172.31.255.255`,
        ).toBe(true);
        expect(
          positives.some((c) => caseValue(c, field) === "172.32.0.1"),
          `positive with ${field} 172.32.0.1`,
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

    for (const c of fixture.cases) {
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
