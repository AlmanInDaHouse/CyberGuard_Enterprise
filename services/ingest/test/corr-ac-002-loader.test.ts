import { expect, test } from "vitest";
import { loadRules, parseRule } from "../src/detect/engine.js";
import { UnsupportedRuleError } from "../src/detect/errors.js";
import { RULES_WINDOWS_DIR, WAVE2_CORRELATION_RULES, WAVE2_RULES } from "./helpers/detect.js";
import { rawCategoryRule } from "./helpers/eval.js";

// SPEC-034 corr_ac_002 — the loader (§Data contracts §2). The eight wave-2 rules load, four of
// them with their correlation block; each refusal of §2 happens at load, with
// UnsupportedRuleError naming its construct; `Image` in a single-event network_connection rule
// loads.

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

/** A logon rule selecting failures by source, with `correlation` as given. */
function logonCorrelation(correlation: unknown, detection?: Record<string, unknown>): unknown {
  return rawCategoryRule(
    AUTH,
    detection ?? {
      failed_logon: { EventID: 4625, "IpAddress|exists": true },
      condition: "failed_logon",
    },
    { correlation },
  );
}

/** L1's correlation, with `over` applied (an `undefined` value drops the key). */
function burst(over: Record<string, unknown> = {}): unknown {
  const c: Record<string, unknown> = {
    type: "event_count",
    "group-by": ["IpAddress"],
    timespan: "5m",
    condition: { gte: 10 },
    ...over,
  };
  for (const [key, value] of Object.entries(c)) {
    if (value === undefined) delete c[key];
  }
  return logonCorrelation(c);
}

/** L3's two blocks and its condition. */
const SEQUENCE_DETECTION = {
  wrong_password: { EventID: 4625, SubStatus: "0xc000006a", "IpAddress|exists": true },
  success: { EventID: 4624, "IpAddress|exists": true },
  condition: "wrong_password or success",
};

/** L3's correlation with `sequence` as given. */
function ordered(sequence: unknown, over: Record<string, unknown> = {}): unknown {
  return logonCorrelation(
    {
      type: "temporal_ordered",
      "group-by": ["IpAddress", "TargetUserName"],
      timespan: "10m",
      sequence,
      ...over,
    },
    SEQUENCE_DETECTION,
  );
}

test("corr_ac_002: the eight wave-2 rules load, the four correlation rules with their block", () => {
  const rules = loadRules(RULES_WINDOWS_DIR);
  for (const id of WAVE2_RULES) {
    const rule = rules.find((r) => r.id === id);
    expect(rule, id).toBeDefined();
    expect(rule?.correlation !== undefined, id).toBe(WAVE2_CORRELATION_RULES.includes(id));
  }
  const byId = new Map(rules.map((r) => [r.id, r]));
  expect(byId.get("rule.internal_host_sweep")?.correlation).toEqual({
    type: "value_count",
    groupBy: ["ProcessId"],
    timespanSeconds: 60,
    gte: 25,
    field: "DestinationIp",
  });
  expect(byId.get("rule.failed_logon_burst_from_source")?.correlation).toEqual({
    type: "event_count",
    groupBy: ["IpAddress"],
    timespanSeconds: 300,
    gte: 10,
  });
  expect(byId.get("rule.password_spray_from_source")?.correlation).toEqual({
    type: "value_count",
    groupBy: ["IpAddress"],
    timespanSeconds: 1800,
    gte: 5,
    field: "TargetUserName",
  });
  expect(byId.get("rule.logon_success_after_failures")?.correlation).toEqual({
    type: "temporal_ordered",
    groupBy: ["IpAddress", "TargetUserName"],
    timespanSeconds: 600,
    gte: 5,
    first: "wrong_password",
    second: "success",
  });
});

test("corr_ac_002: Image in a single-event network_connection rule loads", () => {
  const rule = parseRule(
    rawCategoryRule(NET, {
      selection: { Initiated: "true", "Image|endswith": ["\\certutil.exe"] },
      condition: "selection",
    }),
  );
  expect(rule.blocks[0]?.fields.map((f) => f.field)).toEqual(["Initiated", "Image"]);
  expect(rule.correlation).toBeUndefined();
});

test("corr_ac_002: another type, and a correlation in a process_creation rule, are refused", () => {
  expect(refusal(burst({ type: "value_sum" }))).toMatch(
    /correlation\.type "value_sum" is not one of event_count, value_count, temporal_ordered/,
  );
  expect(
    refusal(
      rawCategoryRule(
        "process_creation",
        { selection: { "Image|endswith": "\\a.exe" }, condition: "selection" },
        {
          correlation: {
            type: "event_count",
            "group-by": ["Image"],
            timespan: "5m",
            condition: { gte: 2 },
          },
        },
      ),
    ),
  ).toMatch(/correlation in a "process_creation" rule is not supported/);
});

test("corr_ac_002: zero or more than three group-by fields, or one outside the vocabulary, are refused", () => {
  expect(refusal(burst({ "group-by": [] }))).toMatch(
    /correlation\.group-by has 0 fields \(one to three\)/,
  );
  expect(
    refusal(burst({ "group-by": ["IpAddress", "LogonType", "WorkstationName", "TargetUserName"] })),
  ).toMatch(/correlation\.group-by has 4 fields \(one to three\)/);
  // Image is no correlation field; ProcessId is class 4001's alone; TargetUserName 3002's.
  expect(
    refusal(
      rawCategoryRule(
        NET,
        { outbound: { Initiated: "true" }, condition: "outbound" },
        {
          correlation: {
            type: "event_count",
            "group-by": ["Image"],
            timespan: "1m",
            condition: { gte: 2 },
          },
        },
      ),
    ),
  ).toMatch(
    /correlation\.group-by field "Image" is not a correlation field of "network_connection"/,
  );
  expect(refusal(burst({ "group-by": ["ProcessId"] }))).toMatch(
    /correlation\.group-by field "ProcessId" is not a correlation field of "authentication"/,
  );
  expect(refusal(burst({ "group-by": "IpAddress" }))).toMatch(
    /correlation\.group-by is not a list of field names/,
  );
});

test("corr_ac_002: a timespan outside 10 s to 1 h, or not <n>s, <n>m or <n>h, is refused", () => {
  for (const timespan of ["9s", "61m", "2h"]) {
    expect(refusal(burst({ timespan })), timespan).toMatch(
      new RegExp(`correlation\\.timespan "${timespan}" is outside 10s to 1h`),
    );
  }
  for (const timespan of ["1d", "5 m", "m5", 300]) {
    expect(refusal(burst({ timespan })), String(timespan)).toMatch(
      /correlation\.timespan .* is not <n>s, <n>m or <n>h/,
    );
  }
  // Control: both bounds load.
  expect(() => parseRule(burst({ timespan: "10s" }))).not.toThrow();
  expect(() => parseRule(burst({ timespan: "1h" }))).not.toThrow();
});

test("corr_ac_002: a gte not an integer from 2 to 1000 is refused", () => {
  for (const gte of [1, 1001, 2.5, "10", null]) {
    expect(refusal(burst({ condition: { gte } })), String(gte)).toMatch(
      /correlation\.condition\.gte .* is not an integer from 2 to 1000/,
    );
  }
  expect(() => parseRule(burst({ condition: { gte: 2 } }))).not.toThrow();
  expect(() => parseRule(burst({ condition: { gte: 1000 } }))).not.toThrow();
});

test("corr_ac_002: a value_count without field, or counting a grouped field, is refused", () => {
  expect(refusal(burst({ type: "value_count", condition: { gte: 5 } }))).toMatch(
    /correlation\.condition\.field is required for value_count/,
  );
  expect(
    refusal(burst({ type: "value_count", condition: { field: "IpAddress", gte: 5 } })),
  ).toMatch(/correlation\.condition\.field "IpAddress" is a group-by field/);
  expect(refusal(burst({ type: "value_count", condition: { field: "Image", gte: 5 } }))).toMatch(
    /correlation\.condition\.field "Image" is not a correlation field of "authentication"/,
  );
  expect(() =>
    parseRule(burst({ type: "value_count", condition: { field: "TargetUserName", gte: 5 } })),
  ).not.toThrow();
});

test("corr_ac_002: field or sequence where the type takes none is refused", () => {
  expect(refusal(burst({ condition: { field: "TargetUserName", gte: 5 } }))).toMatch(
    /correlation\.condition\.field is not taken by event_count/,
  );
  expect(refusal(burst({ sequence: [{ block: "failed_logon", gte: 2 }] }))).toMatch(
    /correlation\.sequence is not taken by event_count/,
  );
  expect(
    refusal(
      burst({
        type: "value_count",
        condition: { field: "TargetUserName", gte: 5 },
        sequence: [{ block: "failed_logon", gte: 2 }],
      }),
    ),
  ).toMatch(/correlation\.sequence is not taken by value_count/);
  expect(
    refusal(
      ordered([{ block: "wrong_password", gte: 5 }, { block: "success" }], {
        condition: { gte: 5 },
      }),
    ),
  ).toMatch(/correlation\.condition is not taken by temporal_ordered/);
});

test("corr_ac_002: a sequence not of two steps, naming a block the rule lacks or one block twice, with gte on the second step or none on the first, is refused", () => {
  expect(refusal(ordered([{ block: "wrong_password", gte: 5 }]))).toMatch(
    /correlation\.sequence has 1 step \(two\)/,
  );
  expect(
    refusal(
      ordered([{ block: "wrong_password", gte: 5 }, { block: "success" }, { block: "success" }]),
    ),
  ).toMatch(/correlation\.sequence has 3 steps \(two\)/);
  expect(refusal(ordered([{ block: "wrong_password", gte: 5 }, { block: "logon" }]))).toMatch(
    /correlation\.sequence\[1\]\.block "logon" is not a block of the rule/,
  );
  expect(
    refusal(ordered([{ block: "wrong_password", gte: 5 }, { block: "wrong_password" }])),
  ).toMatch(/correlation\.sequence names block "wrong_password" twice/);
  expect(
    refusal(
      ordered([
        { block: "wrong_password", gte: 5 },
        { block: "success", gte: 1 },
      ]),
    ),
  ).toMatch(/correlation\.sequence\[1\]\.gte is not taken/);
  expect(refusal(ordered([{ block: "wrong_password" }, { block: "success" }]))).toMatch(
    /correlation\.sequence\[0\]\.gte is required/,
  );
  expect(refusal(ordered([{ block: "wrong_password", gte: 1 }, { block: "success" }]))).toMatch(
    /correlation\.sequence\[0\]\.gte 1 is not an integer from 2 to 1000/,
  );
  expect(() =>
    parseRule(ordered([{ block: "wrong_password", gte: 5 }, { block: "success" }])),
  ).not.toThrow();
});

test("corr_ac_002: Image in a correlation rule's block is refused", () => {
  expect(
    refusal(
      rawCategoryRule(
        NET,
        {
          outbound: { Initiated: "true", "Image|endswith": "\\svchost.exe" },
          condition: "outbound",
        },
        {
          correlation: {
            type: "value_count",
            "group-by": ["ProcessId"],
            timespan: "1m",
            condition: { field: "DestinationIp", gte: 25 },
          },
        },
      ),
    ),
  ).toMatch(/field "Image" in block "outbound" of a correlation rule is refused/);
});

test("corr_ac_002: any other key is refused, in the block, its condition or a step", () => {
  expect(refusal(burst({ generate: true }))).toMatch(/correlation has an unknown key "generate"/);
  expect(refusal(burst({ condition: { gte: 10, lte: 20 } }))).toMatch(
    /correlation\.condition has an unknown key "lte"/,
  );
  expect(
    refusal(ordered([{ block: "wrong_password", gte: 5, name: "x" }, { block: "success" }])),
  ).toMatch(/correlation\.sequence\[0\] has an unknown key "name"/);
  expect(refusal(logonCorrelation("event_count"))).toMatch(/correlation is not a map/);
});

test("corr_ac_002: a detection block naming ProcessId or TargetUserName stays refused; timeframe and the pipe stay refused", () => {
  expect(
    refusal(
      rawCategoryRule(NET, {
        probe: { Initiated: "true", ProcessId: 4 },
        condition: "probe",
      }),
    ),
  ).toMatch(/field "ProcessId" in block "probe"/);
  expect(
    refusal(
      logonCorrelation(
        { type: "event_count", "group-by": ["IpAddress"], timespan: "5m", condition: { gte: 10 } },
        { failed: { EventID: 4625, TargetUserName: "alice" }, condition: "failed" },
      ),
    ),
  ).toMatch(/field "TargetUserName" in block "failed" names a logon's account/);
  expect(
    refusal(
      logonCorrelation(
        { type: "event_count", "group-by": ["IpAddress"], timespan: "5m", condition: { gte: 10 } },
        { failed: { EventID: 4625 }, timeframe: "5m", condition: "failed" },
      ),
    ),
  ).toMatch(/detection\.timeframe/);
  expect(
    refusal(
      logonCorrelation(
        { type: "event_count", "group-by": ["IpAddress"], timespan: "5m", condition: { gte: 10 } },
        { failed: { EventID: 4625 }, condition: "failed | count() by IpAddress > 10" },
      ),
    ),
  ).toMatch(/aggregation pipe/);
  // The condition still passes SPEC-030 §5's check.
  expect(
    refusal(
      logonCorrelation(
        { type: "event_count", "group-by": ["IpAddress"], timespan: "5m", condition: { gte: 10 } },
        { failed: { "IpAddress|exists": true }, condition: "failed" },
      ),
    ),
  ).toMatch(/is true when no block that tests a value matches/);
});
