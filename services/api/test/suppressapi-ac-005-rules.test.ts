import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { buildTestApp, insertUserDirect, seedSession } from "./helpers/db.js";
import {
  ensureCatalogRule,
  insertDetectionAlert,
  insertSuppressionRow,
} from "./helpers/detection.js";
import { ensureAgent } from "./helpers/read-schema.js";

// suppressapi_ac_005 — SPEC-031 §Data contracts §4 and §5, §Operational §5: the rules' list holds
// the loaded rules alone, each with the catalog's fields and the org's state; its 30-day counts
// leave out an alert created 31 days ago and count a suppressed alert apart; its active
// suppressions leave out an expired and a revoked one. An admin's disable answers 200 and writes
// `rule.disable` and a history row; the same state again `409 state_unchanged`; a rule not
// loaded `409 rule_not_loaded`; an unknown one 404.

const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `suppressapi-005-${PREFIX}`;
const RULE = `rule.suppressapi_005_${PREFIX}`;
const UNLOADED = `rule.suppressapi_005_unloaded_${PREFIX}`;
const TOKEN = `tok-suppressapi005-${PREFIX}`;

let apph: Awaited<ReturnType<typeof buildTestApp>>;
let config: Config;
let pool: pg.Pool;
let admin = "";

function get(url: string) {
  return apph.app.inject({ method: "GET", url, cookies: { cgsess: TOKEN } });
}

function setState(ruleId: string, payload: Record<string, unknown>) {
  return apph.app.inject({
    method: "POST",
    url: `/v1/rules/${ruleId}/state`,
    cookies: { cgsess: TOKEN },
    headers: { "x-csrf-token": `csrf-${TOKEN}` },
    payload,
  });
}

/** Every loaded rule, through the list's pages. */
async function allRules(): Promise<{ rule_id: string }[]> {
  const items: { rule_id: string }[] = [];
  let cursor: string | null = null;
  do {
    const res = await get(
      `/v1/rules?limit=2${cursor === null ? "" : `&cursor=${encodeURIComponent(cursor)}`}`,
    );
    expect(res.statusCode, res.body).toBe(200);
    const page = res.json();
    items.push(...page.items);
    cursor = page.next_cursor;
  } while (cursor !== null);
  return items;
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = new pg.Pool({ connectionString: config.API_PG_URL });
  apph = await buildTestApp(config);
  admin = await insertUserDirect(config, {
    email: `admin-${PREFIX}@suppressapi005.test`,
    role: "admin",
    orgId: ORG,
  });
  await seedSession(config, { token: TOKEN, userId: admin, role: "admin", orgId: ORG });
  await ensureCatalogRule(config, { ruleId: RULE, title: "The rule of ac 005" });
  await ensureCatalogRule(config, { ruleId: UNLOADED, loaded: false });
});
afterAll(async () => {
  await apph?.close();
  await pool?.end();
});

test("suppressapi_ac_005: the list holds the loaded rules alone, each with the catalog's fields, and pages by rule id", async () => {
  const rules = await allRules();
  const ids = rules.map((r) => r.rule_id);
  expect(ids).toContain(RULE);
  expect(ids).not.toContain(UNLOADED);
  expect(ids).toEqual([...ids].sort());
  expect(new Set(ids).size).toBe(ids.length);
  expect(rules.find((r) => r.rule_id === RULE)).toEqual({
    rule_id: RULE,
    title: "The rule of ac 005",
    level: "high",
    severity_id: 4,
    category: "process_creation",
    class_uid: 1007,
    cg_mitre: { tactics: ["execution"], techniques: ["T1059.001"] },
    loaded: true,
    enabled: true,
    state: null,
    alerts_30d: 0,
    suppressed_30d: 0,
    active_suppressions: 0,
  });
  // A rule no longer loaded is read by its id.
  const unloaded = await get(`/v1/rules/${UNLOADED}`);
  expect(unloaded.statusCode).toBe(200);
  expect(unloaded.json().loaded).toBe(false);
  expect((await get("/v1/rules/rule.never_in_the_catalog")).statusCode).toBe(404);
  expect((await get("/v1/rules/not-a-rule-id")).statusCode).toBe(404);
});

test("suppressapi_ac_005: the 30-day counts leave out an older alert and count a suppressed one apart; active suppressions leave out an expired and a revoked one", async () => {
  const agent = globalThis.crypto.randomUUID();
  await ensureAgent(config, agent, ORG);
  const active = await insertSuppressionRow(config, { orgId: ORG, ruleId: RULE });
  await insertSuppressionRow(config, {
    orgId: ORG,
    ruleId: RULE,
    backdated: { createdAt: "now() - interval '9 days'", expiresAt: "now() - interval '1 day'" },
  });
  await insertSuppressionRow(config, { orgId: ORG, ruleId: RULE, revokedBy: admin });
  await insertDetectionAlert(config, {
    agentId: agent,
    orgId: ORG,
    ruleId: RULE,
    createdAt: "now() - interval '31 days'",
  });
  await insertDetectionAlert(config, { agentId: agent, orgId: ORG, ruleId: RULE });
  await insertDetectionAlert(config, { agentId: agent, orgId: ORG, ruleId: RULE });
  await insertDetectionAlert(config, {
    agentId: agent,
    orgId: ORG,
    ruleId: RULE,
    suppressionId: active,
  });
  // Another org's alert counts for its own org alone.
  await ensureAgent(config, agent, ORG);
  const other = globalThis.crypto.randomUUID();
  await ensureAgent(config, other, `${ORG}-other`);
  await insertDetectionAlert(config, { agentId: other, orgId: `${ORG}-other`, ruleId: RULE });

  const rule = (await get(`/v1/rules/${RULE}`)).json();
  expect(rule).toMatchObject({ alerts_30d: 2, suppressed_30d: 1, active_suppressions: 1 });
});

test("suppressapi_ac_005: an admin's disable answers 200 with rule.disable and a history row; the same state 409; a rule not loaded 409; an unknown one 404", async () => {
  const res = await setState(RULE, { enabled: false, reason: "no Office on these hosts" });
  expect(res.statusCode, res.body).toBe(200);
  expect(res.headers["cache-control"]).toBe("no-store");
  const body = res.json();
  expect(body).toMatchObject({
    rule_id: RULE,
    enabled: false,
    state: {
      enabled: false,
      reason: "no Office on these hosts",
      changed_by_email: `admin-${PREFIX}@suppressapi005.test`,
    },
  });
  const audit = await pool.query(
    "SELECT action, user_id::text, detail FROM audit_log WHERE target_id = $1 ORDER BY id",
    [RULE],
  );
  expect(audit.rows).toEqual([{ action: "rule.disable", user_id: admin, detail: null }]);
  const history = await pool.query(
    `SELECT object_kind, field, old_value, new_value, reason FROM ingest.detection_control_history
      WHERE org_id = $1 AND object_id = $2 ORDER BY history_id`,
    [ORG, RULE],
  );
  expect(history.rows).toEqual([
    {
      object_kind: "rule",
      field: "enabled",
      old_value: null,
      new_value: "false",
      reason: "no Office on these hosts",
    },
  ]);

  const again = await setState(RULE, { enabled: false, reason: "still not" });
  expect(again.statusCode).toBe(409);
  expect(again.json()).toEqual({ error: "state_unchanged" });

  const back = await setState(RULE, { enabled: true, reason: "Office deployed after all" });
  expect(back.statusCode).toBe(200);
  expect(back.json().enabled).toBe(true);
  const actions = await pool.query(
    "SELECT action FROM audit_log WHERE target_id = $1 ORDER BY id",
    [RULE],
  );
  expect(actions.rows.map((r) => r.action)).toEqual(["rule.disable", "rule.enable"]);

  const unloaded = await setState(UNLOADED, { enabled: false, reason: "r" });
  expect(unloaded.statusCode).toBe(409);
  expect(unloaded.json()).toEqual({ error: "rule_not_loaded" });
  expect(
    (await setState("rule.never_in_the_catalog", { enabled: false, reason: "r" })).statusCode,
  ).toBe(404);
  for (const payload of [
    { enabled: "false", reason: "r" },
    { enabled: false, reason: "" },
    { enabled: false },
    { enabled: false, reason: "r", extra: 1 },
  ]) {
    expect((await setState(RULE, payload)).statusCode).toBe(400);
  }
});
