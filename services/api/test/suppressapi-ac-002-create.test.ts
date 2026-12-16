import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { buildTestApp, insertUserDirect, seedSession } from "./helpers/db.js";
import { ensureCatalogRule, insertSuppressionRow } from "./helpers/detection.js";
import { ensureAgent } from "./helpers/read-schema.js";
import { allowAudit, refuseAudit } from "./helpers/triage.js";

// suppressapi_ac_002 — SPEC-031 §Data contracts §4 and §6, §Operational §4: a suppression's
// creation, an admin's. It answers 201 with its expiry the database's time plus `days`; a body
// its schema refuses answers 400; a condition of another class `condition_not_applicable`, a rule
// not loaded `unknown_rule`, another org's agent `unknown_agent`, the org's 501st active
// suppression `409 suppression_limit`. Its `suppression.create` row holds the rule, the
// conditions' names and the expiry, never a condition's value nor the reason; when that row
// cannot be written, the answer is 503 and no suppression exists.

const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `suppressapi-002-${PREFIX}`;
const OTHER_ORG = `suppressapi-002-other-${PREFIX}`;
const PROCESS_RULE = `rule.suppressapi_002_process_${PREFIX}`;
const LOGON_RULE = `rule.suppressapi_002_logon_${PREFIX}`;
const NETWORK_RULE = `rule.suppressapi_002_network_${PREFIX}`;
const UNLOADED_RULE = `rule.suppressapi_002_unloaded_${PREFIX}`;
const IMAGE = "C:/Program Files/Tools/admintool.exe";
const REASON = "the IT team's inventory tool, ticket 7781";
const DAY_MS = 86_400_000;

let apph: Awaited<ReturnType<typeof buildTestApp>>;
let config: Config;
let pool: pg.Pool;
let admin = "";
let agent = "";
let otherAgent = "";
const TOKEN = `tok-suppressapi002-${PREFIX}`;

function create(body: unknown) {
  return apph.app.inject({
    method: "POST",
    url: "/v1/suppressions",
    cookies: { cgsess: TOKEN },
    headers: { "x-csrf-token": `csrf-${TOKEN}` },
    payload: body as Record<string, unknown>,
  });
}

const valid = (over: Record<string, unknown> = {}) => ({
  rule_id: PROCESS_RULE,
  conditions: { agent_id: agent, image: IMAGE },
  days: 30,
  reason: REASON,
  ...over,
});

async function count(org = ORG): Promise<number> {
  const r = await pool.query<{ n: number }>(
    "SELECT count(*)::int AS n FROM ingest.alert_suppressions WHERE org_id = $1",
    [org],
  );
  return r.rows[0]?.n ?? 0;
}

/** The org's active suppressions, by the database's clock. */
async function active(org: string): Promise<number> {
  const r = await pool.query<{ n: number }>(
    `SELECT count(*)::int AS n FROM ingest.alert_suppressions
      WHERE org_id = $1 AND revoked_at IS NULL AND expires_at > now()`,
    [org],
  );
  return r.rows[0]?.n ?? 0;
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = new pg.Pool({ connectionString: config.API_PG_URL });
  apph = await buildTestApp(config);
  admin = await insertUserDirect(config, {
    email: `admin-${PREFIX}@suppressapi002.test`,
    role: "admin",
    orgId: ORG,
  });
  await seedSession(config, { token: TOKEN, userId: admin, role: "admin", orgId: ORG });
  await ensureCatalogRule(config, { ruleId: PROCESS_RULE, classUid: 1007 });
  await ensureCatalogRule(config, { ruleId: LOGON_RULE, classUid: 3002 });
  await ensureCatalogRule(config, { ruleId: NETWORK_RULE, classUid: 4001 });
  await ensureCatalogRule(config, { ruleId: UNLOADED_RULE, classUid: 1007, loaded: false });
  agent = globalThis.crypto.randomUUID();
  otherAgent = globalThis.crypto.randomUUID();
  await ensureAgent(config, agent, ORG);
  await ensureAgent(config, otherAgent, OTHER_ORG);
});
afterAll(async () => {
  await apph?.close();
  await pool?.end();
});

test("suppressapi_ac_002: a creation answers 201, its expiry the database's time plus days", async () => {
  const res = await create(valid({ days: 7 }));
  expect(res.statusCode, res.body).toBe(201);
  expect(res.headers["cache-control"]).toBe("no-store");
  const body = res.json();
  expect(body).toMatchObject({
    rule_id: PROCESS_RULE,
    conditions: { agent_id: agent, image: IMAGE },
    withheld: [],
    reason: REASON,
    created_by_email: `admin-${PREFIX}@suppressapi002.test`,
    revoked_at: null,
    revoked_by_email: null,
    state: "active",
    alerts_suppressed: 0,
  });
  const stored = await pool.query<{ created_at: Date; expires_at: Date; at_db: boolean }>(
    `SELECT created_at, expires_at, created_at > now() - interval '1 minute' AS at_db
       FROM ingest.alert_suppressions WHERE suppression_id = $1`,
    [body.suppression_id],
  );
  const row = stored.rows[0];
  expect(row?.at_db).toBe(true);
  expect(row?.expires_at.getTime()).toBe((row?.created_at.getTime() ?? 0) + 7 * DAY_MS);
  expect(body.expires_at).toBe(row?.expires_at.toISOString());
  expect(body.created_at).toBe(row?.created_at.toISOString());
});

test("suppressapi_ac_002: a network condition is stored as its network", async () => {
  const res = await create({
    rule_id: LOGON_RULE,
    conditions: { src_ip: "192.0.2.10", user_name: "svc-backup" },
    days: 1,
    reason: "the backup account's nightly logon",
  });
  expect(res.statusCode, res.body).toBe(201);
  expect(res.json().conditions).toEqual({ src_ip: "192.0.2.10/32", user_name: "svc-backup" });
  const v6 = await create({
    rule_id: LOGON_RULE,
    conditions: { src_ip: "2001:db8:5:7::/64" },
    days: 1,
    reason: "a lab network",
  });
  expect(v6.statusCode, v6.body).toBe(201);
  expect(v6.json().conditions).toEqual({ src_ip: "2001:db8:5:7::/64" });
});

// SPEC-034 corr_ac_007 (§Operational §2): `image` applies to a class 4001 rule, the actor's
// image of its connection; `parent_image` still does not.
test("suppressapi_ac_002: image is created for a class 4001 rule with 201; parent_image is not applicable to it", async () => {
  const res = await create({
    rule_id: NETWORK_RULE,
    conditions: { image: "C:/Windows/System32/certutil.exe", dst_ip: "203.0.113.0/24" },
    days: 7,
    reason: "the update agent's certificate fetches",
  });
  expect(res.statusCode, res.body).toBe(201);
  expect(res.json().conditions).toEqual({
    image: "C:/Windows/System32/certutil.exe",
    dst_ip: "203.0.113.0/24",
  });
  const refused = await create({
    rule_id: NETWORK_RULE,
    conditions: { parent_image: "C:/Windows/explorer.exe" },
    days: 1,
    reason: "r",
  });
  expect(refused.statusCode).toBe(400);
  expect(refused.json()).toEqual({ error: "condition_not_applicable" });
});

test("suppressapi_ac_002: days 0 or 91, an unknown key, a host bit set and a control character answer 400", async () => {
  const before = await count();
  for (const body of [
    valid({ days: 0 }),
    valid({ days: 91 }),
    valid({ days: 1.5 }),
    valid({ extra: "x" }),
    valid({ conditions: { host: "pc-17" } }),
    valid({ reason: "" }),
    valid({ conditions: {}, reason: undefined }),
    { rule_id: LOGON_RULE, conditions: { src_ip: "192.0.2.10/24" }, days: 1, reason: "r" },
    { rule_id: LOGON_RULE, conditions: { src_ip: "2001:db8::1/64" }, days: 1, reason: "r" },
    { rule_id: LOGON_RULE, conditions: { src_ip: "not an address" }, days: 1, reason: "r" },
    valid({ conditions: { image: `C:/Tools/a${String.fromCharCode(9)}b.exe` } }),
    valid({ conditions: { image: `C:/Tools/a${String.fromCharCode(127)}b.exe` } }),
    valid({ conditions: { image: "x".repeat(1025) } }),
    { rule_id: LOGON_RULE, conditions: { user_name: "" }, days: 1, reason: "r" },
  ]) {
    const res = await create(body);
    expect(res.statusCode, JSON.stringify(body).slice(0, 120)).toBe(400);
    expect(res.json()).toEqual({ error: "bad_request" });
  }
  expect(await count()).toBe(before);
});

test("suppressapi_ac_002: another class's condition, a rule not loaded and another org's agent are refused by name", async () => {
  const before = await count();
  const cases: [Record<string, unknown>, string][] = [
    [valid({ conditions: { user_name: "alice" } }), "condition_not_applicable"],
    [valid({ conditions: { src_ip: "10.0.0.0/8" } }), "condition_not_applicable"],
    [
      { rule_id: LOGON_RULE, conditions: { image: IMAGE }, days: 1, reason: "r" },
      "condition_not_applicable",
    ],
    [
      { rule_id: LOGON_RULE, conditions: { dst_ip: "10.0.0.0/8" }, days: 1, reason: "r" },
      "condition_not_applicable",
    ],
    [valid({ rule_id: UNLOADED_RULE }), "unknown_rule"],
    [valid({ rule_id: "rule.never_in_the_catalog" }), "unknown_rule"],
    [valid({ conditions: { agent_id: otherAgent } }), "unknown_agent"],
    [valid({ conditions: { agent_id: globalThis.crypto.randomUUID() } }), "unknown_agent"],
  ];
  for (const [body, error] of cases) {
    const res = await create(body);
    expect(res.statusCode, error).toBe(400);
    expect(res.json()).toEqual({ error });
  }
  expect(await count()).toBe(before);
});

test("suppressapi_ac_002: the org's 501st active suppression answers 409 suppression_limit", async () => {
  const org = `suppressapi-002-full-${PREFIX}`;
  const user = await insertUserDirect(config, {
    email: `admin-full-${PREFIX}@suppressapi002.test`,
    role: "admin",
    orgId: org,
  });
  const token = `${TOKEN}-full`;
  await seedSession(config, { token, userId: user, role: "admin", orgId: org });
  // 500 active, and an expired and a revoked one, which do not count.
  await pool.query(
    `INSERT INTO ingest.alert_suppressions
       (suppression_id, org_id, rule_id, reason, created_by, expires_at)
     SELECT gen_random_uuid(), $1, $2, 'one of many', gen_random_uuid(), now() + interval '30 days'
       FROM generate_series(1, 500)`,
    [org, PROCESS_RULE],
  );
  await insertSuppressionRow(config, {
    orgId: org,
    ruleId: PROCESS_RULE,
    backdated: { createdAt: "now() - interval '20 days'", expiresAt: "now() - interval '1 day'" },
  });
  await insertSuppressionRow(config, { orgId: org, ruleId: PROCESS_RULE, revokedBy: user });
  const send = () =>
    apph.app.inject({
      method: "POST",
      url: "/v1/suppressions",
      cookies: { cgsess: token },
      headers: { "x-csrf-token": `csrf-${token}` },
      payload: { rule_id: PROCESS_RULE, conditions: {}, days: 30, reason: "one more" },
    });
  const res = await send();
  expect(res.statusCode).toBe(409);
  expect(res.json()).toEqual({ error: "suppression_limit" });
  expect(await count(org)).toBe(502);
  expect(await active(org)).toBe(500);
  // One of the active ones revoked, and the next creation passes.
  await pool.query(
    `UPDATE ingest.alert_suppressions SET revoked_at = now(), revoked_by = gen_random_uuid()
      WHERE suppression_id = (SELECT suppression_id FROM ingest.alert_suppressions
                               WHERE org_id = $1 AND revoked_at IS NULL AND expires_at > now()
                               LIMIT 1)`,
    [org],
  );
  expect((await send()).statusCode).toBe(201);
});

// SPEC-031 Amendment 2026-12-16: the creations of one org are serialized by the transaction's
// isolation, so that two that read the same count cannot both commit. Each of the org's inserts
// waits 300 ms in a trigger of the test's, so that every creation reads the count before any
// commits.
test("suppressapi_ac_002: concurrent creations for the org's 500th active suppression pass one, the others 409", async () => {
  const org = `suppressapi-002-race-${PREFIX}`;
  const user = await insertUserDirect(config, {
    email: `admin-race-${PREFIX}@suppressapi002.test`,
    role: "admin",
    orgId: org,
  });
  const token = `${TOKEN}-race`;
  await seedSession(config, { token, userId: user, role: "admin", orgId: org });
  await pool.query(
    `INSERT INTO ingest.alert_suppressions
       (suppression_id, org_id, rule_id, reason, created_by, expires_at)
     SELECT gen_random_uuid(), $1, $2, 'one of many', gen_random_uuid(), now() + interval '30 days'
       FROM generate_series(1, 499)`,
    [org, PROCESS_RULE],
  );
  await pool.query(`
    CREATE OR REPLACE FUNCTION public.suppressapi_002_slow_insert() RETURNS trigger
      LANGUAGE plpgsql AS $$
    BEGIN
      PERFORM pg_sleep(0.3);
      RETURN NEW;
    END
    $$`);
  await pool.query(`
    CREATE TRIGGER suppressapi_002_slow_insert BEFORE INSERT ON ingest.alert_suppressions
      FOR EACH ROW WHEN (NEW.org_id = '${org}')
      EXECUTE FUNCTION public.suppressapi_002_slow_insert()`);
  try {
    const answers = await Promise.all(
      Array.from({ length: 5 }, (_, n) =>
        apph.app.inject({
          method: "POST",
          url: "/v1/suppressions",
          cookies: { cgsess: token },
          headers: { "x-csrf-token": `csrf-${token}` },
          payload: { rule_id: PROCESS_RULE, conditions: {}, days: 30, reason: `racer ${n}` },
        }),
      ),
    );
    expect(answers.map((a) => a.statusCode).sort()).toEqual([201, 409, 409, 409, 409]);
    for (const a of answers.filter((x) => x.statusCode === 409)) {
      expect(a.json()).toEqual({ error: "suppression_limit" });
    }
  } finally {
    await pool.query("DROP TRIGGER suppressapi_002_slow_insert ON ingest.alert_suppressions");
  }
  expect(await active(org)).toBe(500);
});

test("suppressapi_ac_002: suppression.create holds the rule, the fields' names and the expiry, no value and no reason", async () => {
  const res = await create(valid({ conditions: { image: IMAGE, agent_id: agent } }));
  expect(res.statusCode).toBe(201);
  const body = res.json();
  const rows = await pool.query<{
    action: string;
    user_id: string;
    outcome: string;
    detail: Record<string, string>;
  }>("SELECT action, user_id::text, outcome, detail FROM audit_log WHERE target_id = $1", [
    body.suppression_id,
  ]);
  expect(rows.rows).toEqual([
    {
      action: "suppression.create",
      user_id: admin,
      outcome: "ok",
      detail: { rule_id: PROCESS_RULE, fields: "agent_id,image", expires_at: body.expires_at },
    },
  ]);
  const text = JSON.stringify(rows.rows[0]?.detail);
  expect(text).not.toContain(IMAGE);
  expect(text).not.toContain(agent);
  expect(text).not.toContain("ticket 7781");
  // A suppression without conditions names none.
  const none = await create(valid({ conditions: {} }));
  const row = await pool.query<{ detail: Record<string, string> }>(
    "SELECT detail FROM audit_log WHERE target_id = $1",
    [none.json().suppression_id],
  );
  expect(row.rows[0]?.detail.fields).toBe("");
});

test("suppressapi_ac_002: when suppression.create cannot be written, 503 and no suppression", async () => {
  const before = await count();
  await refuseAudit(pool, { userId: admin });
  try {
    const res = await create(valid({ reason: "refused audit" }));
    expect(res.statusCode).toBe(503);
    expect(res.json()).toEqual({ error: "unavailable" });
  } finally {
    await allowAudit(pool, { userId: admin });
  }
  expect(await count()).toBe(before);
  const left = await pool.query(
    "SELECT 1 FROM ingest.alert_suppressions WHERE org_id = $1 AND reason = 'refused audit'",
    [ORG],
  );
  expect(left.rows).toEqual([]);
});
