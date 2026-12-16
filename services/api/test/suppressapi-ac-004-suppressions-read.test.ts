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

// suppressapi_ac_004 — SPEC-031 §Data contracts §4 and §5: the suppressions' list filters by rule
// and by state and pages by `(created_at, suppression_id)` descending; each object carries its
// state, its authors' emails and its count of alerts; a viewer reads a `user_name` condition as
// `null`, with `withheld: ["user_name"]`, and an analyst reads its value.

const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `suppressapi-004-${PREFIX}`;
const RULE = `rule.suppressapi_004_${PREFIX}`;
const OTHER_RULE = `rule.suppressapi_004_other_${PREFIX}`;
const LOGON_RULE = `rule.suppressapi_004_logon_${PREFIX}`;

type Role = "admin" | "analyst" | "viewer";

let apph: Awaited<ReturnType<typeof buildTestApp>>;
let config: Config;
let pool: pg.Pool;
const users: Record<Role, string> = { admin: "", analyst: "", viewer: "" };
const token = (role: Role) => `tok-suppressapi004-${PREFIX}-${role}`;

function get(url: string, role: Role = "admin") {
  return apph.app.inject({ method: "GET", url, cookies: { cgsess: token(role) } });
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = new pg.Pool({ connectionString: config.API_PG_URL });
  apph = await buildTestApp(config);
  for (const role of ["admin", "analyst", "viewer"] as Role[]) {
    users[role] = await insertUserDirect(config, {
      email: `${role}-${PREFIX}@suppressapi004.test`,
      role,
      orgId: ORG,
    });
    await seedSession(config, { token: token(role), userId: users[role], role, orgId: ORG });
  }
  await ensureCatalogRule(config, { ruleId: RULE, title: "The rule of ac 004" });
  await ensureCatalogRule(config, { ruleId: OTHER_RULE });
  await ensureCatalogRule(config, { ruleId: LOGON_RULE, classUid: 3002 });
});
afterAll(async () => {
  await apph?.close();
  await pool?.end();
});

test("suppressapi_ac_004: the list pages 205 suppressions as 200 and 5, newest first", async () => {
  const org = `${ORG}-paged`;
  const pager = `tok-suppressapi004-${PREFIX}-pager`;
  await seedSession(config, { token: pager, userId: users.admin, role: "admin", orgId: org });
  // One insert: one creation time, so the order is the ids', descending.
  await pool.query(
    `INSERT INTO ingest.alert_suppressions
       (suppression_id, org_id, rule_id, reason, created_by, expires_at)
     SELECT gen_random_uuid(), $1, $2, 'paged', gen_random_uuid(), now() + interval '30 days'
       FROM generate_series(1, 205)`,
    [org, RULE],
  );
  const read = (url: string) => apph.app.inject({ method: "GET", url, cookies: { cgsess: pager } });
  const first = await read("/v1/suppressions?limit=200");
  expect(first.statusCode, first.body).toBe(200);
  const page1 = first.json();
  expect(page1.items).toHaveLength(200);
  expect(page1.next_cursor).toEqual(expect.any(String));
  const second = await read(
    `/v1/suppressions?limit=200&cursor=${encodeURIComponent(page1.next_cursor)}`,
  );
  const page2 = second.json();
  expect(page2.items).toHaveLength(5);
  expect(page2.next_cursor).toBeNull();
  const all = [...page1.items, ...page2.items];
  expect(new Set(all.map((s: { suppression_id: string }) => s.suppression_id)).size).toBe(205);
  const keys: string[] = all.map(
    (s: { created_at: string; suppression_id: string }) => `${s.created_at} ${s.suppression_id}`,
  );
  // Descending: an ISO time and a canonical id compare as text.
  const sorted = [...keys].sort().reverse();
  expect(keys).toEqual(sorted);
  // A filter or a cursor the list does not know is a 400.
  expect((await read("/v1/suppressions?state=paused")).statusCode).toBe(400);
  expect((await read("/v1/suppressions?rule_id=not-a-rule")).statusCode).toBe(400);
  expect((await read("/v1/suppressions?cursor=xyz")).statusCode).toBe(400);
});

test("suppressapi_ac_004: the list filters by rule and by state; each object carries its state, authors and count", async () => {
  const active = await insertSuppressionRow(config, {
    orgId: ORG,
    ruleId: RULE,
    createdBy: users.admin,
    image: "C:/Tools/a.exe",
    reason: "the active one",
  });
  const expired = await insertSuppressionRow(config, {
    orgId: ORG,
    ruleId: RULE,
    createdBy: users.admin,
    backdated: { createdAt: "now() - interval '9 days'", expiresAt: "now() - interval '1 day'" },
  });
  const revoked = await insertSuppressionRow(config, {
    orgId: ORG,
    ruleId: RULE,
    createdBy: users.admin,
    revokedBy: users.admin,
  });
  const other = await insertSuppressionRow(config, { orgId: ORG, ruleId: OTHER_RULE });
  const agent = globalThis.crypto.randomUUID();
  await ensureAgent(config, agent, ORG);
  for (let i = 0; i < 2; i++) {
    await insertDetectionAlert(config, {
      agentId: agent,
      orgId: ORG,
      ruleId: RULE,
      suppressionId: active,
    });
  }

  const ids = async (query: string) =>
    (await get(`/v1/suppressions?${query}`))
      .json()
      .items.map((s: { suppression_id: string }) => s.suppression_id);
  expect((await ids(`rule_id=${RULE}`)).sort()).toEqual([active, expired, revoked].sort());
  expect(await ids(`rule_id=${OTHER_RULE}`)).toEqual([other]);
  expect(await ids(`rule_id=${RULE}&state=active`)).toEqual([active]);
  expect(await ids(`rule_id=${RULE}&state=expired`)).toEqual([expired]);
  expect(await ids(`rule_id=${RULE}&state=revoked`)).toEqual([revoked]);

  const one = await get(`/v1/suppressions/${active}`);
  expect(one.statusCode).toBe(200);
  expect(one.headers["cache-control"]).toBe("no-store");
  expect(one.json()).toMatchObject({
    suppression_id: active,
    rule_id: RULE,
    rule_title: "The rule of ac 004",
    conditions: { image: "C:/Tools/a.exe" },
    withheld: [],
    reason: "the active one",
    created_by_email: `admin-${PREFIX}@suppressapi004.test`,
    revoked_at: null,
    revoked_by_email: null,
    state: "active",
    alerts_suppressed: 2,
  });
  const gone = (await get(`/v1/suppressions/${revoked}`)).json();
  expect(gone.state).toBe("revoked");
  expect(gone.revoked_by_email).toBe(`admin-${PREFIX}@suppressapi004.test`);
  expect(gone.revoked_at).toEqual(expect.any(String));
  expect((await get(`/v1/suppressions/${expired}`)).json().state).toBe("expired");
  // Another org's suppression is not found.
  const foreign = await insertSuppressionRow(config, { orgId: `${ORG}-x`, ruleId: RULE });
  expect((await get(`/v1/suppressions/${foreign}`)).statusCode).toBe(404);
});

test("suppressapi_ac_004: a viewer reads a user_name condition as null, withheld; an analyst reads its value", async () => {
  const id = await insertSuppressionRow(config, {
    orgId: ORG,
    ruleId: LOGON_RULE,
    userName: "svc-backup",
    srcIp: "192.0.2.0/24",
  });
  const viewer = (await get(`/v1/suppressions/${id}`, "viewer")).json();
  expect(viewer.conditions).toEqual({ src_ip: "192.0.2.0/24", user_name: null });
  expect(viewer.withheld).toEqual(["user_name"]);
  const listed = (await get(`/v1/suppressions?rule_id=${LOGON_RULE}`, "viewer")).json().items;
  expect(listed[0].conditions.user_name).toBeNull();
  expect(listed[0].withheld).toEqual(["user_name"]);
  const analyst = (await get(`/v1/suppressions/${id}`, "analyst")).json();
  expect(analyst.conditions).toEqual({ src_ip: "192.0.2.0/24", user_name: "svc-backup" });
  expect(analyst.withheld).toEqual([]);
  expect(JSON.stringify(viewer)).not.toContain("svc-backup");
});
