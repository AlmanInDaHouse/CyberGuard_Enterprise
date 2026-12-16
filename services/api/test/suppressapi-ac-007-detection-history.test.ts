import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { buildTestApp, insertUserDirect, seedSession } from "./helpers/db.js";
import { ensureCatalogRule, insertSuppressionRow } from "./helpers/detection.js";
import { allowAudit, refuseAudit } from "./helpers/triage.js";

// suppressapi_ac_007 — SPEC-031 §Data contracts §4 and §6: the controls' history answers an admin
// alone, filters by object, and pages by `history_id` descending. Each request writes `audit.read`
// with its filters before it answers; when that row cannot be written, the answer is 503 with no
// rows.

const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `suppressapi-007-${PREFIX}`;
const RULE = `rule.suppressapi_007_${PREFIX}`;

type Role = "admin" | "analyst" | "viewer";

let apph: Awaited<ReturnType<typeof buildTestApp>>;
let config: Config;
let pool: pg.Pool;
const users: Record<Role, string> = { admin: "", analyst: "", viewer: "" };
const token = (role: Role) => `tok-suppressapi007-${PREFIX}-${role}`;
let suppression = "";

function get(url: string, role: Role = "admin") {
  return apph.app.inject({ method: "GET", url, cookies: { cgsess: token(role) } });
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = new pg.Pool({ connectionString: config.API_PG_URL });
  apph = await buildTestApp(config);
  for (const role of ["admin", "analyst", "viewer"] as Role[]) {
    users[role] = await insertUserDirect(config, {
      email: `${role}-${PREFIX}@suppressapi007.test`,
      role,
      orgId: ORG,
    });
    await seedSession(config, { token: token(role), userId: users[role], role, orgId: ORG });
  }
  await ensureCatalogRule(config, { ruleId: RULE });
  // A suppression created and revoked: two rows; a rule disabled and enabled: two more.
  suppression = await insertSuppressionRow(config, {
    orgId: ORG,
    ruleId: RULE,
    revokedBy: users.admin,
  });
  await pool.query(
    `INSERT INTO ingest.rule_states (org_id, rule_id, enabled, reason, changed_by)
     VALUES ($1, $2, false, 'off for a week', $3)`,
    [ORG, RULE, users.admin],
  );
  await pool.query(
    `UPDATE ingest.rule_states SET enabled = true, reason = 'back on'
      WHERE org_id = $1 AND rule_id = $2`,
    [ORG, RULE],
  );
});
afterAll(async () => {
  await apph?.close();
  await pool?.end();
});

interface Item {
  history_id: string;
  object_kind: string;
  object_id: string;
  field: string;
  old_value: string | null;
  new_value: string | null;
  reason: string | null;
  changed_at: string;
  changed_by_role: string;
}

test("suppressapi_ac_007: the history answers an admin alone", async () => {
  for (const role of ["analyst", "viewer"] as Role[]) {
    const res = await get("/v1/detection-history", role);
    expect(res.statusCode).toBe(403);
  }
  const res = await get("/v1/detection-history");
  expect(res.statusCode, res.body).toBe(200);
  expect(res.headers["cache-control"]).toBe("no-store");
  const items: Item[] = res.json().items;
  expect(items.map((i) => [i.object_kind, i.field, i.new_value])).toEqual([
    ["rule", "enabled", "true"],
    ["rule", "enabled", "false"],
    ["suppression", "revoked_at", expect.any(String)],
    ["suppression", "created", expect.any(String)],
  ]);
  expect(items[0]).toMatchObject({
    object_id: RULE,
    old_value: "false",
    reason: "back on",
    changed_by_role: expect.any(String),
  });
  expect(Object.keys(items[0] ?? {}).sort()).toEqual(
    [
      "changed_at",
      "changed_by_role",
      "field",
      "history_id",
      "new_value",
      "object_id",
      "object_kind",
      "old_value",
      "reason",
    ].sort(),
  );
});

test("suppressapi_ac_007: the history filters by object and pages", async () => {
  const bySuppression: Item[] = (
    await get(`/v1/detection-history?object_kind=suppression&object_id=${suppression}`)
  ).json().items;
  expect(bySuppression.map((i) => i.field)).toEqual(["revoked_at", "created"]);
  expect(bySuppression.every((i) => i.object_id === suppression)).toBe(true);
  const byRule: Item[] = (
    await get(`/v1/detection-history?object_kind=rule&object_id=${RULE}`)
  ).json().items;
  expect(byRule.map((i) => i.new_value)).toEqual(["true", "false"]);

  const first = (await get("/v1/detection-history?limit=3")).json();
  expect(first.items).toHaveLength(3);
  const rest = (
    await get(`/v1/detection-history?limit=3&cursor=${encodeURIComponent(first.next_cursor)}`)
  ).json();
  expect(rest.items).toHaveLength(1);
  expect(rest.next_cursor).toBeNull();
  for (const query of ["object_kind=incident", "object_id=nope", "since=yesterday", "cursor=x"]) {
    expect((await get(`/v1/detection-history?${query}`)).statusCode, query).toBe(400);
  }
});

test("suppressapi_ac_007: each request writes audit.read with its filters before it answers; 503 with no rows when it cannot", async () => {
  const mark = await pool.query<{ id: string }>(
    "SELECT coalesce(max(id), 0)::text AS id FROM audit_log",
  );
  const since = "2026-01-01T00:00:00Z";
  const res = await get(`/v1/detection-history?object_kind=rule&object_id=${RULE}&since=${since}`);
  expect(res.statusCode).toBe(200);
  const rows = await pool.query(
    "SELECT action, user_id::text, target_id, detail FROM audit_log WHERE id > $1 AND user_id = $2 ORDER BY id",
    [mark.rows[0]?.id, users.admin],
  );
  expect(rows.rows).toEqual([
    {
      action: "audit.read",
      user_id: users.admin,
      target_id: null,
      detail: { view: "detection_history", object_kind: "rule", object_id: RULE, since },
    },
  ]);

  await refuseAudit(pool, { userId: users.admin });
  try {
    const refused = await get("/v1/detection-history");
    expect(refused.statusCode).toBe(503);
    expect(refused.json()).toEqual({ error: "unavailable" });
  } finally {
    await allowAudit(pool, { userId: users.admin });
  }
});
