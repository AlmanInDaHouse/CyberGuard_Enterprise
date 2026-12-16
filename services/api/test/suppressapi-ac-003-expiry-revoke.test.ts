import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { buildTestApp, insertUserDirect, seedSession } from "./helpers/db.js";
import { ensureCatalogRule, insertSuppressionRow } from "./helpers/detection.js";

// suppressapi_ac_003 — SPEC-031 §Operational §4: an active suppression's expiry changes to `days`
// after the database's present, never past 90 days after its creation (`400
// expiry_out_of_range`, the suppression unchanged), with its `suppression.expiry.change` row
// `{ from, to }`; its revocation stores the database's time and writes `suppression.revoke`. An
// expired or revoked suppression answers `409 suppression_inactive` to either.

const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `suppressapi-003-${PREFIX}`;
const RULE = `rule.suppressapi_003_${PREFIX}`;
const TOKEN = `tok-suppressapi003-${PREFIX}`;
const DAY_MS = 86_400_000;

let apph: Awaited<ReturnType<typeof buildTestApp>>;
let config: Config;
let pool: pg.Pool;
let admin = "";

function post(path: string, payload: Record<string, unknown>) {
  return apph.app.inject({
    method: "POST",
    url: path,
    cookies: { cgsess: TOKEN },
    headers: { "x-csrf-token": `csrf-${TOKEN}` },
    payload,
  });
}

async function row(id: string) {
  const r = await pool.query<{
    expires_at: Date;
    revoked_at: Date | null;
    revoked_by: string | null;
    revoked_recently: boolean | null;
  }>(
    `SELECT expires_at, revoked_at, revoked_by::text,
            revoked_at > now() - interval '1 minute' AS revoked_recently
       FROM ingest.alert_suppressions WHERE suppression_id = $1`,
    [id],
  );
  return r.rows[0];
}

async function audit(id: string) {
  const r = await pool.query<{ action: string; detail: Record<string, string> | null }>(
    "SELECT action, detail FROM audit_log WHERE target_id = $1 ORDER BY id",
    [id],
  );
  return r.rows;
}

async function dbNow(): Promise<number> {
  const r = await pool.query<{ now: Date }>("SELECT now() AS now");
  return r.rows[0]?.now.getTime() ?? 0;
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = new pg.Pool({ connectionString: config.API_PG_URL });
  apph = await buildTestApp(config);
  admin = await insertUserDirect(config, {
    email: `admin-${PREFIX}@suppressapi003.test`,
    role: "admin",
    orgId: ORG,
  });
  await seedSession(config, { token: TOKEN, userId: admin, role: "admin", orgId: ORG });
  await ensureCatalogRule(config, { ruleId: RULE });
});
afterAll(async () => {
  await apph?.close();
  await pool?.end();
});

test("suppressapi_ac_003: an expiry change answers 200 with the new expiry and writes { from, to }", async () => {
  const id = await insertSuppressionRow(config, { orgId: ORG, ruleId: RULE, days: 30 });
  const before = await row(id);
  const start = await dbNow();
  const res = await post(`/v1/suppressions/${id}/expiry`, { days: 3 });
  const end = await dbNow();
  expect(res.statusCode, res.body).toBe(200);
  expect(res.headers["cache-control"]).toBe("no-store");
  const after = await row(id);
  expect(res.json().expires_at).toBe(after?.expires_at.toISOString());
  expect(res.json().state).toBe("active");
  const expiry = after?.expires_at.getTime() ?? 0;
  expect(expiry).toBeGreaterThanOrEqual(start + 3 * DAY_MS);
  expect(expiry).toBeLessThanOrEqual(end + 3 * DAY_MS);
  expect(await audit(id)).toEqual([
    {
      action: "suppression.expiry.change",
      detail: {
        from: before?.expires_at.toISOString(),
        to: after?.expires_at.toISOString(),
      },
    },
  ]);
});

test("suppressapi_ac_003: an expiry past 90 days after the creation answers 400 expiry_out_of_range, unchanged", async () => {
  const id = await insertSuppressionRow(config, {
    orgId: ORG,
    ruleId: RULE,
    backdated: {
      createdAt: "now() - interval '50 days'",
      expiresAt: "now() + interval '10 days'",
    },
  });
  const before = await row(id);
  const res = await post(`/v1/suppressions/${id}/expiry`, { days: 41 });
  expect(res.statusCode).toBe(400);
  expect(res.json()).toEqual({ error: "expiry_out_of_range" });
  expect(await row(id)).toEqual(before);
  expect(await audit(id)).toEqual([]);
  // Within its 90 days, it lengthens.
  const ok = await post(`/v1/suppressions/${id}/expiry`, { days: 39 });
  expect(ok.statusCode, ok.body).toBe(200);
});

test("suppressapi_ac_003: a revocation answers 204, stores the database's time and writes suppression.revoke", async () => {
  const id = await insertSuppressionRow(config, { orgId: ORG, ruleId: RULE });
  const res = await post(`/v1/suppressions/${id}/revoke`, {});
  expect(res.statusCode).toBe(204);
  expect(res.body).toBe("");
  expect(res.headers["cache-control"]).toBe("no-store");
  const after = await row(id);
  expect(after?.revoked_recently).toBe(true);
  expect(after?.revoked_by).toBe(admin);
  expect(await audit(id)).toEqual([{ action: "suppression.revoke", detail: { rule_id: RULE } }]);
});

test("suppressapi_ac_003: an expired or a revoked suppression answers 409 suppression_inactive to each", async () => {
  const expired = await insertSuppressionRow(config, {
    orgId: ORG,
    ruleId: RULE,
    backdated: { createdAt: "now() - interval '20 days'", expiresAt: "now() - interval '1 hour'" },
  });
  const revoked = await insertSuppressionRow(config, {
    orgId: ORG,
    ruleId: RULE,
    revokedBy: admin,
  });
  for (const id of [expired, revoked]) {
    const before = await row(id);
    for (const [path, payload] of [
      [`/v1/suppressions/${id}/expiry`, { days: 5 }],
      [`/v1/suppressions/${id}/revoke`, {}],
    ] as const) {
      const res = await post(path, payload);
      expect(res.statusCode, path).toBe(409);
      expect(res.json()).toEqual({ error: "suppression_inactive" });
    }
    expect(await row(id)).toEqual(before);
    expect(await audit(id)).toEqual([]);
  }
});

test("suppressapi_ac_003: another org's suppression and an unknown one answer 404", async () => {
  const other = await insertSuppressionRow(config, { orgId: `${ORG}-other`, ruleId: RULE });
  for (const id of [other, globalThis.crypto.randomUUID()]) {
    expect((await post(`/v1/suppressions/${id}/revoke`, {})).statusCode).toBe(404);
    expect((await post(`/v1/suppressions/${id}/expiry`, { days: 1 })).statusCode).toBe(404);
  }
  expect((await post("/v1/suppressions/not-a-uuid/revoke", {})).statusCode).toBe(404);
});
