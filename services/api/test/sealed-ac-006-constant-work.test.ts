import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { sealedOpenings } from "../src/sealed.js";
import { buildTestApp, insertUserDirect } from "./helpers/db.js";

// sealed_ac_006 — SPEC-028 §Operational §4: a login for an unknown address, one for a
// disabled user and one for a user without credentials each open one sealed value, as a
// found row's does; so does a TOTP confirmation for an unknown user id. The openings are
// observed through the api's sealing module, which counts them.

let config: Config;
let apph: Awaited<ReturnType<typeof buildTestApp>>;
const CREDENTIALLESS = "01934abc-def0-7000-8c00-000000000628";

beforeAll(async () => {
  config = inject("apiConfig");
  await insertUserDirect(config, { email: "active@sealed006.test", role: "viewer" });
  await insertUserDirect(config, {
    email: "disabled@sealed006.test",
    role: "viewer",
    status: "disabled",
  });
  const pool = new pg.Pool({ connectionString: config.API_PG_URL });
  try {
    await pool.query(
      `INSERT INTO users (user_id, org_id, email, password_hash, totp_secret, totp_enrolled, role)
       VALUES ($1, 'default', 'invited@sealed006.test', NULL, NULL, false, 'analyst')`,
      [CREDENTIALLESS],
    );
  } finally {
    await pool.end();
  }
  apph = await buildTestApp(config);
});
afterAll(async () => {
  await apph?.close();
});

test.each([
  ["a found active user with a wrong password", "active@sealed006.test", "198.51.100.161"],
  ["an unknown address", "nobody@sealed006.test", "198.51.100.162"],
  ["a disabled user", "disabled@sealed006.test", "198.51.100.163"],
  ["a user without credentials", "invited@sealed006.test", "198.51.100.164"],
])("sealed_ac_006: a login for %s opens one sealed value", async (_label, email, ip) => {
  const before = sealedOpenings();
  const res = await apph.app.inject({
    method: "POST",
    url: "/v1/auth/login",
    remoteAddress: ip,
    payload: { email, password: "not-the-password-1", totp_code: "000000" },
  });
  expect(res.statusCode).toBe(401);
  expect(sealedOpenings() - before).toBe(1);
});

test("sealed_ac_006: a TOTP confirmation for an unknown user id opens one sealed value", async () => {
  const before = sealedOpenings();
  const res = await apph.app.inject({
    method: "POST",
    url: "/v1/auth/totp/confirm",
    remoteAddress: "198.51.100.165",
    payload: { userId: globalThis.crypto.randomUUID(), totp_code: "000000" },
  });
  expect(res.statusCode).toBe(401);
  expect(sealedOpenings() - before).toBe(1);
});
