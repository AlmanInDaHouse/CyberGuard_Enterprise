import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import {
  buildTestApp,
  completeInvitationAsHolder,
  currentTotp,
  getUserByEmail,
  insertUserDirect,
  seedSession,
} from "./helpers/db.js";
import { openTotp } from "./helpers/sealed.js";

// auth_ac_008 — a user created through the api stores an Argon2 password hash and
// a sealed TOTP secret, never plaintext: a sealed value that opens to the user's secret in
// the api's process (SPEC-008 Amendment 2026-12-05 (SPEC-028), item 2).
//
// SPEC-026 §Operational §3 (debt #98): the api creates the user with no password and no
// secret, and the user's completion of the invitation sets both. So the property is asserted
// on the row that completion leaves (dashapi_ac_004 asserts the invitation's pending secret).
// (This AC deliberately exercises the REAL routes — not insertUserDirect — because the
// property under test is what they write.)

let apph: Awaited<ReturnType<typeof buildTestApp>>;
let config: Config;

beforeAll(async () => {
  config = inject("apiConfig");
  apph = await buildTestApp(config);
});
afterAll(async () => {
  await apph?.close();
});

test("a user created by invitation stores an Argon2 hash + sealed TOTP secret, never plaintext", async () => {
  const adminId = await insertUserDirect(config, { email: "admin@ac008.test", role: "admin" });
  await seedSession(config, { token: "tok-admin-ac008", userId: adminId, role: "admin" });

  const created = await apph.app.inject({
    method: "POST",
    url: "/v1/users",
    cookies: { cgsess: "tok-admin-ac008" },
    headers: { "x-csrf-token": "csrf-tok-admin-ac008" },
    payload: { email: "made@ac008.test", role: "viewer", totp_code: currentTotp() },
  });
  expect(created.statusCode).toBe(201);
  const { invitation } = created.json() as { invitation: { token: string } };
  const secret = await completeInvitationAsHolder(apph.app, invitation.token, "S3cret-passw0rd!");

  const row = await getUserByEmail(config, "made@ac008.test");
  expect(row).not.toBeNull();
  expect(row?.password_hash).not.toBe("S3cret-passw0rd!"); // never plaintext
  expect(row?.password_hash.startsWith("$argon2id$")).toBe(true); // Argon2id encoding
  // A sealed value, not the secret, that opens to it for its user alone.
  expect(row?.totp_secret.toString("latin1")).not.toContain(secret);
  expect(row?.totp_secret[0]).toBe(0x01);
  if (!row) return;
  expect(await openTotp(config, row.totp_secret, row.user_id)).toBe(secret);
  expect(await openTotp(config, row.totp_secret, adminId)).toBeNull();
});
