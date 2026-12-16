import type { webcrypto } from "node:crypto";
import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import { buildApp } from "../src/app.js";
import { hashPassword } from "../src/auth/password.js";
import { verifyExport } from "../src/cli/verify-export.js";
import type { Config } from "../src/config.js";
import { sealTimeline } from "../src/forensic/export.js";
import { fingerprintOf } from "../src/forensic/fingerprint.js";
import { buildServices } from "../src/services.js";
import { currentTotp } from "./helpers/db.js";
import {
  type LoggedPostgres,
  captureLog,
  legacyEncrypt,
  openTotp,
  startLoggedPostgres,
} from "./helpers/sealed.js";

// sealed_ac_003 — SPEC-028 §Operational §2, in the api's suite: a database whose forensic key,
// two users' TOTP secrets and an open invitation's pending one `pgp_sym_encrypt` wrote under
// the passphrases, written before the test turns sealed_ac_002's logging on. The api starts.
// Afterwards every one of them is a sealed value; an export verifies against the stored
// public_key; both users log in with codes of their secrets, and the invitation completes
// with a code of its pending secret; the log holds no passphrase; a second start converts
// nothing, its lines counting 0.

const PASSWORD = "Sealed-003-passw0rd";
const SECRETS = { a: "JBSWY3DPEHPK3PXP", b: "KRSXG5DSNFXGOIDB", invited: "MFRGGZDFMZTWQ2LK" };
let logged: LoggedPostgres;
let config: Config;
const ids = {
  a: globalThis.crypto.randomUUID(),
  b: globalThis.crypto.randomUUID(),
  invited: globalThis.crypto.randomUUID(),
};
const invitationToken = randomBytes(32).toString("base64url");
let publicRaw: Buffer;

beforeAll(async () => {
  const suite = inject("apiConfig");
  logged = await startLoggedPostgres();
  const url = await logged.migratedDatabase("cyberguard");
  config = { ...suite, API_PG_URL: url };
  const pool = new pg.Pool({ connectionString: url });
  try {
    // The forensic key as the api wrote it before SPEC-028.
    const subtle = globalThis.crypto.subtle;
    const keys = (await subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ])) as webcrypto.CryptoKeyPair;
    const privateB64 = Buffer.from(await subtle.exportKey("pkcs8", keys.privateKey)).toString(
      "base64",
    );
    publicRaw = Buffer.from(await subtle.exportKey("raw", keys.publicKey));
    await pool.query("INSERT INTO forensic_key (id, private_key, public_key) VALUES (1, $1, $2)", [
      await legacyEncrypt(pool, privateB64, config.API_FORENSIC_PASSPHRASE),
      publicRaw,
    ]);
    // Two users with a confirmed factor, and an invited user with an open invitation whose
    // pending secret was shown.
    const hash = await hashPassword(PASSWORD);
    for (const who of ["a", "b"] as const) {
      await pool.query(
        `INSERT INTO users (user_id, org_id, email, password_hash, totp_secret, totp_enrolled, role)
         VALUES ($1, 'default', $2, $3, $4, true, 'viewer')`,
        [
          ids[who],
          `${who}@sealed003.test`,
          hash,
          await legacyEncrypt(pool, SECRETS[who], config.API_DB_ENC_PASSPHRASE),
        ],
      );
    }
    await pool.query(
      `INSERT INTO users (user_id, org_id, email, password_hash, totp_secret, totp_enrolled, role)
       VALUES ($1, 'default', 'invited@sealed003.test', NULL, NULL, false, 'analyst')`,
      [ids.invited],
    );
    await pool.query(
      `INSERT INTO invitations (invitation_id, user_id, org_id, purpose, token_sha256, expires_at, pending_totp_secret)
       VALUES ($1, $2, 'default', 'invite', $3, now() + interval '72 hours', $4)`,
      [
        globalThis.crypto.randomUUID(),
        ids.invited,
        createHash("sha256").update(invitationToken, "ascii").digest(),
        await legacyEncrypt(pool, SECRETS.invited, config.API_DB_ENC_PASSPHRASE),
      ],
    );
  } finally {
    await pool.end();
  }
  // The logging turns on after the legacy values are written.
  await logged.logEverything("cyberguard");
}, 240_000);
afterAll(async () => {
  await logged?.stop();
});

/** The start's lines that count the conversions, by table. */
function conversions(log: ReturnType<typeof captureLog>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const l of log.lines) {
    if (typeof l.obj.converted === "number") out[String(l.obj.table)] = l.obj.converted;
  }
  return out;
}

test("sealed_ac_003: the api converts what pgcrypto wrote, and a second start converts nothing", async () => {
  const log = captureLog();
  const services = await buildServices(config, log);
  const app = buildApp(services);
  await app.ready();
  try {
    expect(conversions(log)).toEqual({
      forensic_key: 1,
      users: 2,
      invitations: 1,
    });

    // Every one of them is a sealed value.
    const values = await services.pg.query<{ v: Buffer }>(
      `SELECT private_key AS v FROM forensic_key
       UNION ALL SELECT totp_secret FROM users WHERE totp_secret IS NOT NULL
       UNION ALL SELECT pending_totp_secret FROM invitations`,
    );
    expect(values.rows).toHaveLength(4);
    for (const row of values.rows) expect(row.v[0]).toBe(0x01);
    const a = await services.pg.query<{ totp_secret: Buffer }>(
      "SELECT totp_secret FROM users WHERE user_id = $1",
      [ids.a],
    );
    const sealedA = a.rows[0]?.totp_secret;
    expect(sealedA && (await openTotp(config, sealedA, ids.a))).toBe(SECRETS.a);

    // An export verifies against the stored public_key.
    const dir = mkdtempSync(join(tmpdir(), "sealed-003-"));
    try {
      const exported = await sealTimeline(services, {
        incident_id: globalThis.crypto.randomUUID(),
        events: [],
        missing_cited_events: 0,
      });
      const file = join(dir, "export.json");
      writeFileSync(file, JSON.stringify(exported));
      const verdict = await verifyExport(await fingerprintOf(publicRaw), file);
      expect(verdict.code, verdict.line).toBe(0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }

    // Both users log in with codes of their secrets.
    for (const [who, ip] of [
      ["a", "198.51.100.191"],
      ["b", "198.51.100.192"],
    ] as const) {
      const res = await app.inject({
        method: "POST",
        url: "/v1/auth/login",
        remoteAddress: ip,
        payload: {
          email: `${who}@sealed003.test`,
          password: PASSWORD,
          totp_code: currentTotp(SECRETS[who]),
        },
      });
      expect(res.statusCode, `${who}: ${res.body}`).toBe(200);
    }
    // The invitation completes with a code of its pending secret.
    const done = await app.inject({
      method: "POST",
      url: "/v1/invitations/complete",
      remoteAddress: "198.51.100.193",
      payload: {
        token: invitationToken,
        password: PASSWORD,
        totp_code: currentTotp(SECRETS.invited),
      },
    });
    expect(done.statusCode, done.body).toBe(204);
  } finally {
    await app.close();
    await services.close();
  }

  // The log holds no passphrase.
  const logs = await logged.logs();
  expect(logs).toContain("UPDATE");
  expect(logs.includes(config.API_DB_ENC_PASSPHRASE)).toBe(false);
  expect(logs.includes(config.API_FORENSIC_PASSPHRASE)).toBe(false);

  // A second start converts nothing.
  const again = captureLog();
  const second = await buildServices(config, again);
  await second.close();
  expect(conversions(again)).toEqual({ forensic_key: 0, users: 0, invitations: 0 });
});
