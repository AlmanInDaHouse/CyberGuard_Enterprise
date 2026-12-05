import type { webcrypto } from "node:crypto";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import { buildApp } from "../src/app.js";
import { createAuthService } from "../src/auth/service.js";
import type { Config } from "../src/config.js";
import { runMigrations } from "../src/db/migrate.js";
import { SEALED_CONTEXTS, deriveSealingKey, sealValue } from "../src/sealed.js";
import { buildServices } from "../src/services.js";
import {
  DEFAULT_PASSWORD,
  KNOWN_TOTP_SECRET,
  currentTotp,
  insertUserDirect,
} from "./helpers/db.js";
import { captureLog, legacyEncrypt } from "./helpers/sealed.js";

// sealed_ac_005 — SPEC-028 §Operational §3: the forensic key sealed under another passphrase
// stops the api's start, and so does a key whose public half is not the row's, the error
// naming the table and not the value; a TOTP secret copied from another user's row is
// answered at the login as a wrong code, with a log line that names the user; a TOTP secret
// pgcrypto wrote under another passphrase is left as stored at the conversion, with its line,
// and the start goes on.

let suite: Config;

/** A database of the test's own, at the api's latest schema; its URL. */
async function throwaway(name: string): Promise<string> {
  const admin = new pg.Pool({ connectionString: suite.API_PG_URL });
  try {
    await admin.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
    await admin.query(`CREATE DATABASE ${name}`);
  } finally {
    await admin.end();
  }
  const url = new URL(suite.API_PG_URL);
  url.pathname = `/${name}`;
  await runMigrations({ API_PG_URL: url.toString() });
  return url.toString();
}

async function dropThrowaway(name: string): Promise<void> {
  const admin = new pg.Pool({ connectionString: suite.API_PG_URL });
  try {
    await admin.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
  } finally {
    await admin.end();
  }
}

/** An Ed25519 pair: the private key's PKCS#8 in base64, the raw public key. */
async function forensicPair(): Promise<{ privateB64: string; publicRaw: Buffer }> {
  const subtle = globalThis.crypto.subtle;
  const keys = (await subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as webcrypto.CryptoKeyPair;
  return {
    privateB64: Buffer.from(await subtle.exportKey("pkcs8", keys.privateKey)).toString("base64"),
    publicRaw: Buffer.from(await subtle.exportKey("raw", keys.publicKey)),
  };
}

beforeAll(() => {
  suite = inject("apiConfig");
});

describe("sealed_ac_005: the forensic key", () => {
  const DB = "sealed_ac_005_forensic";
  let url: string;
  beforeAll(async () => {
    url = await throwaway(DB);
  });
  afterAll(async () => {
    await dropThrowaway(DB);
  });

  async function storeKey(privateB64: string, passphrase: string, publicRaw: Buffer) {
    const key = await deriveSealingKey(passphrase, SEALED_CONTEXTS.forensicKey);
    const sealed = sealValue(key, privateB64);
    const pool = new pg.Pool({ connectionString: url });
    try {
      await pool.query("DELETE FROM forensic_key");
      await pool.query(
        "INSERT INTO forensic_key (id, private_key, public_key) VALUES (1, $1, $2)",
        [sealed, publicRaw],
      );
    } finally {
      await pool.end();
    }
    return sealed;
  }

  test("sealed under another passphrase, it stops the start, naming the table, not the value", async () => {
    const pair = await forensicPair();
    const sealed = await storeKey(pair.privateB64, "another-forensic-passphrase", pair.publicRaw);
    const err = await buildServices({ ...suite, API_PG_URL: url }).then(
      () => null,
      (e: unknown) => e as Error,
    );
    expect(err).not.toBeNull();
    expect(err?.message).toMatch(/forensic_key/);
    expect(err?.message).toMatch(/the tag does not verify/);
    expect(err?.message).not.toContain(pair.privateB64);
    expect(err?.message).not.toContain(sealed.toString("hex"));
    expect(err?.message).not.toContain(sealed.toString("base64"));
  });

  test("a sealed value that opens but is no key stops the start, naming the table", async () => {
    const pair = await forensicPair();
    await storeKey("bm90LWEta2V5", suite.API_FORENSIC_PASSPHRASE, pair.publicRaw);
    const err = await buildServices({ ...suite, API_PG_URL: url }).then(
      () => null,
      (e: unknown) => e as Error,
    );
    expect(err).not.toBeNull();
    expect(err?.message).toMatch(/forensic_key/);
    expect(err?.message).toMatch(/does not match its public half/);
  });

  test("a key whose public half is not the row's stops the start, naming the table", async () => {
    const pair = await forensicPair();
    const other = await forensicPair();
    await storeKey(pair.privateB64, suite.API_FORENSIC_PASSPHRASE, other.publicRaw);
    const err = await buildServices({ ...suite, API_PG_URL: url }).then(
      () => null,
      (e: unknown) => e as Error,
    );
    expect(err).not.toBeNull();
    expect(err?.message).toMatch(/forensic_key/);
    expect(err?.message).toMatch(/does not match its public half/);
    expect(err?.message).not.toContain(pair.privateB64);
  });
});

test("sealed_ac_005: a TOTP secret copied from another user's row is a wrong code, logged with the user", async () => {
  const owner = await insertUserDirect(suite, { email: "owner@sealed005.test", role: "viewer" });
  const copier = await insertUserDirect(suite, { email: "copier@sealed005.test", role: "viewer" });
  const services = await buildServices(suite);
  const log = captureLog();
  const app = buildApp({
    ...services,
    auth: createAuthService(services.pg, services.redis, suite, log),
  });
  await app.ready();
  try {
    await services.pg.query(
      "UPDATE users SET totp_secret = (SELECT totp_secret FROM users WHERE user_id = $1) WHERE user_id = $2",
      [owner, copier],
    );
    const res = await app.inject({
      method: "POST",
      url: "/v1/auth/login",
      remoteAddress: "198.51.100.171",
      payload: {
        email: "copier@sealed005.test",
        password: DEFAULT_PASSWORD,
        totp_code: currentTotp(KNOWN_TOTP_SECRET),
      },
    });
    expect(res.statusCode).toBe(401);
    expect(res.json()).toEqual({ error: "unauthorized" });
    const lines = log.lines.filter((l) => l.obj.user_id === copier);
    expect(lines).toHaveLength(1);
    expect(lines[0]?.obj.reason).toBe("the tag does not verify");
    expect(JSON.stringify(lines)).not.toContain(KNOWN_TOTP_SECRET);
  } finally {
    await app.close();
    await services.close();
  }
});

describe("sealed_ac_005: a TOTP secret pgcrypto wrote under another passphrase", () => {
  const DB = "sealed_ac_005_totp";
  let url: string;
  beforeAll(async () => {
    url = await throwaway(DB);
  });
  afterAll(async () => {
    await dropThrowaway(DB);
  });

  test("is left as stored at the conversion, with its line, and the start goes on", async () => {
    const userId = globalThis.crypto.randomUUID();
    const pool = new pg.Pool({ connectionString: url });
    let legacy: Buffer;
    try {
      legacy = await legacyEncrypt(pool, KNOWN_TOTP_SECRET, "another-totp-passphrase");
      await pool.query(
        `INSERT INTO users (user_id, org_id, email, password_hash, totp_secret, totp_enrolled, role)
         VALUES ($1, 'default', 'legacy@sealed005.test', 'argon2-placeholder', $2, true, 'viewer')`,
        [userId, legacy],
      );
    } finally {
      await pool.end();
    }
    const log = captureLog();
    const services = await buildServices({ ...suite, API_PG_URL: url }, log);
    try {
      const row = await services.pg.query<{ totp_secret: Buffer }>(
        "SELECT totp_secret FROM users WHERE user_id = $1",
        [userId],
      );
      expect(row.rows[0]?.totp_secret.equals(legacy)).toBe(true);
      const lines = log.lines.filter((l) => l.obj.user_id === userId);
      expect(lines).toHaveLength(1);
      expect(lines[0]?.obj.table).toBe("users");
      expect(lines[0]?.level).toBe("warn");
    } finally {
      await services.close();
    }
  });
});
