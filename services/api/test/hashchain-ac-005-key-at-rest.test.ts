import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { ensureForensicKey } from "../src/forensic/key.js";
import { SEALED_CONTEXTS, deriveSealingKey, openValue } from "../src/sealed.js";
import { openForensic } from "./helpers/sealed.js";

// SPEC-012 hashchain_ac_005 (SC-HC-005), as its Amendment 2026-12-05 (SPEC-028) reads it — the
// forensic key at rest. Against the REAL migrations in the suite's Postgres: ensureForensicKey
// round-trips seal → open → sign in the api's process; the stored private_key column is a
// sealed value (never the plaintext PKCS#8); and another passphrase's key does not open it.
// CI-able, no elevation.

let config: Config;
let pool: pg.Pool;

async function ed25519Verify(
  pubRaw: Uint8Array,
  sig: Uint8Array,
  msg: Uint8Array,
): Promise<boolean> {
  const key = await globalThis.crypto.subtle.importKey("raw", pubRaw, { name: "Ed25519" }, false, [
    "verify",
  ]);
  return globalThis.crypto.subtle.verify({ name: "Ed25519" }, key, sig, msg);
}

async function storedPrivateKey(): Promise<Buffer> {
  const stored = await pool.query<{ private_key: Buffer }>(
    "SELECT private_key FROM forensic_key WHERE id = 1",
  );
  const value = stored.rows[0]?.private_key;
  if (!value) throw new Error("forensic_key row missing after ensureForensicKey");
  return value;
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = new pg.Pool({ connectionString: config.API_PG_URL });
});
afterAll(async () => {
  await pool?.end();
});

test("hashchain_ac_005: the forensic key round-trips seal → open → sign in the api's process", async () => {
  // Bootstrap-or-load on the REAL migration (idempotent; another suite may have created it).
  const key = await ensureForensicKey(pool, config.API_FORENSIC_PASSPHRASE);

  // The opened private key signs; the public key verifies — the full round-trip.
  const msg = new TextEncoder().encode("forensic-key-at-rest-ac005");
  const sig = await key.sign(msg);
  expect(sig.length).toBe(64); // Ed25519 signature
  expect(key.publicKeyRaw.length).toBe(32); // raw Ed25519 public key
  expect(await ed25519Verify(key.publicKeyRaw, sig, msg)).toBe(true);
});

test("hashchain_ac_005: private_key is a sealed value at rest, never plaintext", async () => {
  await ensureForensicKey(pool, config.API_FORENSIC_PASSPHRASE);

  const sealed = await storedPrivateKey();
  expect(sealed[0]).toBe(0x01);
  const plaintextB64 = await openForensic(config, sealed);
  expect(plaintextB64?.length ?? 0).toBeGreaterThan(0);
  if (!plaintextB64) throw new Error("the stored forensic key does not open");

  // The sealed bytes never contain the plaintext base64 — the key is never stored clear.
  expect(sealed.toString("latin1")).not.toContain(plaintextB64);

  // The opened plaintext is a valid PKCS#8 Ed25519 private key (re-imports for signing).
  const reimported = await globalThis.crypto.subtle.importKey(
    "pkcs8",
    new Uint8Array(Buffer.from(plaintextB64, "base64")),
    { name: "Ed25519" },
    false,
    ["sign"],
  );
  expect(reimported.type).toBe("private");
});

test("hashchain_ac_005: another passphrase's key does not open the private key", async () => {
  await ensureForensicKey(pool, config.API_FORENSIC_PASSPHRASE);
  const other = await deriveSealingKey(
    "definitely-the-wrong-passphrase",
    SEALED_CONTEXTS.forensicKey,
  );
  expect(openValue(other, await storedPrivateKey())).toEqual({
    ok: false,
    reason: "the tag does not verify",
  });
});
