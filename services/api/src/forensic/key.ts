import type { webcrypto } from "node:crypto";
import type { Pool } from "pg";
import {
  LEGACY_FIRST_BYTE,
  SEALED_CONTEXTS,
  type SealedLog,
  type SealingKey,
  deriveSealingKey,
  openLegacyValue,
  openValue,
  sealValue,
} from "../sealed.js";

// SPEC-012 §Data contracts §4 / ADR-0016 §5 — the DEDICATED forensic Ed25519 signing
// key, owned ENTIRELY by services/api. It signs the evidence hash-chain head `chain_N`
// (the `root_signature`; gate C). It is NEVER the ingest CA (ADR-0016 §5 + §Compliance
// line 103 — the ADR-0014 human↔agent boundary): this module lives wholly in
// services/api and never reaches into services/ingest for key material. Key-at-rest is
// sealed in the api's process (SPEC-028; ADR-0016 Amendment 2026-12-05 (SPEC-028)), as
// ingest seals its CA's key (services/ingest/src/ca.ts) — a single-row table, the private
// key sealed, opened at load and checked against its public half — but REIMPLEMENTED here,
// not imported (the boundary). SHA-256 / Ed25519 use native WebCrypto (Node >= 22 per
// package.json).

const ALG = { name: "Ed25519" } as const;
const subtle = globalThis.crypto.subtle;

/** The fixed message the key check signs (SPEC-028 §Operational §2). */
const KEY_CHECK = new TextEncoder().encode("cyberguard/sealed/v1/forensic-key-check");

const QUIET: SealedLog = { info() {}, warn() {} };

/**
 * The loaded forensic key: a `sign(bytes)` capability over an in-memory, NON-extractable
 * private CryptoKey, plus the raw 32-byte public key for embedding in the export
 * (SPEC-012 §3). The private key is never re-exportable from this object (it is imported
 * `extractable=false`) — defence in depth against accidental serialization (the §Compliance
 * "private key never crosses the boundary" rule, hashchain_ac_006).
 */
export interface ForensicKey {
  /** Raw 32-byte Ed25519 public key; the export embeds it base64url'd. */
  readonly publicKeyRaw: Uint8Array;
  /** Ed25519-sign arbitrary bytes (the 32-byte `chain_N`) → 64-byte signature. */
  sign(data: Uint8Array): Promise<Uint8Array>;
}

function toForensicKey(privateKey: webcrypto.CryptoKey, publicKeyRaw: Uint8Array): ForensicKey {
  return {
    publicKeyRaw,
    async sign(data: Uint8Array): Promise<Uint8Array> {
      return new Uint8Array(await subtle.sign(ALG, privateKey, data));
    },
  };
}

/** A forensic key that does not open or does not match: the start stops (SPEC-028
 *  §Operational §3). The message names the table and the reason, never the value. */
function keyRefused(reason: string): Error {
  return new Error(`forensic_key: the forensic private key is refused: ${reason}`);
}

interface KeyRow {
  private_key: Buffer;
  public_key: Buffer;
}

async function readKeyRow(pool: Pool): Promise<KeyRow | null> {
  const res = await pool.query<KeyRow>(
    "SELECT private_key, public_key FROM forensic_key WHERE id = 1",
  );
  return res.rows[0] ?? null;
}

/** Open the stored key and check it against the row's public key (SPEC-028 §Operational §2). */
async function loadForensicKey(row: KeyRow, key: SealingKey): Promise<ForensicKey> {
  const opened = openValue(key, row.private_key);
  if (!opened.ok) {
    throw keyRefused(opened.reason);
  }
  const pkcs8 = new Uint8Array(Buffer.from(opened.plaintext.toString("utf8"), "base64"));
  // extractable=false: once loaded, the private key cannot be re-exported.
  // A value that opens but is no Ed25519 key is no half of the row's public key either; its
  // error names the table, not the value (SPEC-028 §Operational §3).
  const privateKey = (await subtle.importKey("pkcs8", pkcs8, ALG, false, ["sign"]).catch(() => {
    throw keyRefused("the key does not match its public half");
  })) as webcrypto.CryptoKey;
  const publicKeyRaw = new Uint8Array(row.public_key);
  const publicKey = (await subtle.importKey("raw", publicKeyRaw, ALG, false, [
    "verify",
  ])) as webcrypto.CryptoKey;
  const signature = await subtle.sign(ALG, privateKey, KEY_CHECK);
  if (!(await subtle.verify(ALG, publicKey, signature, KEY_CHECK))) {
    throw keyRefused("the key does not match its public half");
  }
  return toForensicKey(privateKey, publicKeyRaw);
}

/**
 * Convert a forensic key pgcrypto wrote (SPEC-028 §Operational §2, item 3): open it in this
 * process, seal it, and replace the value read. The number of rows changed: 0 when another
 * instance converted it first. A value the reader refuses stops the start.
 */
async function convertForensicKey(
  pool: Pool,
  legacy: Buffer,
  passphrase: string,
  key: SealingKey,
): Promise<number> {
  const plaintext = openLegacyValue(legacy, passphrase);
  if (!plaintext) {
    throw keyRefused("a legacy value refused");
  }
  const res = await pool.query(
    "UPDATE forensic_key SET private_key = $1 WHERE id = 1 AND private_key = $2",
    [sealValue(key, plaintext), legacy],
  );
  return res.rowCount ?? 0;
}

/**
 * Ensure the dedicated forensic signing key exists: generate an Ed25519 keypair on first
 * run and persist it (private key PKCS#8 → base64 → sealed in this process under a key
 * derived from `passphrase`; public key raw 32 bytes, plaintext), otherwise load the existing
 * one. A key pgcrypto wrote is converted to a sealed value first, read in this process. The
 * opened key must be the half of the stored public key. Postgres receives neither the
 * passphrase nor the key (SPEC-028). Idempotent and race-safe via `INSERT … ON CONFLICT DO
 * NOTHING` followed by a re-read. The returned key always wraps a NON-extractable private
 * CryptoKey.
 *
 * Requires the `0003_forensic_key` migration to have run (the production entrypoint runs
 * migrations before buildServices, server.ts:22-25; the test harness in global-setup).
 */
export async function ensureForensicKey(
  pool: Pool,
  passphrase: string,
  log: SealedLog = QUIET,
): Promise<ForensicKey> {
  const key = await deriveSealingKey(passphrase, SEALED_CONTEXTS.forensicKey);
  let row = await readKeyRow(pool);
  if (!row) {
    const keys = (await subtle.generateKey(ALG, true, [
      "sign",
      "verify",
    ])) as webcrypto.CryptoKeyPair;
    const pkcs8 = new Uint8Array(await subtle.exportKey("pkcs8", keys.privateKey));
    const publicKeyRaw = new Uint8Array(await subtle.exportKey("raw", keys.publicKey));
    const sealed = sealValue(key, Buffer.from(pkcs8).toString("base64"));
    await pool.query(
      "INSERT INTO forensic_key (id, private_key, public_key) VALUES (1, $1, $2) ON CONFLICT (id) DO NOTHING",
      [sealed, Buffer.from(publicKeyRaw)],
    );
    // Re-read: if a concurrent instance won the INSERT, adopt its key so every instance
    // signs with the same forensic key.
    row = await readKeyRow(pool);
    if (!row) {
      throw new Error("forensic_key row vanished immediately after insert");
    }
  }
  let converted = 0;
  if (row.private_key[0] === LEGACY_FIRST_BYTE) {
    converted = await convertForensicKey(pool, row.private_key, passphrase, key);
    row = await readKeyRow(pool);
    if (!row) {
      throw new Error("forensic_key row vanished during its conversion");
    }
  }
  log.info(
    { event: "sealed_conversion", table: "forensic_key", converted },
    `forensic_key: ${converted} value(s) converted from pgcrypto's format`,
  );
  return loadForensicKey(row, key);
}
