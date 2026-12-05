import "reflect-metadata";
import type { webcrypto } from "node:crypto";
import * as x509 from "@peculiar/x509";
import type { Pool } from "pg";
import {
  LEGACY_FIRST_BYTE,
  type SealingKey,
  deriveSealingKey,
  openLegacyValue,
  openValue,
  sealValue,
} from "./sealed.js";

// @peculiar/x509 issues over Node's native WebCrypto (SPEC-004 FR-006,
// verified viable in ADR-0007 §Context). reflect-metadata is required by
// @peculiar/x509 v2's tsyringe DI and must be imported before use.
const webcryptoProvider = globalThis.crypto;
x509.cryptoProvider.set(webcryptoProvider);

const ALG = { name: "Ed25519" } as const;
const CA_SUBJECT = "CN=CyberGuard Ingest CA";
/** CA validity: 10 years — it must outlive every 90-day client cert it signs. */
const CA_VALIDITY_MS = 10 * 365 * 24 * 60 * 60 * 1000;

export interface ServerCa {
  /** The CA certificate PEM — agent trust anchor and server-cert issuer. */
  caCertPem: string;
  caCert: x509.X509Certificate;
  /** CA private key (Ed25519), used to sign client + server certs. */
  caPrivateKey: webcrypto.CryptoKey;
  /** CA public key, needed to re-attach to a loaded-from-PEM certificate. */
  caPublicKey: webcrypto.CryptoKey;
}

function pemToPkcs8Der(pem: string): Uint8Array {
  const b64 = pem
    .replace(/-----BEGIN [^-]+-----/g, "")
    .replace(/-----END [^-]+-----/g, "")
    .replace(/\s+/g, "");
  // new Uint8Array(buf) copies exactly the decoded bytes; do NOT use
  // `.buffer`, which exposes Node's shared 8 KB allocation pool.
  return new Uint8Array(Buffer.from(b64, "base64"));
}

async function exportPkcs8Pem(key: webcrypto.CryptoKey): Promise<string> {
  const der = await webcryptoProvider.subtle.exportKey("pkcs8", key);
  const b64 =
    Buffer.from(new Uint8Array(der))
      .toString("base64")
      .match(/.{1,64}/g) ?? [];
  return `-----BEGIN PRIVATE KEY-----\n${b64.join("\n")}\n-----END PRIVATE KEY-----\n`;
}

/** Where ingest logs at its start (SPEC-028 §Operational §2): the conversion's line. */
export interface CaLog {
  info(obj: Record<string, unknown>, msg: string): void;
}

const QUIET: CaLog = { info() {} };

/** The fixed message the key check signs (SPEC-028 §Operational §2). */
const KEY_CHECK = new TextEncoder().encode("cyberguard/sealed/v1/ca-key-check");

/** A CA key that does not open or does not match: the start stops (SPEC-028 §Operational
 *  §3). The message names the table and the reason, never the value. */
function keyRefused(reason: string): Error {
  return new Error(`ca: the CA's private key is refused: ${reason}`);
}

interface CaRow {
  cert_pem: string;
  private_key: Buffer;
}

async function readCaRow(pool: Pool): Promise<CaRow | null> {
  const res = await pool.query<CaRow>("SELECT cert_pem, private_key FROM ca WHERE id = 1");
  return res.rows[0] ?? null;
}

/**
 * Ensure the server CA exists: generate a self-signed Ed25519 root on first run and store
 * it in the single-row `ca` table, its private key sealed in this process under a key
 * derived from `passphrase` (SPEC-028); otherwise load the existing one. A key pgcrypto
 * wrote is converted to a sealed value first, read in this process. The opened key must be
 * the half of the CA certificate's public key. Postgres receives neither the passphrase nor
 * the key. Idempotent and race-safe via `INSERT … ON CONFLICT DO NOTHING` followed by a
 * re-read.
 */
export async function ensureCa(
  pool: Pool,
  passphrase: string,
  log: CaLog = QUIET,
): Promise<ServerCa> {
  const key = await deriveSealingKey(passphrase);
  let row = await readCaRow(pool);
  if (!row) {
    await makeCa(pool, key);
    // Re-read: if a concurrent instance won the INSERT, adopt its CA so every instance
    // signs with the same root.
    row = await readCaRow(pool);
    if (!row) {
      throw new Error("CA row vanished immediately after insert");
    }
  }
  let converted = 0;
  if (row.private_key[0] === LEGACY_FIRST_BYTE) {
    converted = await convertCaKey(pool, row.private_key, passphrase, key);
    row = await readCaRow(pool);
    if (!row) {
      throw new Error("CA row vanished during its conversion");
    }
  }
  log.info(
    { event: "sealed_conversion", table: "ca", converted },
    `ca: ${converted} value(s) converted from pgcrypto's format`,
  );
  return loadCa(row, key);
}

/** Make a CA and insert it, its key sealed; a concurrent instance's insert wins. */
async function makeCa(pool: Pool, key: SealingKey): Promise<void> {
  const keys = (await webcryptoProvider.subtle.generateKey(ALG, true, [
    "sign",
    "verify",
  ])) as webcrypto.CryptoKeyPair;
  const now = new Date();
  const caCert = await x509.X509CertificateGenerator.createSelfSigned(
    {
      serialNumber: randomSerial(),
      name: CA_SUBJECT,
      notBefore: new Date(now.getTime() - 60_000),
      notAfter: new Date(now.getTime() + CA_VALIDITY_MS),
      signingAlgorithm: ALG,
      keys,
      extensions: [
        new x509.BasicConstraintsExtension(true, undefined, true),
        new x509.KeyUsagesExtension(
          x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign,
          true,
        ),
      ],
    },
    webcryptoProvider,
  );
  const sealed = sealValue(key, await exportPkcs8Pem(keys.privateKey));
  await pool.query(
    "INSERT INTO ca (id, cert_pem, private_key) VALUES (1, $1, $2) ON CONFLICT (id) DO NOTHING",
    [caCert.toString("pem"), sealed],
  );
}

/**
 * Convert a CA key pgcrypto wrote (SPEC-028 §Operational §2, item 3): open it in this
 * process, seal it, and replace the value read. The number of rows changed: 0 when another
 * instance converted it first. A value the reader refuses stops the start.
 */
async function convertCaKey(
  pool: Pool,
  legacy: Buffer,
  passphrase: string,
  key: SealingKey,
): Promise<number> {
  const plaintext = openLegacyValue(legacy, passphrase);
  if (!plaintext) {
    throw keyRefused("a legacy value refused");
  }
  const res = await pool.query("UPDATE ca SET private_key = $1 WHERE id = 1 AND private_key = $2", [
    sealValue(key, plaintext),
    legacy,
  ]);
  return res.rowCount ?? 0;
}

/** Open the stored key and check it against the CA certificate's public key. */
async function loadCa(row: CaRow, key: SealingKey): Promise<ServerCa> {
  const opened = openValue(key, row.private_key);
  if (!opened.ok) {
    throw keyRefused(opened.reason);
  }
  const caCert = new x509.X509Certificate(row.cert_pem);
  // A value that opens but is no Ed25519 key is no half of the certificate's key either; its
  // error names the table, not the value (SPEC-028 §Operational §3).
  const caPrivateKey = (await webcryptoProvider.subtle
    .importKey("pkcs8", pemToPkcs8Der(opened.plaintext.toString("utf8")), ALG, true, ["sign"])
    .catch(() => {
      throw keyRefused("the key does not match its public half");
    })) as webcrypto.CryptoKey;
  const caPublicKey = (await caCert.publicKey.export(webcryptoProvider)) as webcrypto.CryptoKey;
  const signature = await webcryptoProvider.subtle.sign(ALG, caPrivateKey, KEY_CHECK);
  if (!(await webcryptoProvider.subtle.verify(ALG, caPublicKey, signature, KEY_CHECK))) {
    throw keyRefused("the key does not match its public half");
  }
  return { caCertPem: row.cert_pem, caCert, caPrivateKey, caPublicKey };
}

function randomSerial(): string {
  return Buffer.from(webcryptoProvider.getRandomValues(new Uint8Array(16))).toString("hex");
}
