import type { webcrypto } from "node:crypto";
import "reflect-metadata";
import * as x509 from "@peculiar/x509";
import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { runPgMigrations } from "../src/db/migrate.js";
import { deriveSealingKey, sealValue } from "../src/sealed.js";
import { buildServices } from "../src/services.js";
import { createPgDatabase, dropPgDatabase, pgDatabaseUrl } from "./helpers/throwaway.js";

// sealed_ac_005 — SPEC-028 §Operational §3, in ingest's suite: the CA's key sealed under
// another passphrase stops ingest's start, and so does a key whose public half is not the
// CA certificate's; the error names the table, not the value.

const DB = "cyberguard_sealed_ac_005";
let suite: Config;
let config: Config;

/** A CA's certificate PEM and its key's PKCS#8 PEM. */
async function makeCa(): Promise<{ certPem: string; keyPem: string }> {
  const alg = { name: "Ed25519" } as const;
  const keys = (await globalThis.crypto.subtle.generateKey(alg, true, [
    "sign",
    "verify",
  ])) as webcrypto.CryptoKeyPair;
  const now = Date.now();
  const cert = await x509.X509CertificateGenerator.createSelfSigned(
    {
      serialNumber: "0a028005",
      name: "CN=CyberGuard Ingest CA",
      notBefore: new Date(now - 60_000),
      notAfter: new Date(now + 365 * 24 * 3600 * 1000),
      signingAlgorithm: alg,
      keys,
      extensions: [new x509.BasicConstraintsExtension(true, undefined, true)],
    },
    globalThis.crypto,
  );
  const der = await globalThis.crypto.subtle.exportKey("pkcs8", keys.privateKey);
  const b64 =
    Buffer.from(new Uint8Array(der))
      .toString("base64")
      .match(/.{1,64}/g) ?? [];
  const nl = String.fromCharCode(10);
  return {
    certPem: cert.toString("pem"),
    keyPem: `-----BEGIN PRIVATE KEY-----${nl}${b64.join(nl)}${nl}-----END PRIVATE KEY-----${nl}`,
  };
}

async function storeCa(certPem: string, keyPem: string, passphrase: string): Promise<Buffer> {
  const sealed = sealValue(await deriveSealingKey(passphrase), keyPem);
  const pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
  try {
    await pool.query("DELETE FROM ca");
    await pool.query("INSERT INTO ca (id, cert_pem, private_key) VALUES (1, $1, $2)", [
      certPem,
      sealed,
    ]);
  } finally {
    await pool.end();
  }
  return sealed;
}

async function startError(): Promise<Error | null> {
  return buildServices(config).then(
    async (services) => {
      await services.close();
      return null;
    },
    (e: unknown) => e as Error,
  );
}

beforeAll(async () => {
  suite = inject("ingestConfig");
  await createPgDatabase(suite.INGEST_PG_URL, DB);
  config = { ...suite, INGEST_PG_URL: pgDatabaseUrl(suite.INGEST_PG_URL, DB) };
  await runPgMigrations(config);
});
afterAll(async () => {
  await dropPgDatabase(suite.INGEST_PG_URL, DB);
});

test("sealed_ac_005: the CA key sealed under another passphrase stops the start, naming the table, not the value", async () => {
  const ca = await makeCa();
  const sealed = await storeCa(ca.certPem, ca.keyPem, "another-ca-passphrase");
  const err = await startError();
  expect(err).not.toBeNull();
  expect(err?.message).toMatch(/\bca\b/);
  expect(err?.message).toMatch(/the tag does not verify/);
  for (const line of ca.keyPem.split(String.fromCharCode(10)).filter((l) => l.length > 40)) {
    expect(err?.message).not.toContain(line);
  }
  expect(err?.message).not.toContain(sealed.toString("hex"));
  expect(err?.message).not.toContain(sealed.toString("base64"));
});

test("sealed_ac_005: a sealed value that opens but is no key stops the start, naming the table", async () => {
  const ca = await makeCa();
  await storeCa(ca.certPem, "not a key", config.INGEST_CA_PASSPHRASE);
  const err = await startError();
  expect(err).not.toBeNull();
  expect(err?.message).toMatch(/\bca\b/);
  expect(err?.message).toMatch(/does not match its public half/);
});

test("sealed_ac_005: a key whose public half is not the CA certificate's stops the start, naming the table", async () => {
  const ca = await makeCa();
  const other = await makeCa();
  await storeCa(other.certPem, ca.keyPem, config.INGEST_CA_PASSPHRASE);
  const err = await startError();
  expect(err).not.toBeNull();
  expect(err?.message).toMatch(/\bca\b/);
  expect(err?.message).toMatch(/does not match its public half/);
  for (const line of ca.keyPem.split(String.fromCharCode(10)).filter((l) => l.length > 40)) {
    expect(err?.message).not.toContain(line);
  }
});
