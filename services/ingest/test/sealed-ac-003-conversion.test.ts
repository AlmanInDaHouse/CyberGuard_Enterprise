import type { webcrypto } from "node:crypto";
import "reflect-metadata";
import * as x509 from "@peculiar/x509";
import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import { issueClientCert } from "../src/cert.js";
import type { Config } from "../src/config.js";
import { buildServices } from "../src/services.js";
import {
  type LoggedPostgres,
  captureLog,
  legacyEncrypt,
  startLoggedPostgres,
} from "./helpers/sealed.js";

// sealed_ac_003 — SPEC-028 §Operational §2, in ingest's suite: a database whose CA key
// `pgp_sym_encrypt` wrote under the passphrase, written before the test turns sealed_ac_002's
// logging on. Ingest starts. Afterwards the key is a sealed value; a certificate the CA signs
// verifies against cert_pem; the log holds no passphrase; a second start converts nothing,
// its line counting 0.

let logged: LoggedPostgres;
let config: Config;
let caCertPem: string;

/** A CA as ingest made one before SPEC-028: its certificate and its key's PKCS#8 PEM. */
async function makeCa(): Promise<{ certPem: string; keyPem: string }> {
  const alg = { name: "Ed25519" } as const;
  const keys = (await globalThis.crypto.subtle.generateKey(alg, true, [
    "sign",
    "verify",
  ])) as webcrypto.CryptoKeyPair;
  const now = Date.now();
  const cert = await x509.X509CertificateGenerator.createSelfSigned(
    {
      serialNumber: "0a028003",
      name: "CN=CyberGuard Ingest CA",
      notBefore: new Date(now - 60_000),
      notAfter: new Date(now + 365 * 24 * 3600 * 1000),
      signingAlgorithm: alg,
      keys,
      extensions: [
        new x509.BasicConstraintsExtension(true, undefined, true),
        new x509.KeyUsagesExtension(
          x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign,
          true,
        ),
      ],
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

beforeAll(async () => {
  const suite = inject("ingestConfig");
  logged = await startLoggedPostgres();
  await logged.migrate();
  config = { ...suite, INGEST_PG_URL: logged.url };
  const ca = await makeCa();
  caCertPem = ca.certPem;
  const pool = new pg.Pool({ connectionString: logged.url });
  try {
    await pool.query("INSERT INTO ca (id, cert_pem, private_key) VALUES (1, $1, $2)", [
      ca.certPem,
      await legacyEncrypt(pool, ca.keyPem, config.INGEST_CA_PASSPHRASE),
    ]);
  } finally {
    await pool.end();
  }
  // The logging turns on after the legacy value is written.
  await logged.logEverything();
}, 240_000);
afterAll(async () => {
  await logged?.stop();
});

function converted(log: ReturnType<typeof captureLog>): unknown[] {
  return log.lines.filter((l) => l.obj.table === "ca").map((l) => l.obj.converted);
}

test("sealed_ac_003: ingest converts the CA key pgcrypto wrote, and a second start converts nothing", async () => {
  const log = captureLog();
  const services = await buildServices(config, [], log);
  try {
    expect(converted(log)).toEqual([1]);
    expect(services.ca.caCertPem).toBe(caCertPem);
    const stored = await services.pool.query<{ private_key: Buffer }>(
      "SELECT private_key FROM ca WHERE id = 1",
    );
    expect(stored.rows[0]?.private_key[0]).toBe(0x01);

    // A certificate the CA signs verifies against cert_pem.
    const subject = (await globalThis.crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ])) as webcrypto.CryptoKeyPair;
    const raw = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", subject.publicKey));
    const issued = await issueClientCert(services.ca, "sealed-ac-003-agent", raw);
    const leaf = new x509.X509Certificate(issued.certPem);
    const root = new x509.X509Certificate(caCertPem);
    expect(await leaf.verify({ publicKey: root.publicKey, signatureOnly: true })).toBe(true);
  } finally {
    await services.close();
  }

  // The log holds no passphrase.
  const logs = await logged.logs();
  expect(logs).toContain("UPDATE");
  expect(logs.includes(config.INGEST_CA_PASSPHRASE)).toBe(false);

  // A second start converts nothing.
  const again = captureLog();
  const second = await buildServices(config, [], again);
  await second.close();
  expect(converted(again)).toEqual([0]);
});
