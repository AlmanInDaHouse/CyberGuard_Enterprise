import "reflect-metadata";
import { isIP } from "node:net";
import * as x509 from "@peculiar/x509";

// A certificate authority and one certificate it issued, made when the test runs, for the
// vendor of the tests. The same as services/ingest/test/helpers/tls-cert.ts does for the relay.

x509.cryptoProvider.set(globalThis.crypto);

const ALG = { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" } as const;

export interface TestPki {
  /** The authority's certificate, PEM. */
  caPem: string;
  /** The server's key, PKCS #8 PEM, and its certificate, PEM. */
  key: string;
  cert: string;
}

/** `host` is the address or the name that the server's certificate is for. */
export async function testPki(host = "127.0.0.1"): Promise<TestPki> {
  const { subtle } = globalThis.crypto;
  const life = {
    notBefore: new Date(Date.now() - 60_000),
    notAfter: new Date(Date.now() + 24 * 60 * 60 * 1000),
    signingAlgorithm: ALG,
  };
  const caKeys = await subtle.generateKey(ALG, true, ["sign", "verify"]);
  const ca = await x509.X509CertificateGenerator.createSelfSigned({
    ...life,
    serialNumber: "0a",
    name: "CN=Vendor Test CA",
    keys: caKeys,
    extensions: [
      new x509.BasicConstraintsExtension(true, undefined, true),
      new x509.KeyUsagesExtension(x509.KeyUsageFlags.keyCertSign, true),
    ],
  });
  const keys = await subtle.generateKey(ALG, true, ["sign", "verify"]);
  const leaf = await x509.X509CertificateGenerator.create({
    ...life,
    serialNumber: "0b",
    subject: `CN=${host}`,
    issuer: ca.subject,
    publicKey: keys.publicKey,
    signingKey: caKeys.privateKey,
    extensions: [
      new x509.BasicConstraintsExtension(false, undefined, true),
      new x509.KeyUsagesExtension(x509.KeyUsageFlags.digitalSignature, true),
      new x509.ExtendedKeyUsageExtension([x509.ExtendedKeyUsage.serverAuth]),
      new x509.SubjectAlternativeNameExtension([
        { type: isIP(host) === 0 ? "dns" : "ip", value: host },
      ]),
    ],
  });
  const der = Buffer.from(new Uint8Array(await subtle.exportKey("pkcs8", keys.privateKey)));
  const lines = der.toString("base64").match(/.{1,64}/g) ?? [];
  return {
    caPem: ca.toString("pem"),
    key: `-----BEGIN PRIVATE KEY-----\n${lines.join("\n")}\n-----END PRIVATE KEY-----\n`,
    cert: leaf.toString("pem"),
  };
}
