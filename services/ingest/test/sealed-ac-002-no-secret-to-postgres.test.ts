import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { buildServices } from "../src/services.js";
import {
  type LoggedPostgres,
  caSealingKey,
  keyForms,
  openCaKey,
  pemBody,
  startLoggedPostgres,
} from "./helpers/sealed.js";

// sealed_ac_002 — SPEC-028 §Operational §1, in ingest's suite: no passphrase, key or plaintext
// key reaches Postgres. A Postgres of the test's own logs every statement with its parameters,
// set as its superuser for the test's database. Two starts of ingest, the CA made and then
// loaded; then the server's log holds neither the passphrase, nor the derived key in
// hexadecimal or base64, nor the CA key's PEM body, and does hold the test's marker parameter.
// The stored key's first byte is 0x01.

let logged: LoggedPostgres;
let config: Config;
const marker = `sealed-ac-002-marker-${globalThis.crypto.randomUUID()}`;

beforeAll(async () => {
  const suite = inject("ingestConfig");
  logged = await startLoggedPostgres();
  await logged.migrate();
  await logged.logEverything();
  config = { ...suite, INGEST_PG_URL: logged.url };
  const client = new pg.Client({ connectionString: logged.url });
  await client.connect();
  try {
    await client.query("SELECT $1::text AS sealed_ac_002", [marker]);
  } finally {
    await client.end();
  }
}, 240_000);
afterAll(async () => {
  await logged?.stop();
});

test("sealed_ac_002: the server's log holds no passphrase, key or CA key of ingest", async () => {
  // Two starts: the CA made, then loaded.
  const first = await buildServices(config);
  const madePem = first.ca.caCertPem;
  await first.close();
  const second = await buildServices(config);
  try {
    expect(second.ca.caCertPem).toBe(madePem);
    // The server's log: the logging was on, and the passphrase never reached it.
    const logs = await logged.logs();
    expect(logs).toContain(marker);
    expect(logs.includes(config.INGEST_CA_PASSPHRASE)).toBe(false);

    const stored = await second.pool.query<{ private_key: Buffer }>(
      "SELECT private_key FROM ca WHERE id = 1",
    );
    const value = stored.rows[0]?.private_key;
    expect(value?.[0]).toBe(0x01);
    const pem = value ? await openCaKey(config, value) : null;
    expect(pem).toMatch(/^-----BEGIN PRIVATE KEY-----/);

    // Nor did the derived key or the CA key's PEM body.
    const absent = [...keyForms(await caSealingKey(config)), ...pemBody(pem ?? "")];
    expect(absent.length).toBeGreaterThan(2);
    for (const v of absent) expect(logs.includes(v), v.slice(0, 6)).toBe(false);
  } finally {
    await second.close();
  }
});
