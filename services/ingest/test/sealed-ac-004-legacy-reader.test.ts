import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import { openLegacyValue } from "../src/sealed.js";
import { legacyEncrypt } from "./helpers/sealed.js";

// sealed_ac_004 — SPEC-028 §Data contracts §4: ingest's reader of the values pgcrypto wrote
// opens `pgp_sym_encrypt`'s default output, written in the test's Postgres through a text
// parameter as ingest wrote it, and refuses every other shape: the outputs of Context
// item 4's seven other options, a plaintext of 20 000 bytes, a changed byte, the wrong
// passphrase and a value longer than 8192 bytes.

const PASSPHRASE = "sealed-ac-004-passphrase";
let pool: pg.Pool;

beforeAll(() => {
  pool = new pg.Pool({ connectionString: inject("ingestConfig").INGEST_PG_URL });
});
afterAll(async () => {
  await pool?.end();
});

/** A plaintext of `n` bytes of base32's alphabet, as a TOTP secret's text. */
function plaintextOf(n: number): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let s = "";
  for (let i = 0; i < n; i++) s += alphabet[(i * 7 + n) % alphabet.length];
  return s;
}

test.each([1, 32, 119, 3000])(
  "pgp_sym_encrypt's default output for a plaintext of %i bytes opens",
  async (n) => {
    const text = plaintextOf(n);
    for (let i = 0; i < 5; i++) {
      const value = await legacyEncrypt(pool, text, PASSPHRASE);
      expect(value[0]).toBe(0xc3);
      expect(openLegacyValue(value, PASSPHRASE)?.toString("utf8")).toBe(text);
    }
  },
);

test.each([
  "cipher-algo=aes256",
  "s2k-mode=1",
  "s2k-digest-algo=sha256",
  "compress-algo=1",
  "disable-mdc=1",
  "sess-key=1",
  "unicode-mode=1",
])("the output of %s is refused", async (option) => {
  const value = await legacyEncrypt(pool, plaintextOf(32), PASSPHRASE, option);
  expect(openLegacyValue(value, PASSPHRASE)).toBeNull();
});

test("a plaintext of 20 000 bytes, whose output has a partial length, is refused", async () => {
  const value = await legacyEncrypt(pool, plaintextOf(20_000), PASSPHRASE);
  // The data packet's length octet, after the 15-byte session key packet and its tag octet,
  // is a partial length (224 to 254).
  const lengthOctet = value[16] as number;
  expect(value[15]).toBe(0xd2);
  expect(lengthOctet >= 224 && lengthOctet <= 254).toBe(true);
  expect(openLegacyValue(value, PASSPHRASE)).toBeNull();
});

test("a value with any one byte changed is refused", async () => {
  const value = await legacyEncrypt(pool, plaintextOf(32), PASSPHRASE);
  expect(openLegacyValue(value, PASSPHRASE)).not.toBeNull();
  for (let i = 0; i < value.length; i++) {
    const changed = Buffer.from(value);
    changed[i] = (changed[i] as number) ^ 0x01;
    expect(openLegacyValue(changed, PASSPHRASE), `byte ${i}`).toBeNull();
  }
});

test("the wrong passphrase is refused", async () => {
  const value = await legacyEncrypt(pool, plaintextOf(32), PASSPHRASE);
  expect(openLegacyValue(value, "another-passphrase")).toBeNull();
});

test("a value longer than 8192 bytes is refused", async () => {
  const value = await legacyEncrypt(pool, plaintextOf(3000), PASSPHRASE);
  const padded = Buffer.concat([value, Buffer.alloc(8193 - value.length)]);
  expect(padded.length).toBe(8193);
  expect(openLegacyValue(padded, PASSPHRASE)).toBeNull();
});
