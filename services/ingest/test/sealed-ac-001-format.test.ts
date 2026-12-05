import { describe, expect, test } from "vitest";
import { deriveSealingKey, openValue, sealValue } from "../src/sealed.js";

// sealed_ac_001 — SPEC-028 §Data contracts §1 and §2: ingest's sealing module derives the
// known answer's key of its own context, ingest-ca-key, and seals and opens a value under it
// with the known nonce. It refuses that value with any one byte changed, under another
// passphrase's key, with a first byte other than 0x01, and shorter than 29 bytes or longer
// than 8192.

const PASSPHRASE = "cyberguard-test-passphrase";
const NONCE = Buffer.from("000102030405060708090a0b", "hex");
const PLAINTEXT = "-----BEGIN PRIVATE KEY-----\nsealed-ac-001\n-----END PRIVATE KEY-----\n";

const key = () => deriveSealingKey(PASSPHRASE);

describe("sealed_ac_001: the known answer", () => {
  test("ingest derives the key of ingest-ca-key", async () => {
    expect((await key()).bytes.toString("hex")).toBe(
      "7a8c0298eb7628756e1bc660ccba00c6a145c06d06a376babd696e028c4248eb",
    );
  });

  test("a value sealed with the known nonce opens", async () => {
    const sealed = sealValue(await key(), PLAINTEXT, NONCE);
    expect(sealed[0]).toBe(0x01);
    expect(sealed.subarray(1, 13).equals(NONCE)).toBe(true);
    expect(sealed.length).toBe(1 + 12 + Buffer.byteLength(PLAINTEXT) + 16);
    const opened = openValue(await key(), sealed);
    expect(opened.ok && opened.plaintext.toString("utf8")).toBe(PLAINTEXT);
  });
});

describe("sealed_ac_001: what does not open", () => {
  test("the value with any one byte changed", async () => {
    const value = sealValue(await key(), PLAINTEXT, NONCE);
    for (let i = 0; i < value.length; i++) {
      const changed = Buffer.from(value);
      changed[i] = (changed[i] as number) ^ 0x01;
      expect(openValue(await key(), changed).ok, `byte ${i}`).toBe(false);
    }
  });

  test("another passphrase's key", async () => {
    const value = sealValue(await key(), PLAINTEXT, NONCE);
    expect(openValue(await deriveSealingKey("another-passphrase"), value)).toEqual({
      ok: false,
      reason: "the tag does not verify",
    });
  });

  test("a first byte other than 0x01, pgcrypto's 0xc3 among them", async () => {
    for (const first of [0x00, 0x02, 0xc3, 0xff]) {
      const changed = sealValue(await key(), PLAINTEXT, NONCE);
      changed[0] = first;
      expect(openValue(await key(), changed)).toEqual({ ok: false, reason: "not a sealed value" });
    }
  });

  test("shorter than 29 bytes, or longer than 8192; 29 and 8192 open", async () => {
    const k = await key();
    const empty = sealValue(k, "");
    expect(empty.length).toBe(29);
    expect(openValue(k, empty).ok).toBe(true);
    expect(openValue(k, empty.subarray(0, 28))).toEqual({
      ok: false,
      reason: "not a sealed value",
    });
    const largest = sealValue(k, "x".repeat(8192 - 29));
    expect(largest.length).toBe(8192);
    expect(openValue(k, largest).ok).toBe(true);
    const tooLong = sealValue(k, "x".repeat(8192 - 28));
    expect(openValue(k, tooLong)).toEqual({ ok: false, reason: "not a sealed value" });
  });
});
