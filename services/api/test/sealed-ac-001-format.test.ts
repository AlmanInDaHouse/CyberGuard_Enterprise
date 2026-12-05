import { describe, expect, test } from "vitest";
import {
  SEALED_CONTEXTS,
  deriveSealingKey,
  openValue,
  sealValue,
  sealedOpenings,
} from "../src/sealed.js";

// sealed_ac_001 — SPEC-028 §Data contracts §1 and §2: the api's sealing module derives its
// two keys of the known answer, reproduces the sealed TOTP secret with the known nonce and
// opens it, and refuses a changed value, another user's id, another passphrase's key, a
// first byte other than 0x01, and a value shorter than 29 bytes or longer than 8192.

const PASSPHRASE = "cyberguard-test-passphrase";
const NONCE = Buffer.from("000102030405060708090a0b", "hex");
const SECRET = "JBSWY3DPEHPK3PXP";
const USER = "00000000-0000-4000-8000-000000000001";
const SEALED =
  "01000102030405060708090a0b7dcea5618f340de89c74d5b53ad22daa957d2126f6795b00bb210ba44d69e67e";

const totp = () => deriveSealingKey(PASSPHRASE, SEALED_CONTEXTS.totpSecret);
const forensic = () => deriveSealingKey(PASSPHRASE, SEALED_CONTEXTS.forensicKey);

describe("sealed_ac_001: the known answer", () => {
  test("the api derives the keys of api-forensic-key and api-totp-secret", async () => {
    expect((await forensic()).bytes.toString("hex")).toBe(
      "6c6bf9afc2c62e9a86ccb512eaaf6cecba2a012e1d21b35091e79ef895bbe085",
    );
    expect((await totp()).bytes.toString("hex")).toBe(
      "267bc3f21b385627d22295c9d3ae30a4bfda3ba29c033771b865b7cb38a7cb87",
    );
  });

  test("the sealed secret, 45 bytes, with the known nonce, and it opens", async () => {
    const sealed = sealValue(await totp(), SECRET, USER, NONCE);
    expect(sealed.length).toBe(45);
    expect(sealed.toString("hex")).toBe(SEALED);
    const opened = openValue(await totp(), Buffer.from(SEALED, "hex"), USER);
    expect(opened.ok && opened.plaintext.toString("utf8")).toBe(SECRET);
  });

  test("the user's id binds in lowercase: the same id in capitals opens it", async () => {
    const opened = openValue(await totp(), Buffer.from(SEALED, "hex"), USER.toUpperCase());
    expect(opened.ok).toBe(true);
  });

  test("the forensic key's value opens under its own key, bound to no user", async () => {
    const sealed = sealValue(await forensic(), "a-forensic-key", undefined, NONCE);
    const opened = openValue(await forensic(), sealed);
    expect(opened.ok && opened.plaintext.toString("utf8")).toBe("a-forensic-key");
    // Another context's key does not open it.
    expect(openValue(await totp(), sealed, USER).ok).toBe(false);
  });
});

describe("sealed_ac_001: what does not open", () => {
  test("the value with any one byte changed", async () => {
    const key = await totp();
    const value = Buffer.from(SEALED, "hex");
    for (let i = 0; i < value.length; i++) {
      const changed = Buffer.from(value);
      changed[i] = (changed[i] as number) ^ 0x01;
      expect(openValue(key, changed, USER).ok, `byte ${i}`).toBe(false);
    }
  });

  test("another user's id", async () => {
    const opened = openValue(
      await totp(),
      Buffer.from(SEALED, "hex"),
      "00000000-0000-4000-8000-000000000002",
    );
    expect(opened).toEqual({ ok: false, reason: "the tag does not verify" });
  });

  test("another passphrase's key", async () => {
    const other = await deriveSealingKey("another-passphrase", SEALED_CONTEXTS.totpSecret);
    expect(openValue(other, Buffer.from(SEALED, "hex"), USER)).toEqual({
      ok: false,
      reason: "the tag does not verify",
    });
  });

  test("a first byte other than 0x01, pgcrypto's 0xc3 among them", async () => {
    for (const first of [0x00, 0x02, 0xc3, 0xff]) {
      const changed = Buffer.from(SEALED, "hex");
      changed[0] = first;
      expect(openValue(await totp(), changed, USER)).toEqual({
        ok: false,
        reason: "not a sealed value",
      });
    }
  });

  test("shorter than 29 bytes, or longer than 8192; 29 and 8192 open", async () => {
    const key = await totp();
    const empty = sealValue(key, "", USER);
    expect(empty.length).toBe(29);
    expect(openValue(key, empty, USER).ok).toBe(true);
    expect(openValue(key, empty.subarray(0, 28), USER)).toEqual({
      ok: false,
      reason: "not a sealed value",
    });
    const largest = sealValue(key, "x".repeat(8192 - 29), USER);
    expect(largest.length).toBe(8192);
    expect(openValue(key, largest, USER).ok).toBe(true);
    const tooLong = sealValue(key, "x".repeat(8192 - 28), USER);
    expect(tooLong.length).toBe(8193);
    expect(openValue(key, tooLong, USER)).toEqual({ ok: false, reason: "not a sealed value" });
  });

  test("each attempt counts as an opening, opened or not", async () => {
    const key = await totp();
    const before = sealedOpenings();
    openValue(key, Buffer.from(SEALED, "hex"), USER);
    openValue(key, Buffer.alloc(3), USER);
    expect(sealedOpenings() - before).toBe(2);
  });
});
