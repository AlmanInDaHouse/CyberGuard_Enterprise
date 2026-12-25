import { spawnSync } from "node:child_process";
import { createHash, type webcrypto } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { ensureCommandKey } from "../src/response/key.js";
import { SEALED_CONTEXTS, deriveSealingKey, openValue, sealValue } from "../src/sealed.js";
import { buildServices } from "../src/services.js";
import { throwawayDatabase } from "./helpers/response.js";

// responseapi_ac_007 — SPEC-037 §Data contracts §6 and SPEC-028 Amendment 2026-12-25 (SPEC-037):
// the command key is made at the api's first start, sealed at rest under a key of its own, and
// loaded at a second start; one that does not open, or does not match its public half, stops the
// start, the error naming the table and never the value. And `command-key.js` prints its public
// half and its id from API_PG_URL alone.

const PACKAGE_DIR = join(dirname(fileURLToPath(import.meta.url)), "..");
const subtle = globalThis.crypto.subtle;

let suite: Config;
/** The suite's configuration over a database of this file's own, whose key each test makes. */
let config: Config;
let pool: pg.Pool;
let drop: () => Promise<void>;

interface KeyRow {
  private_key: Buffer;
  public_key: Buffer;
  created_at: Date;
}

async function rows(): Promise<KeyRow[]> {
  return (await pool.query<KeyRow>("SELECT private_key, public_key, created_at FROM command_key"))
    .rows;
}

const sealing = (passphrase = config.API_FORENSIC_PASSPHRASE) =>
  deriveSealingKey(passphrase, SEALED_CONTEXTS.commandKey);

/** An Ed25519 pair: the private key's PKCS#8 in base64, the raw public key. */
async function pair(): Promise<{ privateB64: string; publicRaw: Buffer }> {
  const keys = (await subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as webcrypto.CryptoKeyPair;
  return {
    privateB64: Buffer.from(await subtle.exportKey("pkcs8", keys.privateKey)).toString("base64"),
    publicRaw: Buffer.from(await subtle.exportKey("raw", keys.publicKey)),
  };
}

/** Store `sealed` with `publicRaw` as the key, over any other. */
async function store(sealed: Buffer, publicRaw: Buffer): Promise<void> {
  await pool.query("DELETE FROM command_key");
  await pool.query("INSERT INTO command_key (id, private_key, public_key) VALUES (1, $1, $2)", [
    sealed,
    publicRaw,
  ]);
}

/** The error a start fails with. */
async function startError(): Promise<Error> {
  const err = await buildServices(config).then(
    async (services) => {
      await services.close();
      return null;
    },
    (e: unknown) => e as Error,
  );
  expect(err, "the api started").not.toBeNull();
  return err as Error;
}

async function verifies(publicRaw: Uint8Array, signature: Uint8Array, message: Uint8Array) {
  const key = await subtle.importKey("raw", publicRaw, { name: "Ed25519" }, false, ["verify"]);
  return subtle.verify({ name: "Ed25519" }, key, signature, message);
}

const idOf = (publicRaw: Uint8Array) =>
  `sha256:${createHash("sha256").update(publicRaw).digest("hex")}`;

beforeAll(async () => {
  suite = inject("apiConfig");
  const db = await throwawayDatabase(suite, "responseapi_ac_007");
  drop = db.drop;
  config = { ...suite, API_PG_URL: db.url };
  pool = new pg.Pool({ connectionString: db.url });
});
afterAll(async () => {
  await pool?.end();
  await drop?.();
});
beforeEach(async () => {
  await pool.query("DELETE FROM command_key");
});

describe("responseapi_ac_007 — the key at rest", () => {
  test("the first start makes one key, sealed; the second loads the same", async () => {
    const first = await buildServices(config);
    await first.close();
    const [row, ...others] = await rows();
    expect(others).toEqual([]);
    expect(row?.public_key.length).toBe(32);
    expect(row?.private_key[0]).toBe(0x01);

    // The plaintext is the PKCS#8 of the row's public half, in base64, and is nowhere in the row.
    const opened = openValue(await sealing(), row?.private_key as Buffer);
    const b64 = opened.ok ? opened.plaintext.toString("utf8") : "";
    const reimported = await subtle.importKey(
      "pkcs8",
      new Uint8Array(Buffer.from(b64, "base64")),
      { name: "Ed25519" },
      true,
      ["sign"],
    );
    const jwk = await subtle.exportKey("jwk", reimported);
    expect(jwk.x).toBe(row?.public_key.toString("base64url"));
    expect(row?.private_key.toString("latin1")).not.toContain(b64);

    const second = await buildServices(config);
    try {
      expect(await rows()).toEqual([row]);
      expect(Buffer.from(second.commandKey.publicKeyRaw)).toEqual(row?.public_key);
      expect(second.commandKey.id).toBe(idOf(row?.public_key as Buffer));
      const message = new TextEncoder().encode("responseapi_ac_007");
      const signature = await second.commandKey.sign(message);
      expect(await verifies(row?.public_key as Buffer, signature, message)).toBe(true);
    } finally {
      await second.close();
    }
  });

  test("it is a key of its own: neither the forensic key nor sealed as it is", async () => {
    const services = await buildServices(config);
    await services.close();
    const [row] = await rows();
    const forensic = await pool.query<{ public_key: Buffer }>(
      "SELECT public_key FROM forensic_key",
    );
    expect(row?.public_key.equals(forensic.rows[0]?.public_key as Buffer)).toBe(false);
    for (const [passphrase, context] of [
      [config.API_FORENSIC_PASSPHRASE, SEALED_CONTEXTS.forensicKey],
      [config.API_DB_ENC_PASSPHRASE, SEALED_CONTEXTS.commandKey],
    ] as const) {
      const other = await deriveSealingKey(passphrase, context);
      expect(openValue(other, row?.private_key as Buffer)).toEqual({
        ok: false,
        reason: "the tag does not verify",
      });
    }
  });

  test("starts at once keep one key between them", async () => {
    const keys = await Promise.all(
      [1, 2, 3].map(() => ensureCommandKey(pool, config.API_FORENSIC_PASSPHRASE)),
    );
    const [row, ...others] = await rows();
    expect(others).toEqual([]);
    expect(new Set(keys.map((key) => key.id))).toEqual(new Set([idOf(row?.public_key as Buffer)]));
  });
});

describe("responseapi_ac_007 — a key that is refused", () => {
  test("sealed under another passphrase, it stops the start", async () => {
    const { privateB64, publicRaw } = await pair();
    const sealed = sealValue(await sealing("another-forensic-passphrase"), privateB64);
    await store(sealed, publicRaw);
    const { message } = await startError();
    expect(message).toMatch(/^command_key: .*the tag does not verify$/);
    for (const value of [privateB64, sealed.toString("hex"), sealed.toString("base64")]) {
      expect(message).not.toContain(value);
    }
    // Left as it was: a start never replaces a key it cannot open.
    expect((await rows())[0]?.private_key.equals(sealed)).toBe(true);
  });

  test("a public half that is another key's stops the start", async () => {
    const { privateB64 } = await pair();
    await store(sealValue(await sealing(), privateB64), (await pair()).publicRaw);
    const { message } = await startError();
    expect(message).toMatch(/^command_key: .*the key does not match its public half$/);
    expect(message).not.toContain(privateB64);
  });

  test("a sealed value that is no key stops the start", async () => {
    await store(sealValue(await sealing(), "bm90LWEta2V5"), (await pair()).publicRaw);
    expect((await startError()).message).toMatch(
      /^command_key: .*the key does not match its public half$/,
    );
  });

  test("a value pgcrypto would write is refused, never converted", async () => {
    await store(Buffer.from("c30d0407030201", "hex"), (await pair()).publicRaw);
    expect((await startError()).message).toMatch(/^command_key: .*not a sealed value$/);
  });
});

describe("responseapi_ac_007 — command-key.js", () => {
  /** The command with no API_* variable but API_PG_URL. */
  function run(url: string) {
    const env = Object.fromEntries(
      Object.entries(process.env).filter(([name]) => !name.startsWith("API_")),
    );
    return spawnSync(process.execPath, ["--import", "tsx", "src/cli/command-key.ts"], {
      cwd: PACKAGE_DIR,
      encoding: "utf8",
      env: { ...env, API_PG_URL: url },
      timeout: 60_000,
    });
  }

  test("prints the public key in base64url and its id, and nothing private", async () => {
    const services = await buildServices(config);
    await services.close();
    const [row] = await rows();
    const { status, stdout, stderr } = run(config.API_PG_URL);
    expect(status, stderr).toBe(0);
    const key = (row?.public_key as Buffer).toString("base64url");
    expect(key).toHaveLength(43);
    expect(stdout).toBe(`${key}\n${idOf(row?.public_key as Buffer)}\n`);
    expect(stderr).toBe("");
  });

  test("before the api's first start it says so: exit 1, nothing on standard output", () => {
    const { status, stdout, stderr } = run(config.API_PG_URL);
    expect(status).toBe(1);
    expect(stdout).toBe("");
    expect(stderr).toBe(
      "cg-api command-key: no command key yet: the api generates it at its first start\n",
    );
  });

  test("a malformed API_PG_URL is refused with its name, exit 1", () => {
    const { status, stderr } = run("not a url");
    expect(status).toBe(1);
    expect(stderr).toContain("invalid configuration: API_PG_URL: must be a URL");
  });
});
