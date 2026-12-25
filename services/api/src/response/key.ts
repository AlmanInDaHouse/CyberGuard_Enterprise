import type { webcrypto } from "node:crypto";
import type { Pool } from "pg";
import { fingerprintOf } from "../forensic/fingerprint.js";
import {
  SEALED_CONTEXTS,
  type SealingKey,
  deriveSealingKey,
  openValue,
  sealValue,
} from "../sealed.js";

// SPEC-037 §Data contracts §6 / ADR-0023 §2 — the command key: the Ed25519 key with which the api
// signs what it orders the agents, each of which obeys the key its administrator gave its setup.
// It signs commands (`command.ts`) and, at the api's start, the text of its key check, and nothing
// else. It is not the forensic key, which signs evidence, nor ingest's CA, whose holder cannot
// make an order. At rest it is the forensic key's twin (`forensic/key.ts`): one row, the private
// key sealed in this process under the same passphrase with a context of its own (SPEC-028
// Amendment 2026-12-25), opened at the start and checked against its public half. No other format
// was ever stored, so nothing is converted.

const ALG = { name: "Ed25519" } as const;
const subtle = globalThis.crypto.subtle;

/** The fixed message the key check signs (SPEC-028 §Operational §2), which is no command: it is
 *  not JSON. */
const KEY_CHECK = new TextEncoder().encode("cyberguard/sealed/v1/command-key-check");

/** The loaded command key: a `sign(bytes)` over a private CryptoKey that cannot be exported. */
export interface CommandKey {
  /** The raw 32-byte Ed25519 public key. */
  readonly publicKeyRaw: Uint8Array;
  /** The `key_id` of what it signs: `sha256:` and its fingerprint's 64 hexadecimal digits. */
  readonly id: string;
  /** Ed25519-sign a command's canonical bytes: a 64-byte signature. */
  sign(data: Uint8Array): Promise<Uint8Array>;
}

/** A command key that does not open or does not match: the start stops (SPEC-028 §Operational
 *  §3). The message names the table and the reason, never the value. */
function keyRefused(reason: string): Error {
  return new Error(`command_key: the command private key is refused: ${reason}`);
}

interface KeyRow {
  private_key: Buffer;
  public_key: Buffer;
}

async function readKeyRow(pool: Pool): Promise<KeyRow | null> {
  const res = await pool.query<KeyRow>(
    "SELECT private_key, public_key FROM command_key WHERE id = 1",
  );
  return res.rows[0] ?? null;
}

/** Open the stored key and check it against the row's public key. */
async function loadCommandKey(row: KeyRow, key: SealingKey): Promise<CommandKey> {
  const opened = openValue(key, row.private_key);
  if (!opened.ok) throw keyRefused(opened.reason);
  const pkcs8 = new Uint8Array(Buffer.from(opened.plaintext.toString("utf8"), "base64"));
  // extractable=false: once loaded, the private key cannot be exported again. A value that opens
  // and is no Ed25519 key is no half of the row's public key either.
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
  return {
    publicKeyRaw,
    id: await fingerprintOf(publicKeyRaw),
    async sign(data) {
      return new Uint8Array(await subtle.sign(ALG, privateKey, data));
    },
  };
}

/** A new key's row: its private half sealed, its public half as it is. */
async function newKeyRow(key: SealingKey): Promise<KeyRow> {
  const keys = (await subtle.generateKey(ALG, true, ["sign", "verify"])) as webcrypto.CryptoKeyPair;
  const pkcs8 = Buffer.from(await subtle.exportKey("pkcs8", keys.privateKey));
  return {
    private_key: sealValue(key, pkcs8.toString("base64")),
    public_key: Buffer.from(await subtle.exportKey("raw", keys.publicKey)),
  };
}

/**
 * The command key, made and stored at the api's first start and loaded at every other, sealed
 * under a key derived from `passphrase`, the forensic key's (SPEC-028 Amendment 2026-12-25).
 * Postgres receives neither the passphrase nor the key. Starts at once keep one key: each inserts
 * only if there is none, and then reads the one stored. A key that is refused is left as it is,
 * and stops the start: making another would leave every endpoint that pinned it without orders.
 *
 * Requires the `0010_command_key` migration.
 */
export async function ensureCommandKey(pool: Pool, passphrase: string): Promise<CommandKey> {
  const key = await deriveSealingKey(passphrase, SEALED_CONTEXTS.commandKey);
  let row = await readKeyRow(pool);
  if (!row) {
    const made = await newKeyRow(key);
    await pool.query(
      "INSERT INTO command_key (id, private_key, public_key) VALUES (1, $1, $2) ON CONFLICT (id) DO NOTHING",
      [made.private_key, made.public_key],
    );
    row = await readKeyRow(pool);
    if (!row) throw new Error("command_key row vanished immediately after insert");
  }
  return loadCommandKey(row, key);
}
