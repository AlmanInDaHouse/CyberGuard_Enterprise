import {
  createCipheriv,
  createDecipheriv,
  createHash,
  randomBytes,
  scrypt,
  timingSafeEqual,
} from "node:crypto";

// SPEC-028 — the api's secrets sealed in its own process. The forensic and command private keys
// and the TOTP secrets are sealed with AES-256-GCM under keys the api derives from its
// passphrases; Postgres stores and returns sealed values and never receives a passphrase,
// a key or a plaintext secret (§Operational §1). One copy of this module per service, each
// tested against the SPEC's known answer (Decision record 10; ingest's is
// services/ingest/src/sealed.ts).

/** The contexts of SPEC-028 §Data contracts §1: each is the salt of its key's derivation
 *  and its sealed values' additional authenticated data. */
export const SEALED_CONTEXTS = {
  forensicKey: "cyberguard/sealed/v1/api-forensic-key",
  commandKey: "cyberguard/sealed/v1/api-command-key",
  totpSecret: "cyberguard/sealed/v1/api-totp-secret",
} as const;
export type SealedContext = (typeof SEALED_CONTEXTS)[keyof typeof SEALED_CONTEXTS];

/** A key of §Data contracts §1, held in the process alone. */
export interface SealingKey {
  readonly context: SealedContext;
  readonly bytes: Buffer;
}

/** Where the api logs a conversion's count and a secret that does not open (SPEC-028
 *  §Operational §2 and §3); a line never holds a value. */
export interface SealedLog {
  info(obj: Record<string, unknown>, msg: string): void;
  warn(obj: Record<string, unknown>, msg: string): void;
}

/** The format's version, the first byte of every sealed value (§Data contracts §2). */
export const SEALED_VERSION = 0x01;
/** The first byte of every value pgcrypto wrote (§Data contracts §4). */
export const LEGACY_FIRST_BYTE = 0xc3;
const NONCE_BYTES = 12;
const TAG_BYTES = 16;
const MIN_SEALED_BYTES = 1 + NONCE_BYTES + TAG_BYTES;
const MAX_VALUE_BYTES = 8192;

/** scrypt's parameters (§Data contracts §1): 32 MiB of work, under a 64 MiB bound, since
 *  Node's default bound refuses them. */
const SCRYPT = { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 } as const;

const derived = new Map<string, Promise<SealingKey>>();

/**
 * The key of `context` derived from `passphrase`: `scrypt(P, C)`, 32 bytes. A process
 * derives each key once; a later call with the same passphrase returns the same key.
 */
export function deriveSealingKey(passphrase: string, context: SealedContext): Promise<SealingKey> {
  const id = `${context}\n${createHash("sha256").update(passphrase, "utf8").digest("hex")}`;
  let key = derived.get(id);
  if (!key) {
    key = new Promise<SealingKey>((resolve, reject) => {
      scrypt(
        Buffer.from(passphrase, "utf8"),
        Buffer.from(context, "utf8"),
        32,
        SCRYPT,
        (err, bytes) => (err ? reject(err) : resolve({ context, bytes })),
      );
    });
    key.catch(() => derived.delete(id));
    derived.set(id, key);
  }
  return key;
}

/** The additional authenticated data: the context, and for a TOTP secret `/` and the
 *  user's id in lowercase (§Data contracts §2). */
function aad(key: SealingKey, userId: string | undefined): Buffer {
  if (key.context === SEALED_CONTEXTS.totpSecret) {
    if (userId === undefined) throw new Error("a TOTP secret is sealed for a user");
    return Buffer.from(`${key.context}/${userId.toLowerCase()}`, "utf8");
  }
  if (userId !== undefined) throw new Error(`${key.context} is bound to no user`);
  return Buffer.from(key.context, "utf8");
}

/**
 * Seal `plaintext` under `key`: `0x01 ‖ nonce ‖ ciphertext ‖ tag`. A TOTP secret names its
 * user. The nonce is new for each seal; the tests give theirs for the known answer.
 */
export function sealValue(
  key: SealingKey,
  plaintext: string | Buffer,
  userId?: string,
  nonce: Buffer = randomBytes(NONCE_BYTES),
): Buffer {
  if (nonce.length !== NONCE_BYTES) throw new Error("a nonce is 12 bytes");
  const cipher = createCipheriv("aes-256-gcm", key.bytes, nonce, { authTagLength: TAG_BYTES });
  cipher.setAAD(aad(key, userId));
  const body =
    typeof plaintext === "string" ? Buffer.from(plaintext, "utf8") : Buffer.from(plaintext);
  const ciphertext = Buffer.concat([cipher.update(body), cipher.final()]);
  return Buffer.concat([Buffer.from([SEALED_VERSION]), nonce, ciphertext, cipher.getAuthTag()]);
}

/** Why a value did not open (§Operational §3); it never names the value. */
export type NotOpened = "not a sealed value" | "the tag does not verify";
export type Opened = { ok: true; plaintext: Buffer } | { ok: false; reason: NotOpened };

let openings = 0;

/** The openings this process has done, for the tests of the constant work (sealed_ac_006). */
export function sealedOpenings(): number {
  return openings;
}

/**
 * Open a sealed value: 29 to 8192 bytes, its first byte `0x01`, its tag verified under `key`
 * with its additional data. Nothing of the plaintext is returned before the tag verifies,
 * and a value that does not open is never read as another format.
 */
export function openValue(key: SealingKey, value: Buffer, userId?: string): Opened {
  openings += 1;
  const data = aad(key, userId);
  if (
    value.length < MIN_SEALED_BYTES ||
    value.length > MAX_VALUE_BYTES ||
    value[0] !== SEALED_VERSION
  ) {
    return { ok: false, reason: "not a sealed value" };
  }
  const nonce = value.subarray(1, 1 + NONCE_BYTES);
  const ciphertext = value.subarray(1 + NONCE_BYTES, value.length - TAG_BYTES);
  const tag = value.subarray(value.length - TAG_BYTES);
  const decipher = createDecipheriv("aes-256-gcm", key.bytes, nonce, {
    authTagLength: TAG_BYTES,
  });
  decipher.setAAD(data);
  decipher.setAuthTag(tag);
  try {
    const head = decipher.update(ciphertext);
    const plaintext = Buffer.concat([head, decipher.final()]);
    return { ok: true, plaintext };
  } catch {
    return { ok: false, reason: "the tag does not verify" };
  }
}

/** One packet of §Data contracts §4: a new-format header with a one-, two- or five-octet
 *  length; a partial length, an old-format header or a packet past the end is refused. */
function packetAt(buf: Buffer, at: number): { tag: number; body: Buffer; end: number } | null {
  const header = buf[at];
  if (header === undefined || (header & 0xc0) !== 0xc0) return null;
  const first = buf[at + 1];
  if (first === undefined) return null;
  let length: number;
  let start: number;
  if (first < 192) {
    length = first;
    start = at + 2;
  } else if (first < 224) {
    const second = buf[at + 2];
    if (second === undefined) return null;
    length = ((first - 192) << 8) + second + 192;
    start = at + 3;
  } else if (first === 255) {
    if (at + 6 > buf.length) return null;
    length = buf.readUInt32BE(at + 2);
    start = at + 6;
  } else {
    return null;
  }
  const end = start + length;
  if (end > buf.length) return null;
  return { tag: header & 0x3f, body: buf.subarray(start, end), end };
}

/** An iterated and salted S2K's coded count, in bytes (RFC 4880 §3.7.1.3). */
function s2kCount(coded: number): number {
  return (16 + (coded & 15)) << ((coded >> 4) + 6);
}

/**
 * Open a value pgcrypto's symmetric encryption wrote with its default options, in the one
 * shape SPEC-028 §Data contracts §4 states, under `passphrase`: the conversion's alone
 * (§Operational §2), never a request's path. Anything else is refused, whichever check
 * fails first; the detection code is compared in constant time.
 */
export function openLegacyValue(value: Buffer, passphrase: string): Buffer | null {
  if (value.length > MAX_VALUE_BYTES) return null;
  const session = packetAt(value, 0);
  if (!session || session.tag !== 3 || session.body.length !== 13) return null;
  const s = session.body;
  if (s[0] !== 4 || s[1] !== 7 || s[2] !== 3 || s[3] !== 2) return null;
  const coded = s[12] as number;
  if (coded < 96 || coded > 127) return null;
  const data = packetAt(value, session.end);
  if (!data || data.tag !== 18 || data.end !== value.length) return null;
  if (data.body[0] !== 1) return null;

  // The key: SHA-1 over the salt and the passphrase, repeated to the coded count, or hashed
  // whole once when they are longer; its first 16 bytes.
  const material = Buffer.concat([s.subarray(4, 12), Buffer.from(passphrase, "utf8")]);
  const count = s2kCount(coded);
  const hashed = material.length >= count ? material : Buffer.alloc(count, material);
  const key = createHash("sha1").update(hashed).digest().subarray(0, 16);

  const decipher = createDecipheriv("aes-128-cfb", key, Buffer.alloc(16));
  const plain = Buffer.concat([decipher.update(data.body.subarray(1)), decipher.final()]);

  // 18 bytes whose last two repeat their 15th and 16th; a literal packet; the detection code.
  if (plain.length < 18 || plain[16] !== plain[14] || plain[17] !== plain[15]) return null;
  const literal = packetAt(plain, 18);
  if (!literal || literal.tag !== 11 || literal.body.length < 6) return null;
  if (literal.body[0] !== 0x74 || literal.body[1] !== 0) return null;
  const mdc = literal.end;
  if (plain.length !== mdc + 22 || plain[mdc] !== 0xd3 || plain[mdc + 1] !== 0x14) return null;
  const expected = createHash("sha1")
    .update(plain.subarray(0, mdc + 2))
    .digest();
  if (!timingSafeEqual(expected, plain.subarray(mdc + 2))) return null;
  return Buffer.from(literal.body.subarray(6));
}
