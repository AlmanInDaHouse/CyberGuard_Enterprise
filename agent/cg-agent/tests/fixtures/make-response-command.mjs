// Writes response-command.json beside this file: the known answer of SPEC-037 response_ac_001, a
// `kill` signed as the api signs one (SPEC-037 §Data contracts §1), from a fixed seed that signs
// nothing but tests. It uses node:crypto and the RFC 8785 package of services/api alone, so that
// the agent's verification is held to bytes the agent's own code did not make.
//
//   pnpm install --frozen-lockfile --ignore-scripts
//   node agent/cg-agent/tests/fixtures/make-response-command.mjs           writes the fixture
//   node agent/cg-agent/tests/fixtures/make-response-command.mjs --check   exits 1 when it differs
//
// What it holds: `seed_hex`, the key's 32 bytes; `public_key`, as command-key.js prints it (§6);
// `key_id`; `input`, what the signer is given, whose members are the command's without `key_id`
// and `signature`; `canonical`, the JCS text that is signed (the command without `signature`);
// `command`, the signed command; and `tampered`, commands with one thing changed after the
// signature, each refused at `signature`. A signer given `seed_hex` and `input` must give
// `command`, byte for byte once canonicalized.

import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";

const canonicalize = createRequire(
  new URL("../../../../services/api/package.json", import.meta.url),
)("canonicalize");

const FILE = new URL("response-command.json", import.meta.url);
// The PKCS#8 header of an Ed25519 private key, before its 32 bytes (RFC 8410 §7).
const PKCS8_ED25519 = Buffer.from("302e020100300506032b657004220420", "hex");

/** The private key of a 32-byte seed. */
function keyOf(seed) {
  return createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519, seed]),
    format: "der",
    type: "pkcs8",
  });
}

/** The raw 32 public bytes: the end of the key's SubjectPublicKeyInfo. */
function publicBytes(key) {
  return createPublicKey(key).export({ format: "der", type: "spki" }).subarray(-32);
}

/** §1: `sha256:` and the SHA-256 of the 32 public bytes. */
function keyId(bytes) {
  return `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
}

/** The canonical text of `input` with the key's id, and the signed command. */
function signed(input, key) {
  const unsigned = { ...input, key_id: keyId(publicBytes(key)) };
  const canonical = canonicalize(unsigned);
  const signature = sign(null, Buffer.from(canonical, "utf8"), key).toString("base64url");
  return { canonical, command: { ...unsigned, signature } };
}

const seed = Buffer.from(Array.from({ length: 32 }, (_, i) => i));
const key = keyOf(seed);
const other = keyOf(Buffer.from(Array.from({ length: 32 }, (_, i) => 255 - i)));

const input = {
  command_version: "1",
  command_id: "0199a3c4-5d6e-7f80-9a1b-2c3d4e5f6071",
  org_id: "org-test",
  agent_id: "01934abc-def0-7000-89ab-0000000000c1",
  sequence: 7,
  action: "kill",
  params: {
    pid: 4312,
    created_time: "1798192800123456700",
    image_path: "C:\\Users\\\u00cd\u00f1igo Pe\u00f1a\\\u5b9f\u9a13\\\u00f1and\u00fa \u{1f9a4}.exe",
  },
  issued_at: "2026-12-25T10:00:00.000Z",
  expires_at: "2026-12-25T10:15:00.000Z",
};

const { canonical, command } = signed(input, key);
const fixture = {
  about:
    "SPEC-037 response_ac_001's known answer, written by make-response-command.mjs: do not edit. The seed is a test's and signs nothing else.",
  seed_hex: seed.toString("hex"),
  public_key: publicBytes(key).toString("base64url"),
  key_id: keyId(publicBytes(key)),
  input,
  canonical,
  command,
  tampered: [
    { change: "another pid", command: { ...command, params: { ...command.params, pid: 4313 } } },
    {
      change: "one letter of the image without its accent",
      command: {
        ...command,
        params: {
          ...command.params,
          image_path: command.params.image_path.replace("\u00fa", "u"),
        },
      },
    },
    {
      change: "a later expiry",
      command: { ...command, expires_at: "2026-12-25T10:16:00.000Z" },
    },
    { change: "one more member", command: { ...command, note: "added on the way" } },
    { change: "another key's id", command: { ...command, key_id: keyId(publicBytes(other)) } },
    {
      change: "signed by another key under this key's id",
      command: {
        ...command,
        signature: sign(null, Buffer.from(canonical, "utf8"), other).toString("base64url"),
      },
    },
    { change: "signed by another key", command: signed(input, other).command },
  ],
};

const text = `${JSON.stringify(fixture, null, 2)}\n`;
if (process.argv.includes("--check")) {
  if (readFileSync(FILE, "utf8") !== text) {
    console.error("response-command.json is not what make-response-command.mjs writes");
    process.exit(1);
  }
  console.log("response-command.json is what make-response-command.mjs writes");
} else {
  writeFileSync(FILE, text);
  console.log(`wrote ${FILE.pathname}`);
}
