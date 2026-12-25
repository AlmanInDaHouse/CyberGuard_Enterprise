import { readFileSync } from "node:fs";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import { commandKeyLines } from "../src/cli/command-key.js";
import type { Config } from "../src/config.js";
import { type Order, signCommand } from "../src/response/command.js";
import { ensureCommandKey } from "../src/response/key.js";
import { sealValue } from "../src/sealed.js";
import { throwawayDatabase } from "./helpers/response.js";
import { commandSealingKey } from "./helpers/sealed.js";

// responseapi_ac_005 — SPEC-037 §Data contracts §1: a command is signed over its JCS form with the
// key `command-key.js` prints. The known answer is the agent's own fixture, a copy of
// agent/cg-agent/tests/fixtures/response-command.json, whose command response_ac_001 accepts: the
// api, with that key stored as its own, signs the same bytes.

interface Fixture {
  seed_hex: string;
  public_key: string;
  key_id: string;
  input: Order & { command_version: string };
  command: Record<string, unknown>;
}

const FIXTURE = JSON.parse(
  readFileSync(new URL("./fixtures/response-command.json", import.meta.url), "utf8"),
) as Fixture;
/** An Ed25519 private key's PKCS#8 is this and its 32-byte seed (RFC 8410 §7). */
const PKCS8_PREFIX = "302e020100300506032b657004220420";

describe("responseapi_ac_005 — the known answer", () => {
  let config: Config;
  let url: string;
  let drop: () => Promise<void>;
  let pool: pg.Pool;

  beforeAll(async () => {
    config = inject("apiConfig");
    ({ url, drop } = await throwawayDatabase(config, "responseapi_ac_005"));
    pool = new pg.Pool({ connectionString: url });
    const pkcs8 = Buffer.from(PKCS8_PREFIX + FIXTURE.seed_hex, "hex").toString("base64");
    await pool.query("INSERT INTO command_key (id, private_key, public_key) VALUES (1, $1, $2)", [
      sealValue(await commandSealingKey(config), pkcs8),
      Buffer.from(FIXTURE.public_key, "base64url"),
    ]);
  });
  afterAll(async () => {
    await pool?.end();
    await drop?.();
  });

  test("the api signs the agent's fixture byte for byte, with the key its command prints", async () => {
    const key = await ensureCommandKey(pool, config.API_FORENSIC_PASSPHRASE);
    expect(await commandKeyLines(url)).toBe(`${FIXTURE.public_key}\n${FIXTURE.key_id}\n`);
    const { command_version: _version, ...order } = FIXTURE.input;
    const command = await signCommand(key, order);
    expect(command).toEqual(FIXTURE.command);
    // Exactly §Data contracts §1's eleven members, in its order.
    expect(JSON.stringify(command)).toBe(JSON.stringify(FIXTURE.command));
  });

  test("a member of the order that is none of the command's is neither signed nor sent", async () => {
    const key = await ensureCommandKey(pool, config.API_FORENSIC_PASSPHRASE);
    const { command_version: _version, ...order } = FIXTURE.input;
    const wider = { ...order, reason: "a person's words", ordered_by: "someone" };
    expect(await signCommand(key, wider)).toEqual(FIXTURE.command);
  });
});
