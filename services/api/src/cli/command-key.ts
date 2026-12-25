// SPEC-037 §Data contracts §6 — prints the public half of the command key in base64url, which an
// endpoint's setup is given so that its agent obeys this server's orders, then its id,
// `sha256:<hex>`, which each command carries and the agent reports. It reads the `command_key`
// row's public column alone, and needs only API_PG_URL.
import pg from "pg";
import { ConfigError, loadConfigFor } from "../config.js";
import { fingerprintOf } from "../forensic/fingerprint.js";
import { isMain } from "../is-main.js";
import { watchPool } from "../store-events.js";

/** The key's two lines, or null when the api has not generated it yet. */
export async function commandKeyLines(pgUrl: string): Promise<string | null> {
  const pool = new pg.Pool({ connectionString: pgUrl });
  watchPool(pool);
  try {
    const res = await pool.query<{ public_key: Buffer }>(
      "SELECT public_key FROM command_key WHERE id = 1",
    );
    const row = res.rows[0];
    if (!row) return null;
    const raw = new Uint8Array(row.public_key);
    return `${Buffer.from(raw).toString("base64url")}\n${await fingerprintOf(raw)}\n`;
  } finally {
    await pool.end();
  }
}

if (isMain(import.meta.url)) {
  Promise.resolve()
    .then(() => commandKeyLines(loadConfigFor(["API_PG_URL"]).API_PG_URL))
    .then((lines) => {
      if (lines === null) {
        process.stderr.write(
          "cg-api command-key: no command key yet: the api generates it at its first start\n",
        );
        process.exit(1);
      }
      process.stdout.write(lines);
      process.exit(0);
    })
    .catch((e: unknown) => {
      const line = e instanceof ConfigError ? e.message : String(e);
      process.stderr.write(`cg-api command-key: fatal: ${line}\n`);
      process.exit(1);
    });
}
