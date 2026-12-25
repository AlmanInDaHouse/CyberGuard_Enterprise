import pg from "pg";
import { GenericContainer, type StartedTestContainer, Wait } from "testcontainers";
import type { Config } from "../../src/config.js";
import { runMigrations } from "../../src/db/migrate.js";
import {
  SEALED_CONTEXTS,
  type SealingKey,
  deriveSealingKey,
  openValue,
  sealValue,
} from "../../src/sealed.js";

// SPEC-028's test seams: the tests' seeds seal as the api does (§Test scenarios), a value
// pgcrypto wrote for the conversion's tests, and a Postgres that logs every statement with
// its parameters (sealed_ac_002, sealed_ac_003).

export function totpKey(config: Pick<Config, "API_DB_ENC_PASSPHRASE">): Promise<SealingKey> {
  return deriveSealingKey(config.API_DB_ENC_PASSPHRASE, SEALED_CONTEXTS.totpSecret);
}

export function forensicSealingKey(
  config: Pick<Config, "API_FORENSIC_PASSPHRASE">,
): Promise<SealingKey> {
  return deriveSealingKey(config.API_FORENSIC_PASSPHRASE, SEALED_CONTEXTS.forensicKey);
}

export function commandSealingKey(
  config: Pick<Config, "API_FORENSIC_PASSPHRASE">,
): Promise<SealingKey> {
  return deriveSealingKey(config.API_FORENSIC_PASSPHRASE, SEALED_CONTEXTS.commandKey);
}

/** A TOTP secret sealed for `userId`, as the api stores it. */
export async function sealTotp(
  config: Pick<Config, "API_DB_ENC_PASSPHRASE">,
  secret: string,
  userId: string,
): Promise<Buffer> {
  return sealValue(await totpKey(config), secret, userId);
}

/** A stored TOTP secret opened for `userId`, or null when it does not open. */
export async function openTotp(
  config: Pick<Config, "API_DB_ENC_PASSPHRASE">,
  value: Buffer,
  userId: string,
): Promise<string | null> {
  const opened = openValue(await totpKey(config), value, userId);
  return opened.ok ? opened.plaintext.toString("utf8") : null;
}

/** The stored forensic private key opened, its PKCS#8 in base64, or null. */
export async function openForensic(
  config: Pick<Config, "API_FORENSIC_PASSPHRASE">,
  value: Buffer,
): Promise<string | null> {
  const opened = openValue(await forensicSealingKey(config), value);
  return opened.ok ? opened.plaintext.toString("utf8") : null;
}

/** What `pgp_sym_encrypt` writes for `text` under `passphrase`, through a text parameter as
 *  the services wrote it before SPEC-028 (sealed_ac_003 to sealed_ac_005 alone). */
export async function legacyEncrypt(
  pool: pg.Pool | pg.Client,
  text: string,
  passphrase: string,
  options?: string,
): Promise<Buffer> {
  const r = options
    ? await pool.query<{ c: Buffer }>("SELECT pgp_sym_encrypt($1::text, $2, $3) AS c", [
        text,
        passphrase,
        options,
      ])
    : await pool.query<{ c: Buffer }>("SELECT pgp_sym_encrypt($1::text, $2) AS c", [
        text,
        passphrase,
      ]);
  const c = r.rows[0]?.c;
  if (!c) throw new Error("pgp_sym_encrypt returned no value");
  return c;
}

/** A start's or a route's log lines, kept for the test. */
export interface CapturedLog {
  lines: { level: "info" | "warn" | "error"; obj: Record<string, unknown>; msg: string }[];
  info(obj: Record<string, unknown>, msg: string): void;
  warn(obj: Record<string, unknown>, msg: string): void;
  error(obj: Record<string, unknown>, msg: string): void;
}

export function captureLog(): CapturedLog {
  const lines: CapturedLog["lines"] = [];
  return {
    lines,
    info: (obj, msg) => lines.push({ level: "info", obj, msg }),
    warn: (obj, msg) => lines.push({ level: "warn", obj, msg }),
    error: (obj, msg) => lines.push({ level: "error", obj, msg }),
  };
}

/** A Postgres of the test's own whose server log the test reads. */
export interface LoggedPostgres {
  /** The api's URL for `database`, with the api's search path, as the superuser. */
  url(database?: string): string;
  /** Create `database`, run the api's migrations in it, and return its URL. */
  migratedDatabase(database: string): Promise<string>;
  /** Log every statement with its parameters in `database`, set as the superuser. */
  logEverything(database: string): Promise<void>;
  /** The server's log so far. */
  logs(): Promise<string>;
  stop(): Promise<void>;
}

const SUPERUSER = { user: "postgres", password: "sealed-028-superuser" } as const;

export async function startLoggedPostgres(): Promise<LoggedPostgres> {
  const container: StartedTestContainer = await new GenericContainer("pgvector/pgvector:pg16")
    .withEnvironment({
      POSTGRES_USER: SUPERUSER.user,
      POSTGRES_PASSWORD: SUPERUSER.password,
      POSTGRES_DB: "cyberguard",
    })
    .withExposedPorts(5432)
    .withWaitStrategy(Wait.forLogMessage(/database system is ready to accept connections/, 2))
    .start();
  const url = (database = "cyberguard") =>
    `postgres://${SUPERUSER.user}:${SUPERUSER.password}@${container.getHost()}:${container.getMappedPort(5432)}/${database}?options=-c%20search_path%3Dapi%2Cpublic`;
  const admin = async <T>(fn: (c: pg.Client) => Promise<T>): Promise<T> => {
    const client = new pg.Client({ connectionString: url() });
    await client.connect();
    try {
      return await fn(client);
    } finally {
      await client.end();
    }
  };
  return {
    url,
    async migratedDatabase(database) {
      if (!/^[a-z_][a-z0-9_]*$/.test(database)) throw new Error(`bad name ${database}`);
      if (database !== "cyberguard") {
        await admin((c) => c.query(`CREATE DATABASE ${database}`));
      }
      await runMigrations({ API_PG_URL: url(database) });
      return url(database);
    },
    async logEverything(database) {
      await admin(async (c) => {
        for (const setting of [
          "log_statement = 'all'",
          "log_parameter_max_length = -1",
          "log_parameter_max_length_on_error = -1",
        ]) {
          await c.query(`ALTER DATABASE ${database} SET ${setting}`);
        }
      });
    },
    logs() {
      return new Promise<string>((resolve, reject) => {
        container
          .logs()
          .then((stream) => {
            let text = "";
            stream.on("data", (d: Buffer | string) => {
              text += d.toString();
            });
            setTimeout(() => {
              stream.destroy();
              resolve(text);
            }, 1500);
          })
          .catch(reject);
      });
    },
    async stop() {
      await container.stop();
    },
  };
}

/** A key's bytes as the log could carry them: hexadecimal and base64. */
export function keyForms(key: SealingKey): string[] {
  return [key.bytes.toString("hex"), key.bytes.toString("base64")];
}
