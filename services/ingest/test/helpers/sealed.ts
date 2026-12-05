import pg from "pg";
import { GenericContainer, type StartedTestContainer, Wait } from "testcontainers";
import type { Config } from "../../src/config.js";
import { runPgMigrations } from "../../src/db/migrate.js";
import { type SealingKey, deriveSealingKey, openValue, sealValue } from "../../src/sealed.js";

// SPEC-028's test seams in ingest: the tests' seeds seal as ingest does (§Test scenarios), a
// value pgcrypto wrote for the conversion's tests, and a Postgres that logs every statement
// with its parameters (sealed_ac_002, sealed_ac_003).

export function caSealingKey(config: Pick<Config, "INGEST_CA_PASSPHRASE">): Promise<SealingKey> {
  return deriveSealingKey(config.INGEST_CA_PASSPHRASE);
}

/** The CA's private key PEM sealed as ingest stores it. */
export async function sealCaKey(
  config: Pick<Config, "INGEST_CA_PASSPHRASE">,
  pem: string,
): Promise<Buffer> {
  return sealValue(await caSealingKey(config), pem);
}

/** The stored CA key opened, its PEM, or null when it does not open. */
export async function openCaKey(
  config: Pick<Config, "INGEST_CA_PASSPHRASE">,
  value: Buffer,
): Promise<string | null> {
  const opened = openValue(await caSealingKey(config), value);
  return opened.ok ? opened.plaintext.toString("utf8") : null;
}

/** What `pgp_sym_encrypt` writes for `text` under `passphrase`, through a text parameter as
 *  ingest wrote it before SPEC-028 (sealed_ac_003 to sealed_ac_005 alone). */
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

/** A start's log lines, kept for the test. */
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
  /** Ingest's URL for the database, with ingest's search path, as the superuser. */
  url: string;
  /** Run ingest's Postgres migrations. */
  migrate(): Promise<void>;
  /** Log every statement with its parameters in the database, set as the superuser. */
  logEverything(): Promise<void>;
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
  const url = `postgres://${SUPERUSER.user}:${SUPERUSER.password}@${container.getHost()}:${container.getMappedPort(5432)}/cyberguard?options=-c%20search_path%3Dingest%2Cpublic`;
  return {
    url,
    async migrate() {
      if (!(await runPgMigrations({ INGEST_PG_URL: url }))) {
        throw new Error("ingest's migrations did not run");
      }
    },
    async logEverything() {
      const client = new pg.Client({ connectionString: url });
      await client.connect();
      try {
        for (const setting of [
          "log_statement = 'all'",
          "log_parameter_max_length = -1",
          "log_parameter_max_length_on_error = -1",
        ]) {
          await client.query(`ALTER DATABASE cyberguard SET ${setting}`);
        }
      } finally {
        await client.end();
      }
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

/** A PEM's body, its base64 lines joined, as a log could carry the key's text. */
export function pemBody(pem: string): string[] {
  return pem
    .split(/\r?\n/)
    .filter((l) => l.length > 0 && !l.startsWith("-----"))
    .map((l) => l.trim());
}
