import * as path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import type { Config } from "../../src/config.js";

/**
 * SPEC-037 response_ac_012 — the api on an ingest test's own stores, so that an order an agent
 * obeys is one the api made: through its route, for a signed-in analyst with a fresh code, read
 * from its ClickHouse, signed by its command key and inserted by its own transaction.
 *
 * The api's sources and its own tests' helpers are loaded from their files, as
 * `services/api/test/helpers/ingest-harness.ts` loads ingest's: their code resolves its packages
 * from `services/api/node_modules`. The modules are imported by a computed path, so that ingest's
 * type check reads none of the api's sources and ingest gains no dependency on the api. The api
 * reaches the test's Postgres with its own search path (`api, public`), where its migrations make
 * its schema beside ingest's.
 */

const API = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../api");

async function load(file: string): Promise<Record<string, unknown>> {
  return (await import(pathToFileURL(path.join(API, file)).href)) as Record<string, unknown>;
}

/** The api's app under test, of which this file calls nothing. */
type ApiApp = unknown;
/** A signed-in user of the api's tests. */
type Principal = unknown;
/** The api's configuration. */
type ApiConfig = { API_PG_URL: string };

/** A route's answer. */
export interface ApiAnswer {
  status: number;
  body: Record<string, unknown>;
}

export interface ApiHarness {
  /** What the api's `command-key.js` prints: the key an agent is given, and its id. */
  commandKey: { text: string; id: string };
  /** `POST /v1/response/<act>` as an analyst of the org, with a code no act used. */
  order(act: "isolate" | "release" | "kill", body: Record<string, unknown>): Promise<ApiAnswer>;
  /** `GET /v1/response/orders/:id` as that analyst. */
  readOrder(commandId: string): Promise<ApiAnswer>;
  close(): Promise<void>;
}

/** The api's Postgres URL: the ingest test's database with the api's search path. */
function apiPgUrl(ingestPgUrl: string): string {
  const url = new URL(ingestPgUrl);
  url.searchParams.set("options", "-c search_path=api,public");
  return url.toString();
}

/** Start the api on the stores of `config`, whose Postgres has ingest's schema, with an analyst of
 *  `orgId`. */
export async function startApiHarness(config: Config, orgId: string): Promise<ApiHarness> {
  const { loadConfig } = (await load("src/config.ts")) as {
    loadConfig: (env: Record<string, string>) => ApiConfig;
  };
  const { runMigrations } = (await load("src/db/migrate.ts")) as {
    runMigrations: (c: ApiConfig) => Promise<void>;
  };
  const { commandKeyLines } = (await load("src/cli/command-key.ts")) as {
    commandKeyLines: (pgUrl: string) => Promise<string | null>;
  };
  const { buildTestApp } = (await load("test/helpers/db.ts")) as {
    buildTestApp: (c: ApiConfig) => Promise<{ app: ApiApp; close: () => Promise<void> }>;
  };
  type Answer = { statusCode: number; body: string };
  const { signedIn, submit, request } = (await load("test/helpers/response.ts")) as {
    signedIn: (c: ApiConfig, org: string) => Promise<Principal>;
    submit: (
      c: ApiConfig,
      app: ApiApp,
      who: Principal,
      act: string,
      body: Record<string, unknown>,
    ) => Promise<Answer>;
    request: (app: ApiApp, who: Principal, method: string, url: string) => Promise<Answer>;
  };

  const apiConfig = loadConfig({
    API_PG_URL: apiPgUrl(config.INGEST_PG_URL),
    API_REDIS_URL: config.INGEST_REDIS_URL,
    API_CH_URL: config.INGEST_CH_URL,
    API_CH_USER: config.INGEST_CH_USER,
    API_CH_PASSWORD: config.INGEST_CH_PASSWORD,
    API_CH_DB: config.INGEST_CH_DB,
    API_DB_ENC_PASSPHRASE: "test-api-passphrase",
    API_FORENSIC_PASSPHRASE: "test-forensic-passphrase",
    API_LOG_LEVEL: "error",
  });
  await runMigrations(apiConfig);
  // The api's start makes the command key, which the command then prints.
  const { app, close } = await buildTestApp(apiConfig);
  try {
    const [text, id] = (await commandKeyLines(apiConfig.API_PG_URL))?.split("\n") ?? [];
    if (!text || !id) throw new Error("the api made no command key");
    const analyst = await signedIn(apiConfig, orgId);
    const answer = (res: Answer): ApiAnswer => ({
      status: res.statusCode,
      body: JSON.parse(res.body) as Record<string, unknown>,
    });
    return {
      commandKey: { text, id },
      order: async (act, body) => answer(await submit(apiConfig, app, analyst, act, body)),
      readOrder: async (commandId) =>
        answer(await request(app, analyst, "GET", `/v1/response/orders/${commandId}`)),
      close,
    };
  } catch (err) {
    await close();
    throw err;
  }
}
