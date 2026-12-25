import * as path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import type { Config } from "../../src/config.js";

/**
 * SPEC-026 dashapi_ac_007 and dashapi_ac_008 — ingest's enrollment and heartbeat listeners,
 * started on the api test's own stores, so that a token the api issues enrolls an agent through
 * ingest (SPEC-025 §Operational §1) and a revocation the api writes refuses that agent's next
 * heartbeat (§Operational §2).
 *
 * Ingest's own test harness (`services/ingest/test/helpers/renew.ts`) is loaded from its files,
 * as `read-schema.ts` loads ingest's migrations: its code resolves its packages from
 * `services/ingest/node_modules`. The modules are imported by a computed path, so that the api's
 * type check reads none of ingest's sources. Ingest reaches the api test's Postgres with its own
 * search path (`ingest, public`), its Redis and its ClickHouse; its CA is created in the
 * database's `ca` table on first use.
 */

const INGEST = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../ingest");

async function load(file: string): Promise<Record<string, unknown>> {
  return (await import(pathToFileURL(path.join(INGEST, file)).href)) as Record<string, unknown>;
}

export interface AgentIdentity {
  agentId: string;
}

export interface IngestHarness {
  enrollUrl: string;
  /** Enroll a new agent with `token`; throws on any answer but 200. */
  enroll(token: string, opts?: { hostname?: string }): Promise<AgentIdentity>;
  /** The agent's heartbeat, signed by its key over mTLS, with `body`'s members added to its
   *  own (SPEC-037's `command_state` and `command_results`): its status and its body. */
  heartbeat(
    identity: AgentIdentity,
    body?: Record<string, unknown>,
  ): Promise<{ status: number; body: string }>;
  close(): Promise<void>;
}

/** Ingest's Postgres URL: the api test's database with ingest's search path. */
function ingestPgUrl(apiPgUrl: string): string {
  const url = new URL(apiPgUrl);
  url.searchParams.set("options", "-c search_path=ingest,public");
  return url.toString();
}

export async function startIngestHarness(config: Config): Promise<IngestHarness> {
  const { loadConfig } = (await load("src/config.ts")) as {
    loadConfig: (env: Record<string, string>) => unknown;
  };
  const renew = (await load("test/helpers/renew.ts")) as {
    startRenewHarness: (c: unknown) => Promise<{
      enrollUrl: string;
      heartbeatUrl: string;
      caCertPem: string;
      close(): Promise<void>;
    }>;
    processEvent: (eventId: string) => Record<string, unknown>;
  };
  const client = (await load("test/helpers/test-client.ts")) as {
    enroll: (url: string, token: string, opts?: { hostname?: string }) => Promise<AgentIdentity>;
    buildSignedEnvelope: (
      identity: AgentIdentity,
      opts: {
        nonceB64url: string;
        events: Record<string, unknown>[];
        body?: Record<string, unknown>;
      },
    ) => Promise<unknown>;
    postHeartbeat: (
      url: string,
      opts: { caCertPem: string; identity: AgentIdentity; envelope: unknown },
    ) => Promise<{ status: number; bodyText: string }>;
  };
  const ingestConfig = loadConfig({
    INGEST_PG_URL: ingestPgUrl(config.API_PG_URL),
    INGEST_REDIS_URL: config.API_REDIS_URL,
    INGEST_CH_URL: config.API_CH_URL,
    INGEST_CH_USER: config.API_CH_USER,
    INGEST_CH_PASSWORD: config.API_CH_PASSWORD,
    INGEST_CH_DB: config.API_CH_DB,
    INGEST_CA_PASSPHRASE: "dashapi-test-ca-passphrase",
    INGEST_LOG_LEVEL: "error",
  });
  const harness = await renew.startRenewHarness(ingestConfig);
  return {
    enrollUrl: harness.enrollUrl,
    enroll: (token, opts) => client.enroll(harness.enrollUrl, token, opts),
    async heartbeat(identity, body) {
      const nonce = Buffer.from(globalThis.crypto.getRandomValues(new Uint8Array(16))).toString(
        "base64url",
      );
      const res = await client.postHeartbeat(harness.heartbeatUrl, {
        caCertPem: harness.caCertPem,
        identity,
        envelope: await client.buildSignedEnvelope(identity, {
          nonceB64url: nonce,
          events: [renew.processEvent(globalThis.crypto.randomUUID())],
          ...(body === undefined ? {} : { body }),
        }),
      });
      return { status: res.status, body: res.bodyText };
    },
    close: () => harness.close(),
  };
}
