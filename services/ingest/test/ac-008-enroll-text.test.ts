import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { type IngestServer, startIngest } from "../src/server.js";
import { issueTokenRow } from "./helpers/db.js";
import { enroll } from "./helpers/test-client.js";

// SPEC-004 AC-008 — the Amendment 2026-12-09 (debt #194): an enrollment whose agent_hostname,
// agent_platform and agent_version each hold a U+0000 is answered 200 with a client
// certificate; its agents row holds each with U+FFFD in place of U+0000, and its token is
// consumed. PostgreSQL's text holds no U+0000, and the insert failed with 500.

let config: Config;
let server: IngestServer;

beforeAll(async () => {
  config = inject("ingestConfig");
  server = await startIngest(config);
});

afterAll(async () => {
  await server?.close();
});

const NUL = String.fromCharCode(0);
const REPLACEMENT = String.fromCharCode(0xfffd);

test("AC-008: U+0000 in an enrollment's text is written as U+FFFD, and the token is consumed", async () => {
  const { token, tokenId } = await issueTokenRow(config);
  const identity = await enroll(server.enrollUrl, token, {
    hostname: `PC${NUL}X`,
    platform: `win${NUL}dows`,
    version: `0.1${NUL}.0`,
  });
  expect(identity.certPem).toContain("BEGIN CERTIFICATE");

  const pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
  try {
    const agent = await pool.query<{ hostname: string; platform: string; agent_version: string }>(
      "SELECT hostname, platform, agent_version FROM agents WHERE agent_id = $1",
      [identity.agentId],
    );
    expect(agent.rows).toEqual([
      {
        hostname: `PC${REPLACEMENT}X`,
        platform: `win${REPLACEMENT}dows`,
        agent_version: `0.1${REPLACEMENT}.0`,
      },
    ]);
    const used = await pool.query<{ uses: number; state: string }>(
      "SELECT uses, state FROM enrollment_tokens WHERE token_id = $1",
      [tokenId],
    );
    expect(used.rows).toEqual([{ uses: 1, state: "consumed" }]);
  } finally {
    await pool.end();
  }
});
