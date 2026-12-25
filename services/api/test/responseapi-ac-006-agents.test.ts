import pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { ensureCommandKey } from "../src/response/key.js";
import { buildTestApp, insertUserDirect, seedSession } from "./helpers/db.js";
import { type ChannelAgent, seedAgent } from "./helpers/response.js";

// responseapi_ac_006, the agents' half — SPEC-037 §Data contracts §7: an agent's item says whether
// it takes orders, against the api's own command key, and what it last said of its isolation, in
// the list and in the detail.

const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `responseapi-006-agents-${PREFIX}`;
const TOKEN = `tok-responseapi006-agents-${PREFIX}`;
const SINCE = "2026-12-25T10:00:00.123Z";
const OTHER_KEY = `sha256:${"ab".repeat(32)}`;

let config: Config;
let pool: pg.Pool;
let apph: Awaited<ReturnType<typeof buildTestApp>>;
let ownKey = "";

type Item = { agent_id: string; response: Record<string, unknown> };

async function get(url: string) {
  const res = await apph.app.inject({ method: "GET", url, cookies: { cgsess: TOKEN } });
  expect(res.statusCode, res.body).toBe(200);
  return res;
}

/** The agent's `response`, the same in the list and in the detail. */
async function responseOf(agentId: string): Promise<Record<string, unknown>> {
  const detail = (await get(`/v1/agents/${agentId}`)).json() as Item;
  const list = (await get("/v1/agents?limit=200")).json() as { items: Item[] };
  // The detail also holds the agent's silences (SPEC-036 Amendment 2026-12-25 §5).
  const listed = list.items.find((item) => item.agent_id === agentId);
  expect({ ...listed, silences: [] }).toEqual(detail);
  return detail.response;
}

async function stateAt(agentId: string): Promise<string> {
  const r = await pool.query<{ at: Date }>(
    "SELECT command_state_at AS at FROM ingest.agents WHERE agent_id = $1",
    [agentId],
  );
  return (r.rows[0]?.at as Date).toISOString();
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = new pg.Pool({ connectionString: config.API_PG_URL });
  apph = await buildTestApp(config);
  ownKey = (await ensureCommandKey(pool, config.API_FORENSIC_PASSPHRASE)).id;
  const userId = await insertUserDirect(config, {
    email: `analyst-${PREFIX}@responseapi006.test`,
    role: "analyst",
    orgId: ORG,
  });
  await seedSession(config, { token: TOKEN, userId, role: "analyst", orgId: ORG });
});
afterAll(async () => {
  await apph?.close();
  await pool?.end();
});

describe("responseapi_ac_006 — an agent's response", () => {
  test("one that never sent its state has no channel, and nothing else to say", async () => {
    const id = await seedAgent(pool, { orgId: ORG });
    expect(await responseOf(id)).toEqual({
      status: "no_channel",
      isolation: null,
      isolation_since: null,
      state_changed_at: null,
      signature_refused_at: null,
    });
  });

  test("its status follows the key it pinned: the api's, another, or none", async () => {
    const cases: [ChannelAgent["keyId"], string][] = [
      [ownKey, "ready"],
      [OTHER_KEY, "other_key"],
      [null, "no_key"],
    ];
    for (const [keyId, status] of cases) {
      const id = await seedAgent(pool, { orgId: ORG, keyId });
      expect(await responseOf(id)).toEqual({
        status,
        isolation: "none",
        isolation_since: null,
        state_changed_at: await stateAt(id),
        signature_refused_at: null,
      });
    }
  });

  test("its isolation, since when, and the last command it refused for its signature", async () => {
    const id = await seedAgent(pool, {
      orgId: ORG,
      keyId: ownKey,
      sequence: 4,
      isolation: "isolated",
      isolationSince: SINCE,
    });
    const refused = await pool.query<{ at: Date }>(
      `UPDATE ingest.agents SET command_signature_refused_at = now() WHERE agent_id = $1
       RETURNING command_signature_refused_at AS at`,
      [id],
    );
    expect(await responseOf(id)).toEqual({
      status: "ready",
      isolation: "isolated",
      isolation_since: SINCE,
      state_changed_at: await stateAt(id),
      signature_refused_at: refused.rows[0]?.at.toISOString(),
    });
  });

  test("neither the pinned key's id nor the sequence is answered", async () => {
    const id = await seedAgent(pool, { orgId: ORG, keyId: OTHER_KEY, sequence: 987654321 });
    const { body } = await get(`/v1/agents/${id}`);
    expect(body).not.toContain(OTHER_KEY);
    expect(body).not.toContain("987654321");
  });
});
