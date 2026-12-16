import type { FastifyInstance } from "fastify";
import type pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import { buildApp } from "../src/app.js";
import type { Config } from "../src/config.js";
import { type Services, buildServices } from "../src/services.js";
import { getAs, seedAgent, sessionOf, suitePool } from "./helpers/overview.js";

// overview_ac_009 — SPEC-033 §Data contracts §4 and §Operational §2: the agents' counts. With
// `stale_minutes` 15: an agent seen 14 minutes ago is not silent, one seen 16 minutes ago is, one
// never seen is, a revoked one is not active. With the release version `1.2.3`, agents at
// `1.2.3`, `1.2.2`, `1.10.0`, `0.9.0-dev` and `NULL` are current, older, newer (a numeric
// comparison, not a textual one), unknown and unknown; with `dev`, `versions` is `null`. No
// answer holds a host name.

const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `overview-009-${PREFIX}`;
const HOST = `host-overview-009-${PREFIX}`;

interface Agents {
  active: number;
  silent: number;
  stale_minutes: number;
  release_version: string | null;
  versions: { current: number; older: number; newer: number; unknown: number } | null;
}

let config: Config;
let pool: pg.Pool;
let services: Services;
let token: string;
const apps: FastifyInstance[] = [];

async function agentsWith(
  releaseVersion: string | null,
  query = "",
): Promise<{ agents: Agents; raw: string }> {
  const app = buildApp({ ...services, releaseVersion });
  await app.ready();
  apps.push(app);
  const res = await getAs(app, token, `/v1/overview${query}`);
  expect(res.statusCode, res.body).toBe(200);
  return { agents: (res.json() as { agents: Agents }).agents, raw: res.body };
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = suitePool(config);
  services = await buildServices(config);
  token = await sessionOf(config, ORG, "viewer");
  const agent = (lastSeen: string | null, agentVersion: string | null, revoked = false) =>
    seedAgent(pool, { orgId: ORG, lastSeen, agentVersion, revoked, hostname: HOST });
  await agent("now() - interval '14 minutes'", "1.2.3");
  await agent("now() - interval '16 minutes'", "1.2.2");
  await agent(null, "1.10.0");
  await agent("now() - interval '1 minute'", "0.9.0-dev");
  await agent("now() - interval '1 minute'", null);
  await agent("now() - interval '1 minute'", "1.2.3", true);
  await agent(null, "1.2.3", true);
});
afterAll(async () => {
  for (const app of apps) await app.close();
  await services?.close();
  await pool?.end();
});

describe("overview_ac_009 — agents", () => {
  test("with stale_minutes 15: seen 14 minutes ago is not silent, 16 is, never seen is; a revoked one is not active", async () => {
    const { agents } = await agentsWith("1.2.3", "?stale_minutes=15");
    expect(agents).toMatchObject({ active: 5, silent: 2, stale_minutes: 15 });
  });

  test("stale_minutes is 15 when absent, and another threshold counts by it", async () => {
    expect((await agentsWith("1.2.3")).agents).toMatchObject({ silent: 2, stale_minutes: 15 });
    expect((await agentsWith("1.2.3", "?stale_minutes=10")).agents).toMatchObject({
      silent: 3,
      stale_minutes: 10,
    });
  });

  test("the versions against 1.2.3: current, older, newer by number, unknown", async () => {
    const { agents } = await agentsWith("1.2.3");
    expect(agents.release_version).toBe("1.2.3");
    expect(agents.versions).toEqual({ current: 1, older: 1, newer: 1, unknown: 2 });
  });

  test("with dev, or no release version, versions is null", async () => {
    expect((await agentsWith("dev")).agents).toMatchObject({
      release_version: "dev",
      versions: null,
    });
    expect((await agentsWith(null)).agents).toMatchObject({
      release_version: null,
      versions: null,
    });
  });

  test("no answer holds a host name", async () => {
    const { raw } = await agentsWith("1.2.3");
    expect(raw).not.toContain(HOST);
    expect(raw).not.toContain("hostname");
  });
});
