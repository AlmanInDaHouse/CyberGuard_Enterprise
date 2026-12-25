import * as path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import type pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { buildTestApp } from "./helpers/db.js";
import { getAs, seedAlert, sessionOf, suitePool } from "./helpers/overview.js";
import { norm, pdfText } from "./helpers/pdf.js";
import { seedAgent, seedRaised } from "./helpers/silence.js";

// silentapi_ac_001, the overview — SPEC-036 Amendment 2026-12-25 §5: the silent figure keeps its
// definition (SPEC-033 §Operational §2) and gains, beside it, how many of those agents had
// announced it: their last request said `shutdown` or `suspend`. The period report's line says both,
// and its top rules name the built-in ones, which the catalog does not hold (§Operational §6).

const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `silentapi-001-overview-${PREFIX}`;
const EMPTY = `silentapi-001-overview-none-${PREFIX}`;
const BUILT_IN = `silentapi-001-overview-rules-${PREFIX}`;

/** Ingest's own two rules, loaded by URL as events-schema.ts loads its bootstrap: this package's
 *  `rootDir` does not hold the file. */
const RULES = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../ingest/src/silence/rules.ts",
);

let config: Config;
let pool: pg.Pool;
let apph: Awaited<ReturnType<typeof buildTestApp>>;
let token: string;

async function agentsOf(query = "", as = token) {
  const res = await getAs(apph.app, as, `/v1/overview${query}`);
  expect(res.statusCode, res.body).toBe(200);
  return (res.json() as { agents: Record<string, unknown> }).agents;
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = suitePool(config);
  apph = await buildTestApp(config);
  token = await sessionOf(config, ORG, "viewer");
  const hour = "now() - interval '1 hour'";
  // Silent: two that announced it, one stopped, one that said nothing, and one never heard.
  await seedAgent(pool, { orgId: ORG, lastSeen: hour, leaving: "shutdown" });
  await seedAgent(pool, {
    orgId: ORG,
    lastSeen: "now() - interval '16 minutes'",
    leaving: "suspend",
  });
  await seedAgent(pool, { orgId: ORG, lastSeen: hour, leaving: "stop" });
  await seedAgent(pool, { orgId: ORG, lastSeen: hour });
  await seedAgent(pool, { orgId: ORG, lastSeen: null });
  // Not silent: asleep for 10 minutes; and one asleep whose agent is revoked, not an active one.
  await seedAgent(pool, {
    orgId: ORG,
    lastSeen: "now() - interval '10 minutes'",
    leaving: "suspend",
  });
  await seedAgent(pool, { orgId: ORG, lastSeen: hour, leaving: "suspend", revoked: true });
});
afterAll(async () => {
  await apph?.close();
  await pool?.end();
});

describe("silentapi_ac_001 — the overview's announced figure", () => {
  test("of the silent agents, those whose last request said shutdown or suspend", async () => {
    expect(await agentsOf()).toMatchObject({ active: 6, silent: 5, silent_announced: 2 });
  });

  test("it follows the silence's threshold", async () => {
    expect(await agentsOf("?stale_minutes=9")).toMatchObject({ silent: 6, silent_announced: 3 });
    expect(await agentsOf("?stale_minutes=30")).toMatchObject({ silent: 4, silent_announced: 1 });
  });

  test("an org without agents has none", async () => {
    const other = await sessionOf(config, EMPTY, "viewer");
    expect(await agentsOf("", other)).toMatchObject({ silent: 0, silent_announced: 0 });
  });

  test("the period report's line says how many of the silent ones announced it", async () => {
    const res = await getAs(apph.app, token, "/v1/reports/period");
    expect(res.statusCode, res.body).toBe(200);
    expect(norm(await pdfText(res.rawPayload))).toContain(
      norm("Silent agents: 5 (no heartbeat for 15 minutes), 2 of them shut down or asleep"),
    );
  });

  test("the period report's top rules name a built-in rule by ingest's title, as built into the server", async () => {
    const { AGENT_SILENT, AGENT_STOPPED } = (await import(pathToFileURL(RULES).href)) as Record<
      string,
      { id: string; title: string }
    >;
    const agentId = await seedAgent(pool, { orgId: BUILT_IN });
    // The two there are, one of a later ingest, and a rule file's that the catalog does not hold.
    for (const ruleId of [AGENT_SILENT?.id, AGENT_STOPPED?.id, "cg.later_rule"]) {
      await seedRaised(pool, { orgId: BUILT_IN, agentId, ruleId });
    }
    await seedAlert(pool, {
      orgId: BUILT_IN,
      agentId,
      ruleId: `rule.lost_${PREFIX}`,
      createdAt: "now()",
    });
    const other = await sessionOf(config, BUILT_IN, "viewer");
    const res = await getAs(apph.app, other, "/v1/reports/period");
    expect(res.statusCode, res.body).toBe(200);
    const text = norm(await pdfText(res.rawPayload));
    for (const line of [
      `cg.agent_silent: ${AGENT_SILENT?.title}, built into the server, 1 alerts, 0 suppressed`,
      `cg.agent_stopped: ${AGENT_STOPPED?.title}, built into the server, 1 alerts, 0 suppressed`,
      "cg.later_rule: built into the server, 1 alerts, 0 suppressed",
      `rule.lost_${PREFIX}: not in the catalog, 1 alerts, 0 suppressed`,
    ]) {
      expect(text).toContain(norm(line));
    }
  });
});
