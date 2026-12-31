import { beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { runDetectionCycle } from "../src/detect/index.js";
import {
  type InsertLogonEventRow,
  enrollTestAgent,
  getAlerts,
  insertCgesRows,
  logonRow,
} from "./helpers/db.js";
import { detectConfig } from "./helpers/detect.js";

// SPEC-042 platform_ac_002 (a rule stays in its platform), part A, through ClickHouse and Postgres,
// each cycle over the whole of rules/windows/: a logon and a burst that raise a rule from `windows`
// rows raise nothing from `linux` or `other` ones, the three alike in all else. The evaluator's half
// is in rules-ac-002-fixtures.test.ts, over each rule's own fixture, and the loader's refusal of
// `product: linux` in rules-ac-001-loader-contract.test.ts.

const RUN = globalThis.crypto.randomUUID().slice(0, 8);
const PLATFORMS = ["windows", "linux", "other"] as const;
type Platform = (typeof PLATFORMS)[number];

const RDP_FROM_PUBLIC = "rule.rdp_logon_from_public_ip";
const FAILED_BURST = "rule.failed_logon_burst_from_source";

let config: Config;

beforeAll(() => {
  config = inject("ingestConfig");
});

/** An agent of `org` for each platform. */
async function agentsOf(org: string): Promise<Record<Platform, string>> {
  const agents = {
    windows: globalThis.crypto.randomUUID(),
    linux: globalThis.crypto.randomUUID(),
    other: globalThis.crypto.randomUUID(),
  };
  for (const agent of Object.values(agents)) await enrollTestAgent(config, agent, org);
  return agents;
}

/** A logon from a public address, `seconds` after ten: Remote Desktop's, accepted, unless `over`
 *  says otherwise. */
function logon(
  org: string,
  agentId: string,
  seconds: number,
  over: Partial<InsertLogonEventRow> = {},
): InsertLogonEventRow {
  return {
    agentId,
    orgId: org,
    eventId: globalThis.crypto.randomUUID(),
    userUid: "S-1-5-21-1-2-3-1042",
    userName: "platform.person",
    statusId: 1,
    logonTypeId: 10,
    srcIp: "203.0.113.42",
    time: `2026-12-31 10:00:${String(seconds).padStart(2, "0")}.000000000`,
    ...over,
  };
}

/** A wrong password over the network. */
const failure = (org: string, agentId: string, seconds: number): InsertLogonEventRow =>
  logon(org, agentId, seconds, {
    statusId: 2,
    logonTypeId: 3,
    statusCode: "0xc000006d",
    statusDetail: "0xc000006a",
  });

/** Stores the rows as events of an agent of `platform`. */
const store = (platform: Platform, rows: InsertLogonEventRow[]): Promise<void> =>
  insertCgesRows(
    config,
    rows.map((row) => ({ ...logonRow(row), platform })),
  );

const rulesRaised = async (agentId: string): Promise<(string | null)[]> =>
  (await getAlerts(config, { agentId })).map((a) => a.rule_id);

async function raisedOn(agents: Record<Platform, string>) {
  return {
    windows: await rulesRaised(agents.windows),
    linux: await rulesRaised(agents.linux),
    other: await rulesRaised(agents.other),
  };
}

test("platform_ac_002: a logon that a rule of Windows selects raises it from windows, and nothing from linux or other", async () => {
  const org = `platform-ac-002-logon-${RUN}`;
  const agents = await agentsOf(org);
  for (const platform of PLATFORMS) await store(platform, [logon(org, agents[platform], 0)]);

  expect((await runDetectionCycle(detectConfig(config, org))).eventsEvaluated).toBe(3);
  expect(await raisedOn(agents)).toEqual({ windows: [RDP_FROM_PUBLIC], linux: [], other: [] });
  // Those of the other platforms moved the cursor too.
  expect((await runDetectionCycle(detectConfig(config, org))).eventsEvaluated).toBe(0);
});

test("platform_ac_002: ten failures that a correlation counts raise it from windows, and nothing from linux or other", async () => {
  const org = `platform-ac-002-burst-${RUN}`;
  const agents = await agentsOf(org);
  for (const platform of PLATFORMS) {
    await store(
      platform,
      Array.from({ length: 10 }, (_, i) => failure(org, agents[platform], i)),
    );
  }

  expect((await runDetectionCycle(detectConfig(config, org))).eventsEvaluated).toBe(30);
  expect(await raisedOn(agents)).toEqual({ windows: [FAILED_BURST], linux: [], other: [] });
});

test("platform_ac_002: nine failures of windows with one of linux among them raise nothing, and a tenth of windows raises", async () => {
  const org = `platform-ac-002-mixed-${RUN}`;
  const agent = globalThis.crypto.randomUUID();
  await enrollTestAgent(config, agent, org);
  const ofLinux = failure(org, agent, 4);
  await store("linux", [ofLinux]);
  await store(
    "windows",
    [0, 1, 2, 3, 5, 6, 7, 8, 9].map((seconds) => failure(org, agent, seconds)),
  );

  expect((await runDetectionCycle(detectConfig(config, org))).eventsEvaluated).toBe(10);
  expect(await rulesRaised(agent)).toEqual([]);

  await store("windows", [failure(org, agent, 10)]);
  await runDetectionCycle(detectConfig(config, org));
  const alerts = await getAlerts(config, { agentId: agent });
  expect(alerts.map((a) => a.rule_id)).toEqual([FAILED_BURST]);
  expect(alerts[0]?.source_events).toHaveLength(10);
  expect(alerts[0]?.source_events).not.toContain(ofLinux.eventId);
});
