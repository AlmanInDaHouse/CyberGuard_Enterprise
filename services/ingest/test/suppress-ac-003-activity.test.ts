import { beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { runDetectionCycle } from "../src/detect/index.js";
import {
  alertControls,
  ensureCatalogRules,
  insertSuppression,
  revokeSuppression,
} from "./helpers/controls.js";
import { enrollTestAgent, getIncidents, insertCgesEvents } from "./helpers/db.js";
import { detectConfig } from "./helpers/detect.js";
import { CMD, POWERSHELL, WINWORD } from "./helpers/soar.js";

// suppress_ac_003 — SPEC-031 §Operational §2 step 1 and §4: whether a suppression applies is
// decided by the database's clock at the cycle's read, never by an event's time; an expired, a
// revoked and another org's suppression do not apply; a creation applies from the next cycle;
// nothing is retroactive: a revocation unmarks no alert, and an alert written before a creation
// stays unmarked and in its incident.

const ID_PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const RULE = "rule.office_spawns_script_host";

let config: Config;
let eventSeq = 0;

beforeAll(async () => {
  config = inject("ingestConfig");
  await ensureCatalogRules(config, [{ ruleId: RULE }]);
});

/** ClickHouse's DateTime64(9) form of a time in epoch milliseconds, at whole seconds. */
function chTime(ms: number): string {
  return `${new Date(ms).toISOString().replace("T", " ").slice(0, 19)}.000000000`;
}

/** winword.exe spawning `child` for `agentId` in `orgId`, the parent at `atMs` (epoch
 *  milliseconds) and the child a second later. */
async function officeSpawn(
  orgId: string,
  agentId: string,
  atMs: number,
  child = POWERSHELL,
): Promise<void> {
  eventSeq += 2;
  const pid = 9300 + eventSeq;
  const time = chTime(atMs);
  const later = chTime(atMs + 1000);
  await insertCgesEvents(config, [
    {
      agentId,
      orgId,
      eventId: `${ID_PREFIX}-0330-4000-89ab-${String(eventSeq).padStart(12, "0")}`,
      activityId: 1,
      processPid: pid,
      processName: "winword.exe",
      imageFileName: WINWORD,
      time,
    },
    {
      agentId,
      orgId,
      eventId: `${ID_PREFIX}-0330-4000-89ab-${String(eventSeq + 1).padStart(12, "0")}`,
      activityId: 1,
      processPid: pid + 1,
      processName: child === CMD ? "cmd.exe" : "powershell.exe",
      imageFileName: child,
      processParentPid: pid,
      time: later,
    },
  ]);
}

async function newAgent(orgId: string): Promise<string> {
  const agentId = globalThis.crypto.randomUUID();
  await enrollTestAgent(config, agentId, orgId);
  return agentId;
}

test("suppress_ac_003: an expired, a revoked and another org's suppression do not apply; an active one applies whatever the event's time", async () => {
  const org = `suppress-ac-003-a-${ID_PREFIX}`;
  const otherOrg = `suppress-ac-003-b-${ID_PREFIX}`;
  const expiredAgent = await newAgent(org);
  const revokedAgent = await newAgent(org);
  const otherOrgAgent = await newAgent(org);
  const earlyAgent = await newAgent(org);

  await insertSuppression(config, {
    orgId: org,
    ruleId: RULE,
    agentId: expiredAgent,
    backdated: {
      createdAt: "now() - interval '10 days'",
      expiresAt: "now() - interval '1 day'",
    },
  });
  // Created ten minutes ago, revoked now: an event timed within its life is read after it.
  const revoked = await insertSuppression(config, {
    orgId: org,
    ruleId: RULE,
    agentId: revokedAgent,
    backdated: {
      createdAt: "now() - interval '10 minutes'",
      expiresAt: "now() + interval '20 days'",
    },
  });
  await revokeSuppression(config, revoked);
  await insertSuppression(config, { orgId: otherOrg, ruleId: RULE, agentId: otherOrgAgent });
  // Created now: an event timed months before it, read after it, is suppressed.
  const active = await insertSuppression(config, { orgId: org, ruleId: RULE, agentId: earlyAgent });

  await officeSpawn(org, expiredAgent, Date.now() - 60_000);
  await officeSpawn(org, revokedAgent, Date.now() - 5 * 60_000);
  await officeSpawn(org, otherOrgAgent, Date.now() - 60_000);
  await officeSpawn(org, earlyAgent, Date.parse("2026-05-31T10:00:00Z"));

  const result = await runDetectionCycle(detectConfig(config, org));
  expect(result.alertsWritten).toBe(4);
  expect(result.alertsSuppressed).toBe(1);

  const alerts = await alertControls(config, org);
  const byAgent = new Map(alerts.map((a) => [a.agent_id, a.suppression_id]));
  expect(byAgent.get(expiredAgent)).toBeNull();
  expect(byAgent.get(revokedAgent)).toBeNull();
  expect(byAgent.get(otherOrgAgent)).toBeNull();
  expect(byAgent.get(earlyAgent)).toBe(active);
});

test("suppress_ac_003: a creation between two cycles applies from the second, and nothing is retroactive", async () => {
  const org = `suppress-ac-003-c-${ID_PREFIX}`;
  const agent = await newAgent(org);

  // The first cycle: no suppression, the alert grouped into an incident.
  await officeSpawn(org, agent, Date.parse("2026-12-15T11:00:00Z"));
  const first = await runDetectionCycle(detectConfig(config, org));
  expect(first.alertsWritten).toBe(1);
  expect(first.alertsSuppressed).toBe(0);
  const [before] = await alertControls(config, org);
  expect(before?.suppression_id).toBeNull();

  const suppressionId = await insertSuppression(config, {
    orgId: org,
    ruleId: RULE,
    agentId: agent,
  });

  // The second cycle: another child of the same parent image, so another dedup key.
  await officeSpawn(org, agent, Date.parse("2026-12-15T11:00:00Z"), CMD);
  const second = await runDetectionCycle(detectConfig(config, org));
  expect(second.alertsWritten).toBe(1);
  expect(second.alertsSuppressed).toBe(1);

  const alerts = await alertControls(config, org);
  expect(alerts).toHaveLength(2);
  const [earlier, later] = alerts;
  expect(earlier?.alert_id).toBe(before?.alert_id);
  expect(earlier?.suppression_id).toBeNull();
  expect(later?.suppression_id).toBe(suppressionId);

  // The revocation unmarks no alert; the alert written before the creation stays in its incident,
  // and the suppressed one joins none.
  await revokeSuppression(config, suppressionId);
  const after = await alertControls(config, org);
  expect(after.map((a) => [a.alert_id, a.suppression_id])).toEqual([
    [earlier?.alert_id, null],
    [later?.alert_id, suppressionId],
  ]);
  const incidents = await getIncidents(config, { orgId: org });
  expect(incidents).toHaveLength(1);
  expect(incidents[0]?.alert_ids).toEqual([earlier?.alert_id]);
});
