import { beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { parseRule } from "../src/detect/engine.js";
import { runDetectionCycle } from "../src/detect/index.js";
import type { SigmaRule } from "../src/detect/types.js";
import { alertControls, ensureCatalogRules, setRuleState } from "./helpers/controls.js";
import {
  enrollTestAgent,
  insertCgesEvents,
  insertLogonEvents,
  insertNetworkEvents,
} from "./helpers/db.js";
import { detectConfig } from "./helpers/detect.js";
import { POWERSHELL } from "./helpers/soar.js";

// suppress_ac_004 — SPEC-031 §Operational §2 step 3 and §5: the rules a cycle evaluates are the
// loaded rules less the org's disabled ones. A disabled rule stores nothing for its org, while
// another org's cycles still evaluate it; enabled again, it evaluates the events read from then
// on, never those read while it was disabled.

const ID_PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const R = "rule.suppress_ac_004_r";
const S = "rule.suppress_ac_004_s";

/** A rule that matches every PowerShell launch. */
function powershellRule(id: string): SigmaRule {
  return parseRule({
    id,
    title: `PowerShell launched (${id})`,
    level: "medium",
    logsource: { product: "windows", category: "process_creation" },
    detection: { selection: { "Image|endswith": ["powershell.exe"] }, condition: "selection" },
    cg: {
      heuristic_score: 0.5,
      severity_id: 3,
      cg_detection_source: "rule",
      cg_mitre: { tactics: ["execution"], techniques: ["T1059.001"] },
    },
  });
}

let config: Config;
let rules: SigmaRule[];
let eventSeq = 0;

beforeAll(async () => {
  config = inject("ingestConfig");
  rules = [powershellRule(R), powershellRule(S)];
  await ensureCatalogRules(config, [{ ruleId: R }, { ruleId: S }]);
});

/** One PowerShell launch for `agentId` in `orgId`. */
async function powershell(orgId: string, agentId: string, minute: number): Promise<string> {
  eventSeq += 1;
  const eventId = `${ID_PREFIX}-0340-4000-89ab-${String(eventSeq).padStart(12, "0")}`;
  await insertCgesEvents(config, [
    {
      agentId,
      orgId,
      eventId,
      activityId: 1,
      processPid: 9400 + eventSeq,
      processName: "powershell.exe",
      imageFileName: POWERSHELL,
      time: `2026-12-15 12:${String(minute).padStart(2, "0")}:00.000000000`,
    },
  ]);
  return eventId;
}

/** The rules of the org's alerts, each with its source event, sorted. */
async function alertsOf(orgId: string): Promise<string[]> {
  return (await alertControls(config, orgId))
    .map((a) => `${a.rule_id} ${a.source_events[0]}`)
    .sort();
}

test("suppress_ac_004: a rule disabled for an org stores nothing for it, and once enabled evaluates only the events read from then on", async () => {
  const orgO = `suppress-ac-004-o-${ID_PREFIX}`;
  const orgP = `suppress-ac-004-p-${ID_PREFIX}`;
  const agentO = globalThis.crypto.randomUUID();
  const agentP = globalThis.crypto.randomUUID();
  await enrollTestAgent(config, agentO, orgO);
  await enrollTestAgent(config, agentP, orgP);
  await setRuleState(config, orgO, R, false);

  const firstO = await powershell(orgO, agentO, 0);
  const firstP = await powershell(orgP, agentP, 0);
  await runDetectionCycle({ ...detectConfig(config, orgO), rules });
  await runDetectionCycle({ ...detectConfig(config, orgP), rules });

  expect(await alertsOf(orgO)).toEqual([`${S} ${firstO}`]);
  expect(await alertsOf(orgP)).toEqual([`${R} ${firstP}`, `${S} ${firstP}`].sort());

  await setRuleState(config, orgO, R, true);
  // Another 5-minute bucket, so that S's alert of it is not the first one's dedup key.
  const secondO = await powershell(orgO, agentO, 10);
  const result = await runDetectionCycle({ ...detectConfig(config, orgO), rules });
  expect(result.alertsWritten).toBe(2);
  expect(await alertsOf(orgO)).toEqual(
    [`${S} ${firstO}`, `${R} ${secondO}`, `${S} ${secondO}`].sort(),
  );
});

// A network or a logon rule disabled for an org behaves as a process rule: SPEC-030's N5 and
// L4, from the shipped rule set, disabled for O; P's cycle over the same events writes both.
test("suppress_ac_004: a network rule and a logon rule disabled for an org store nothing for it, while another org's cycle writes both", async () => {
  const N5 = "rule.inbound_remote_admin_from_public_ip";
  const L4 = "rule.rdp_logon_from_public_ip";
  await ensureCatalogRules(config, [
    { ruleId: N5, classUid: 4001 },
    { ruleId: L4, classUid: 3002 },
  ]);
  const orgO = `suppress-ac-004-net-o-${ID_PREFIX}`;
  const orgP = `suppress-ac-004-net-p-${ID_PREFIX}`;
  const ids: Record<string, { net: string; logon: string }> = {};
  for (const orgId of [orgO, orgP]) {
    const agentId = globalThis.crypto.randomUUID();
    await enrollTestAgent(config, agentId, orgId);
    const own = { net: globalThis.crypto.randomUUID(), logon: globalThis.crypto.randomUUID() };
    ids[orgId] = own;
    await insertNetworkEvents(config, [
      {
        agentId,
        orgId,
        eventId: own.net,
        processPid: 1188,
        srcIp: "203.0.113.50",
        srcPort: 51515,
        dstIp: "10.0.0.5",
        dstPort: 3389,
        direction: "inbound",
        time: "2026-12-15 12:00:00.000000000",
      },
    ]);
    await insertLogonEvents(config, [
      {
        agentId,
        orgId,
        eventId: own.logon,
        userUid: "S-1-5-21-1004336348-1177238915-682003330-1107",
        userName: "carol",
        statusId: 1,
        logonTypeId: 10,
        srcIp: "198.51.100.23",
        time: "2026-12-15 12:00:01.000000000",
      },
    ]);
  }
  await setRuleState(config, orgO, N5, false);
  await setRuleState(config, orgO, L4, false);

  const resultO = await runDetectionCycle(detectConfig(config, orgO));
  const resultP = await runDetectionCycle(detectConfig(config, orgP));

  expect(resultO.eventsEvaluated).toBe(2);
  expect(resultO.alertsWritten).toBe(0);
  expect(await alertsOf(orgO)).toEqual([]);
  expect(resultP.alertsWritten).toBe(2);
  expect(await alertsOf(orgP)).toEqual(
    [`${N5} ${ids[orgP]?.net}`, `${L4} ${ids[orgP]?.logon}`].sort(),
  );
});
