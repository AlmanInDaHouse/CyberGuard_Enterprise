import { beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { parseRule } from "../src/detect/engine.js";
import { runDetectionCycle } from "../src/detect/index.js";
import type { SigmaRule } from "../src/detect/types.js";
import {
  alertControls,
  ensureCatalogRules,
  insertSuppression,
  setRuleState,
} from "./helpers/controls.js";
import {
  type InsertLogonEventRow,
  enrollTestAgent,
  insertCgesEvents,
  insertLogonEvents,
  insertNetworkEvents,
} from "./helpers/db.js";
import { detectConfig, spiedStores } from "./helpers/detect.js";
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

// SPEC-034 corr_ac_007 (§Operational §1, §2): a correlation rule disabled for an org runs no
// window read for it; a suppression's conditions hold for a correlation's end, `src_ip` marking
// an L1 alert, while a `user_name` naming an L3 end's account leaves its alert unmarked; `image`
// marks an N1 alert, read on the connection's actor, and the alert's matched attributes hold it.

const L1 = "rule.failed_logon_burst_from_source";
const L3 = "rule.logon_success_after_failures";
const N1 = "rule.lolbin_or_script_host_outbound_public";
const CERTUTIL = "C:\\Windows\\System32\\certutil.exe";

/** A failed logon of `agentId` in `orgId` from `srcIp`, `seconds` after 12:00 of 2026-12-15. */
function failedLogon(
  orgId: string,
  agentId: string,
  srcIp: string,
  seconds: number,
  over: Partial<InsertLogonEventRow> = {},
): InsertLogonEventRow {
  const iso = new Date(Date.parse("2026-12-15T12:00:00Z") + seconds * 1000).toISOString();
  return {
    agentId,
    orgId,
    eventId: globalThis.crypto.randomUUID(),
    userUid: "S-1-5-21-1414213562-3730950488-0168872420-1001",
    userName: "alice",
    statusId: 2,
    logonTypeId: 3,
    statusCode: "0xc000006d",
    statusDetail: "0xc000006a",
    srcIp,
    time: `${iso.slice(0, 10)} ${iso.slice(11, 19)}.000000000`,
    ...over,
  };
}

async function storeInOrder(rows: InsertLogonEventRow[]): Promise<void> {
  for (const row of rows) await insertLogonEvents(config, [row]);
}

test("suppress_ac_004: a correlation rule disabled for an org runs no window read for it", async () => {
  await ensureCatalogRules(config, [{ ruleId: L1, classUid: 3002 }]);
  const reads: Record<string, number> = {};
  for (const [orgId, enabled] of [
    [`suppress-ac-004-corr-o-${ID_PREFIX}`, false],
    [`suppress-ac-004-corr-p-${ID_PREFIX}`, true],
  ] as const) {
    const agentId = globalThis.crypto.randomUUID();
    await enrollTestAgent(config, agentId, orgId);
    // Failures for an account that does not exist: L1's alone among the correlation rules.
    await storeInOrder(
      Array.from({ length: 10 }, (_, i) =>
        failedLogon(orgId, agentId, "203.0.113.7", 10 * i, {
          userName: "<withheld>",
          statusDetail: "0xc0000064",
        }),
      ),
    );
    if (!enabled) await setRuleState(config, orgId, L1, false);
    const spied = spiedStores(config);
    try {
      await runDetectionCycle({ ...detectConfig(config, orgId), stores: spied.stores });
    } finally {
      await spied.close();
    }
    reads[orgId] = spied.queries.filter((q) => q.includes("LIMIT 10000 BY")).length;
    expect((await alertControls(config, orgId)).map((a) => a.rule_id)).toEqual(enabled ? [L1] : []);
  }
  expect(Object.values(reads)).toEqual([0, 1]);
});

test("suppress_ac_004: src_ip marks an L1 alert, a user_name naming an L3 end's account leaves it unmarked, and image marks an N1 alert", async () => {
  await ensureCatalogRules(config, [
    { ruleId: L1, classUid: 3002 },
    { ruleId: L3, classUid: 3002 },
    { ruleId: N1, classUid: 4001 },
  ]);
  const orgId = `suppress-ac-004-corr-marks-${ID_PREFIX}`;
  const agentId = globalThis.crypto.randomUUID();
  await enrollTestAgent(config, agentId, orgId);
  const bySource = await insertSuppression(config, { orgId, ruleId: L1, srcIp: "203.0.113.0/24" });
  await insertSuppression(config, { orgId, ruleId: L3, userName: "alice" });
  const byImage = await insertSuppression(config, { orgId, ruleId: N1, image: CERTUTIL });

  // L1: ten failures from 203.0.113.7. L3: five wrong passwords for alice from 10.20.0.15, then
  // her logon.
  await storeInOrder([
    ...Array.from({ length: 10 }, (_, i) => failedLogon(orgId, agentId, "203.0.113.7", 10 * i)),
    ...Array.from({ length: 5 }, (_, i) => failedLogon(orgId, agentId, "10.20.0.15", 400 + 10 * i)),
    failedLogon(orgId, agentId, "10.20.0.15", 460, {
      statusId: 1,
      statusCode: "",
      statusDetail: "",
    }),
  ]);
  // N1: certutil's Launch, then its connection to a public address.
  const uid = `${agentId}:7710:suppress-ac-004`;
  await insertCgesEvents(config, [
    {
      agentId,
      orgId,
      eventId: globalThis.crypto.randomUUID(),
      activityId: 1,
      processPid: 7710,
      processUid: uid,
      processName: "certutil.exe",
      imageFileName: CERTUTIL,
      time: "2026-12-15 12:10:00.000000000",
    },
  ]);
  await insertNetworkEvents(config, [
    {
      agentId,
      orgId,
      eventId: globalThis.crypto.randomUUID(),
      processPid: 7710,
      processUid: uid,
      srcIp: "10.0.0.20",
      srcPort: 50_777,
      dstIp: "203.0.113.80",
      dstPort: 443,
      direction: "outbound",
      time: "2026-12-15 12:10:05.000000000",
    },
  ]);

  await runDetectionCycle(detectConfig(config, orgId));

  const alerts = new Map((await alertControls(config, orgId)).map((a) => [a.rule_id, a]));
  expect([...alerts.keys()].sort()).toEqual([L1, L3, N1].sort());
  expect(alerts.get(L1)?.suppression_id).toBe(bySource);
  expect(alerts.get(L3)?.suppression_id).toBeNull();
  expect(alerts.get(L3)?.match_fields).toEqual({
    user_uid: "S-1-5-21-1414213562-3730950488-0168872420-1001",
    src_ip: "10.20.0.15",
  });
  expect(alerts.get(N1)?.suppression_id).toBe(byImage);
  expect(alerts.get(N1)?.match_fields).toEqual({
    image: CERTUTIL,
    src_ip: "10.0.0.20",
    dst_ip: "203.0.113.80",
  });
});
