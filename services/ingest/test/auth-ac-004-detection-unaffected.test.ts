import { randomUUID } from "node:crypto";
import { beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { evaluateRule, loadRules } from "../src/detect/engine.js";
import { runDetectionCycle } from "../src/detect/index.js";
import { getCursor, readNewEvents } from "../src/detect/read-model.js";
import { enrollTestAgent, getAlerts, insertCgesEvent, insertLogonEvents } from "./helpers/db.js";
import { RULES_WINDOWS_DIR, detectConfig } from "./helpers/detect.js";

// SPEC-020 auth_ac_004, as SPEC-030 v1det_ac_012 restates it — detection is
// unaffected. A matching winword.exe -> powershell.exe pair of class 1007 is stored
// among Authentication rows of the same agent, before and after it in arrival order.
// One cycle reads the 1007 and the 3002 rows, evaluates the 3002 rows against the
// authentication rules, none of which matches them, and writes the pair's one alert.

const ORG = "auth-ac-004";
const AGENT = globalThis.crypto.randomUUID();

const WINWORD = "C:\\Program Files\\Microsoft Office\\root\\Office16\\winword.exe";
const POWERSHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
const PARENT_PID = 4200;
const CHILD_PID = 4201;

let config: Config;

beforeAll(() => {
  config = inject("ingestConfig");
});

/** Two Authentication rows, a success and a failure. */
async function insertLogons(second: number): Promise<void> {
  await insertLogonEvents(config, [
    {
      agentId: AGENT,
      orgId: ORG,
      eventId: randomUUID(),
      userUid: "S-1-5-21-1111-2222-3333-1001",
      userName: "auth-ac-004-user",
      statusId: 1,
      logonTypeId: 2,
      time: `2026-10-10 12:00:0${second}.000000001`,
    },
    {
      agentId: AGENT,
      orgId: ORG,
      eventId: randomUUID(),
      userUid: "S-1-0-0",
      userName: "<withheld>",
      statusId: 2,
      logonTypeId: 3,
      statusCode: "0xc000006d",
      statusDetail: "0xc0000064",
      time: `2026-10-10 12:00:0${second}.000000002`,
    },
  ]);
}

test("auth_ac_004: a detection cycle reads the 1007 and 3002 rows, no authentication rule matches the logons, and the pair's one alert is written", async () => {
  await enrollTestAgent(config, AGENT, ORG);

  await insertLogons(0);
  await insertCgesEvent(config, {
    agentId: AGENT,
    orgId: ORG,
    eventId: randomUUID(),
    activityId: 1,
    processPid: PARENT_PID,
    processName: "winword.exe",
    imageFileName: WINWORD,
    time: "2026-10-10 12:00:01.000000000",
  });
  const childId = randomUUID();
  await insertCgesEvent(config, {
    agentId: AGENT,
    orgId: ORG,
    eventId: childId,
    activityId: 1,
    processPid: CHILD_PID,
    processName: "powershell.exe",
    imageFileName: POWERSHELL,
    processParentPid: PARENT_PID,
    time: "2026-10-10 12:00:02.000000000",
  });
  await insertLogons(3);

  // The read, before the cycle: the six rows; the authentication rules, evaluated
  // on the four logons, match none of them.
  const cfg = detectConfig(config, ORG);
  const { events } = await readNewEvents(cfg, await getCursor(cfg), 1000);
  const logons = events.filter((e) => e.classUid === 3002);
  expect(logons).toHaveLength(4);
  expect(events.filter((e) => e.classUid === 1007)).toHaveLength(2);
  const authRules = loadRules(RULES_WINDOWS_DIR).filter(
    (r) => r.logsourceCategory === "authentication",
  );
  expect(authRules.length).toBeGreaterThan(0);
  for (const logon of logons) {
    for (const rule of authRules) {
      expect(evaluateRule(rule, logon), `${rule.id} on ${logon.eventId}`).toBeNull();
    }
  }

  const result = await runDetectionCycle(cfg);
  expect(result.eventsEvaluated).toBe(6);

  const alerts = await getAlerts(config, { agentId: AGENT });
  expect(alerts).toHaveLength(1);
  expect(alerts[0]?.rule_id).toBe("rule.office_spawns_script_host");
  expect(alerts[0]?.source_events).toEqual([childId]);
});
