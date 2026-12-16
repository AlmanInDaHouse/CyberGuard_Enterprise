import { randomUUID } from "node:crypto";
import { beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { runDetectionCycle } from "../src/detect/index.js";
import { getCursor, readNewEvents } from "../src/detect/read-model.js";
import { enrollTestAgent, getAlerts, insertCgesEvent, insertNetworkEvents } from "./helpers/db.js";
import { detectConfig } from "./helpers/detect.js";

// SPEC-019 net_ac_004, as SPEC-030 v1det_ac_011 restates it — detection is
// unaffected. A matching winword.exe -> powershell.exe pair of class 1007 is stored
// among Network Activity rows of the same agent and the same PIDs: before the pair,
// after it, and one row of the parent's PID between the parent's Launch and the child,
// in time and in arrival order. One cycle reads the two 1007 rows and the 4001 rows,
// eventsEvaluated counting them all; the child still resolves its parent to
// winword.exe, a 4001 row, whose activity_id 1 means Open, never taken for a Launch;
// and the one alert written is the pair's.

const ORG = "net-ac-004";
const AGENT = globalThis.crypto.randomUUID();

const WINWORD = "C:\\Program Files\\Microsoft Office\\root\\Office16\\winword.exe";
const POWERSHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
const PARENT_PID = 4100;
const CHILD_PID = 4101;

let config: Config;

beforeAll(() => {
  config = inject("ingestConfig");
});

/** One Network Activity row per PID of `pids`, at `time` plus the row's position in nanoseconds. */
async function insertConnections(pids: number[], time: string): Promise<void> {
  await insertNetworkEvents(
    config,
    pids.map((pid, i) => ({
      agentId: AGENT,
      orgId: ORG,
      eventId: randomUUID(),
      processPid: pid,
      srcIp: "192.0.2.10",
      srcPort: 49000 + i,
      dstIp: "198.51.100.7",
      dstPort: 443,
      direction: "outbound" as const,
      time: `${time}${i}`,
    })),
  );
}

test("net_ac_004: a detection cycle reads the 1007 and 4001 rows, resolves the child's parent to winword.exe and raises the pair's one alert", async () => {
  await enrollTestAgent(config, AGENT, ORG);

  await insertConnections([PARENT_PID, CHILD_PID], "2026-10-10 12:00:00.00000000");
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
  // A connection of the parent's PID, between its Launch and the child: the latest
  // row of that PID before the child, which a read that took it for a Launch would
  // resolve as the parent.
  await insertConnections([PARENT_PID], "2026-10-10 12:00:01.50000000");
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
  await insertConnections([PARENT_PID, CHILD_PID], "2026-10-10 12:00:03.00000000");

  // The read, before the cycle: the seven rows, and the child's parent is winword.exe.
  const cfg = detectConfig(config, ORG);
  const { events } = await readNewEvents(cfg, await getCursor(cfg), 1000);
  expect(events.map((e) => e.classUid).sort()).toEqual([1007, 1007, 4001, 4001, 4001, 4001, 4001]);
  const child = events.find((e) => e.eventId === childId);
  expect(child?.classUid === 1007 ? child.parentImage : undefined).toBe(WINWORD);

  const result = await runDetectionCycle(cfg);
  expect(result.eventsEvaluated).toBe(7);

  const alerts = await getAlerts(config, { agentId: AGENT });
  expect(alerts).toHaveLength(1);
  expect(alerts[0]?.rule_id).toBe("rule.office_spawns_script_host");
  expect(alerts[0]?.source_events).toEqual([childId]);
});
