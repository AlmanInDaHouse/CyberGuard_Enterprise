import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import {
  controlsFrom,
  eventAttributes,
  findSuppression,
  matchFields,
} from "../src/detect/controls.js";
import { runDetectionCycle } from "../src/detect/index.js";
import { alertControls, ensureCatalogRules, insertSuppression } from "./helpers/controls.js";
import {
  enrollTestAgent,
  getCursor,
  getIncidents,
  insertCgesEvents,
  lastArrivedRow,
} from "./helpers/db.js";
import { detectConfig } from "./helpers/detect.js";
import { playbookMail, spyNotify } from "./helpers/notify.js";
import {
  CMD,
  POWERSHELL,
  type SoarHarness,
  WINWORD,
  getExecutions,
  shippedPlaybooks,
  soarHarness,
} from "./helpers/soar.js";

// suppress_ac_001 — SPEC-031 §Operational §2, steps 4 to 6: a match that an active suppression
// of its rule marks is persisted with the suppression's id and its matched attributes, and goes
// no further: it is not grouped, so no incident is created, no notification sent and no playbook
// run. The other match of the same cycle is grouped, notified and runs its playbook as today.

const ID_PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `suppress-ac-001-${ID_PREFIX}`;
const RULE = "rule.office_spawns_script_host";

let config: Config;
let harness: SoarHarness;

beforeAll(async () => {
  config = inject("ingestConfig");
  harness = soarHarness(config, shippedPlaybooks());
  await ensureCatalogRules(config, [{ ruleId: RULE }]);
});
afterAll(async () => {
  await harness?.close();
});

/** winword.exe spawning `child`, for `agentId`, the parent and its child in one insert. */
async function officeSpawn(agentId: string, seq: number, child: string, childName: string) {
  await insertCgesEvents(config, [
    {
      agentId,
      orgId: ORG,
      eventId: `${ID_PREFIX}-0310-4000-89ab-${String(seq).padStart(12, "0")}`,
      activityId: 1,
      processPid: 9100 + seq,
      processName: "winword.exe",
      imageFileName: WINWORD,
      time: "2026-12-15 10:00:00.000000000",
    },
    {
      agentId,
      orgId: ORG,
      eventId: `${ID_PREFIX}-0310-4000-89ab-${String(seq + 1).padStart(12, "0")}`,
      activityId: 1,
      processPid: 9101 + seq,
      processName: childName,
      imageFileName: child,
      processParentPid: 9100 + seq,
      time: "2026-12-15 10:00:01.000000000",
    },
  ]);
}

test("suppress_ac_001: the suppressed match is stored marked, and only the other one is grouped, notified and runs its playbook", async () => {
  const agentA = globalThis.crypto.randomUUID();
  const agentB = globalThis.crypto.randomUUID();
  await enrollTestAgent(config, agentA, ORG);
  await enrollTestAgent(config, agentB, ORG);
  const suppressionId = await insertSuppression(config, {
    orgId: ORG,
    ruleId: RULE,
    agentId: agentA,
  });
  await officeSpawn(agentA, 0, POWERSHELL, "powershell.exe");
  await officeSpawn(agentB, 10, CMD, "cmd.exe");

  const spy = spyNotify();
  const result = await runDetectionCycle(detectConfig(config, ORG), spy.notify, harness.soar);

  const alerts = await alertControls(config, ORG);
  expect(alerts).toHaveLength(2);
  const alertA = alerts.find((a) => a.agent_id === agentA);
  const alertB = alerts.find((a) => a.agent_id === agentB);
  expect(alertA?.rule_id).toBe(RULE);
  expect(alertA?.suppression_id).toBe(suppressionId);
  expect(alertA?.match_fields).toEqual({ image: POWERSHELL, parent_image: WINWORD });
  expect(alertB?.rule_id).toBe(RULE);
  expect(alertB?.suppression_id).toBeNull();
  expect(alertB?.match_fields).toEqual({ image: CMD, parent_image: WINWORD });

  // One incident, B's alert alone.
  const incidents = await getIncidents(config, { orgId: ORG });
  expect(incidents).toHaveLength(1);
  const incident = incidents[0];
  expect(incident?.agent_id).toBe(agentB);
  expect(incident?.alert_ids).toEqual([alertB?.alert_id]);

  // SPEC-014's notification once, for B's incident; the playbook once, for it.
  const announced = spy.sent.filter((m) => !playbookMail(m));
  expect(announced).toHaveLength(1);
  expect(announced[0]?.text).toContain(incident?.incident_id ?? "MISSING");
  expect(await getExecutions(config, incident?.incident_id ?? "")).toHaveLength(1);
  const pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
  try {
    const runs = await pool.query("SELECT 1 FROM playbook_executions WHERE org_id = $1", [ORG]);
    expect(runs.rowCount).toBe(1);
  } finally {
    await pool.end();
  }

  expect(result.alertsWritten).toBe(2);
  expect(result.alertsSuppressed).toBe(1);
  expect(await getCursor(config, ORG)).toEqual(await lastArrivedRow(config, ORG));
});

// A logon rule's match (class 3002) reaches the cycle with SPEC-030's read and rules; until then
// the cycle's two steps that decide this bullet are asserted on the functions it calls: the
// attributes of the event, a user name among them in memory, find the suppression by its
// user_name condition, and the alert's matched attributes keep the SID and no user name.
test("suppress_ac_001: a logon match suppressed by a user_name condition keeps the SID and no user name", () => {
  const sid = "S-1-5-21-1004336348-1177238915-682003330-1105";
  const attributes = eventAttributes(3002, {
    userUid: sid,
    userName: "Alice",
    srcIp: "10.20.30.40",
  });
  const controls = controlsFrom(
    [],
    [
      {
        suppression_id: "0a0a0a0a-0a0a-4a0a-8a0a-0a0a0a0a0a0a",
        rule_id: "rule.logon_rule",
        agent_id: null,
        image: null,
        parent_image: null,
        src_ip: null,
        dst_ip: null,
        user_name: "alice",
      },
    ],
  );
  const found = findSuppression(
    controls,
    "rule.logon_rule",
    globalThis.crypto.randomUUID(),
    attributes,
  );
  expect(found?.suppressionId).toBe("0a0a0a0a-0a0a-4a0a-8a0a-0a0a0a0a0a0a");
  const fields = matchFields(3002, attributes);
  expect(fields).toEqual({ user_uid: sid, src_ip: "10.20.30.40" });
  expect(JSON.stringify(fields).toLowerCase()).not.toContain("alice");
});
