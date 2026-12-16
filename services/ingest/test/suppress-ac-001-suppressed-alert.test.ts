import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { runDetectionCycle } from "../src/detect/index.js";
import type { DetectCycleResult } from "../src/detect/types.js";
import { alertControls, ensureCatalogRules, insertSuppression } from "./helpers/controls.js";
import {
  enrollTestAgent,
  getCursor,
  getIncidents,
  insertCgesEvents,
  insertLogonEvents,
  insertNetworkEvents,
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
  testPlaybook,
} from "./helpers/soar.js";
import { type WebhookListener, webhookCarrier, webhookListener } from "./helpers/webhook.js";

// suppress_ac_001 — SPEC-031 §Operational §2, steps 4 to 6: a match that an active suppression
// of its rule marks is persisted with the suppression's id and its matched attributes, and goes
// no further: it is not grouped, so no incident is created, no notification sent and no playbook
// run. The other match of the same cycle is grouped, notified and runs its playbook as today.

const ID_PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `suppress-ac-001-${ID_PREFIX}`;
const RULE = "rule.office_spawns_script_host";

// SPEC-030's rules L4 (a Remote Desktop logon from a public address, class 3002, High) and N5 (a
// remote administration port reached from a public address, class 4001, Medium).
const L4 = "rule.rdp_logon_from_public_ip";
const N5 = "rule.inbound_remote_admin_from_public_ip";

let config: Config;
let harness: SoarHarness;
let listener: WebhookListener;

beforeAll(async () => {
  config = inject("ingestConfig");
  harness = soarHarness(config, shippedPlaybooks());
  listener = await webhookListener();
  await ensureCatalogRules(config, [
    { ruleId: RULE },
    { ruleId: L4, classUid: 3002 },
    { ruleId: N5, classUid: 4001 },
  ]);
});
afterAll(async () => {
  await harness?.close();
  await listener?.close();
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

/** Every column of the org's alerts, as Postgres writes them in JSON, lowercased. */
async function alertRowsText(orgId: string): Promise<string> {
  const pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
  try {
    const r = await pool.query("SELECT to_jsonb(a) AS row FROM alerts a WHERE org_id = $1", [
      orgId,
    ]);
    return JSON.stringify(r.rows).toLowerCase();
  } finally {
    await pool.end();
  }
}

/** A playbook whose one step posts the webhook (SPEC-022 Amendment 2026-12-15), for High. */
const hookPlaybook = testPlaybook({
  id: "pb_suppress_ac_001_hook",
  steps: [
    {
      id: "post",
      action: "notify.webhook",
      mode: "live",
      params: { title: "Pending: {{incident.title}}", text: "{{steps}}" },
    },
  ],
});

/** One cycle of `orgId` with the email spy, the webhook to `target` and `playbooks`. */
async function cycleWithCarriers(orgId: string, target: string, playbooks = [hookPlaybook]) {
  const spy = spyNotify();
  const { notify, logs } = await webhookCarrier(config, listener.url(target), {
    email: spy.notify.email,
  });
  const own = soarHarness(config, playbooks);
  let result: DetectCycleResult;
  try {
    result = await runDetectionCycle(detectConfig(config, orgId), notify, own.soar);
  } finally {
    await own.close();
  }
  const posts = listener.posts
    .filter((p) => p.target === target)
    .map((p) => JSON.parse(p.body) as Record<string, unknown>);
  return { result, sent: spy.sent, posts, logs };
}

// SPEC-031's logon bullet, through a cycle with SPEC-030's rule L4: the read carries the logon's
// SID and user name (§Operational §2 step 2), the user_name condition finds the suppression, both
// sides lowercased, and the alert keeps the SID and no user name. The suppressed match is never
// notified, by email or webhook, and runs no playbook (§Operational §6).
test("suppress_ac_001: a logon rule's match suppressed by a user_name condition keeps the SID and no user name, and nothing follows it", async () => {
  const org = `suppress-ac-001-logon-${ID_PREFIX}`;
  const agentA = globalThis.crypto.randomUUID();
  const agentB = globalThis.crypto.randomUUID();
  await enrollTestAgent(config, agentA, org);
  await enrollTestAgent(config, agentB, org);
  const suppressionId = await insertSuppression(config, {
    orgId: org,
    ruleId: L4,
    userName: "Alice",
  });
  const sidA = "S-1-5-21-1004336348-1177238915-682003330-1105";
  const sidB = "S-1-5-21-1004336348-1177238915-682003330-1106";
  const logon = { statusId: 1 as const, logonTypeId: 10, userDomain: "CONTOSO-S031", orgId: org };
  await insertLogonEvents(config, [
    {
      ...logon,
      agentId: agentA,
      eventId: globalThis.crypto.randomUUID(),
      userUid: sidA,
      userName: "alice",
      srcIp: "198.51.100.23",
      time: "2026-12-15 10:00:00.000000000",
    },
    {
      ...logon,
      agentId: agentB,
      eventId: globalThis.crypto.randomUUID(),
      userUid: sidB,
      userName: "bob",
      srcIp: "198.51.100.24",
      time: "2026-12-15 10:00:01.000000000",
    },
  ]);

  const { result, sent, posts, logs } = await cycleWithCarriers(org, "/hook/suppress-logon");

  const alerts = await alertControls(config, org);
  expect(alerts.map((a) => a.rule_id)).toEqual([L4, L4]);
  const alertA = alerts.find((a) => a.agent_id === agentA);
  const alertB = alerts.find((a) => a.agent_id === agentB);
  expect(alertA?.suppression_id).toBe(suppressionId);
  expect(alertA?.match_fields).toEqual({ user_uid: sidA, src_ip: "198.51.100.23" });
  expect(alertB?.suppression_id).toBeNull();
  expect(alertB?.match_fields).toEqual({ user_uid: sidB, src_ip: "198.51.100.24" });
  // No column of either alert holds a user name or a domain.
  const rows = await alertRowsText(org);
  for (const value of ["alice", "bob", "contoso-s031"]) expect(rows).not.toContain(value);

  const incidents = await getIncidents(config, { orgId: org });
  expect(incidents.map((i) => [i.agent_id, i.alert_ids])).toEqual([[agentB, [alertB?.alert_id]]]);
  const incidentId = incidents[0]?.incident_id;
  // One email, one incident.created post and one playbook.notify post, all for B's incident.
  expect(sent.filter((m) => !playbookMail(m))).toHaveLength(1);
  expect(sent[0]?.text).toContain(incidentId ?? "MISSING");
  expect(posts.map((p) => p.kind).sort()).toEqual(["incident.created", "playbook.notify"]);
  for (const post of posts) {
    expect(post.incident_id).toBe(incidentId);
    expect(post.agent_id).toBe(agentB);
  }
  expect(logs).toEqual([]);
  expect(result.alertsWritten).toBe(2);
  expect(result.alertsSuppressed).toBe(1);
  // The cursor is past both logons: the batch read both, and the cursor is its last row.
  expect(result.eventsEvaluated).toBe(2);
  expect(await getCursor(config, org)).toEqual(result.processedThrough);
});

// A network rule's match behaves as a process rule's: SPEC-030's rule N5, its suppression's
// src_ip condition a network that holds A's peer and not B's; the matched attributes are the
// connection's two addresses (§Data contracts §3).
test("suppress_ac_001: a network rule's match suppressed by a src_ip condition is stored marked, and only the other one is notified", async () => {
  const org = `suppress-ac-001-net-${ID_PREFIX}`;
  const agentA = globalThis.crypto.randomUUID();
  const agentB = globalThis.crypto.randomUUID();
  await enrollTestAgent(config, agentA, org);
  await enrollTestAgent(config, agentB, org);
  const suppressionId = await insertSuppression(config, {
    orgId: org,
    ruleId: N5,
    srcIp: "203.0.113.0/24",
  });
  const inbound = {
    orgId: org,
    processPid: 1188,
    dstIp: "10.0.0.5",
    dstPort: 3389,
    direction: "inbound" as const,
    time: "2026-12-15 10:00:00.000000000",
  };
  await insertNetworkEvents(config, [
    {
      ...inbound,
      agentId: agentA,
      eventId: globalThis.crypto.randomUUID(),
      srcIp: "203.0.113.50",
      srcPort: 51515,
    },
    {
      ...inbound,
      agentId: agentB,
      eventId: globalThis.crypto.randomUUID(),
      srcIp: "198.51.100.50",
      srcPort: 51516,
    },
  ]);

  const { result, sent, posts, logs } = await cycleWithCarriers(org, "/hook/suppress-net", []);

  const alerts = await alertControls(config, org);
  expect(alerts.map((a) => a.rule_id)).toEqual([N5, N5]);
  const alertA = alerts.find((a) => a.agent_id === agentA);
  const alertB = alerts.find((a) => a.agent_id === agentB);
  expect(alertA?.suppression_id).toBe(suppressionId);
  expect(alertA?.match_fields).toEqual({ src_ip: "203.0.113.50", dst_ip: "10.0.0.5" });
  expect(alertB?.suppression_id).toBeNull();
  expect(alertB?.match_fields).toEqual({ src_ip: "198.51.100.50", dst_ip: "10.0.0.5" });

  const incidents = await getIncidents(config, { orgId: org });
  expect(incidents.map((i) => [i.agent_id, i.alert_ids])).toEqual([[agentB, [alertB?.alert_id]]]);
  expect(sent).toHaveLength(1);
  expect(posts.map((p) => [p.kind, p.incident_id, p.agent_id])).toEqual([
    ["incident.created", incidents[0]?.incident_id, agentB],
  ]);
  expect(logs).toEqual([]);
  expect(result.alertsWritten).toBe(2);
  expect(result.alertsSuppressed).toBe(1);
});
