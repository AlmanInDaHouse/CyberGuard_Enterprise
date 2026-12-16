import { randomUUID } from "node:crypto";
import pg from "pg";
import { beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { runDetectionCycle } from "../src/detect/index.js";
import {
  enrollTestAgent,
  getAlerts,
  getIncidents,
  insertCgesEvent,
  insertLogonEvents,
  insertNetworkEvents,
} from "./helpers/db.js";
import { detectConfig } from "./helpers/detect.js";
import { spyNotify } from "./helpers/notify.js";

// SPEC-030 v1det_ac_007 — the alert of a non-process event (§Data contracts §10,
// §Operational §2). Each cycle runs the whole rule set of rules/windows/ over one
// org's rows. The dedup_key's subject is "net/<direction>/<dst_port>" for a
// connection and "logon/<logon_type_id>/<status_id>" for a logon: matches that share
// it in one bucket are one alert, which cites the first; a process alert's key is the
// one it was before. An L4 alert, its incident and its email carry nothing of the
// logon's person or address.

const N5 = "rule.inbound_remote_admin_from_public_ip";
const L4 = "rule.rdp_logon_from_public_ip";
const L6 = "rule.logon_attempt_on_locked_out_account";
const DAY = "2026-12-02";

let config: Config;

beforeAll(() => {
  config = inject("ingestConfig");
});

/** The 5-minute dedup bucket of a `time` literal (ADR-0012 §8). */
function bucket(time: string): number {
  return Math.floor(Date.parse(`${time.slice(0, 10)}T${time.slice(11, 19)}Z`) / 1000 / 300);
}

/** The agent's alerts of `ruleId`, as `dedup_key → source_events`. */
async function alertsOf(agentId: string, ruleId: string): Promise<Map<string, string[]>> {
  const alerts = (await getAlerts(config, { agentId })).filter((a) => a.rule_id === ruleId);
  return new Map(alerts.map((a) => [a.dedup_key, a.source_events]));
}

test("v1det_ac_007: N5 matches on two connections to port 3389 in one bucket are one alert; port 445 is a second", async () => {
  const org = "v1det-ac-007-n5";
  const agent = randomUUID();
  await enrollTestAgent(config, agent, org);
  const first = randomUUID();
  const connections = [
    { eventId: first, srcIp: "203.0.113.50", dstPort: 3389, time: `${DAY} 11:00:10.000000000` },
    {
      eventId: randomUUID(),
      srcIp: "198.51.100.77",
      dstPort: 3389,
      time: `${DAY} 11:00:40.000000000`,
    },
    {
      eventId: randomUUID(),
      srcIp: "203.0.113.50",
      dstPort: 445,
      time: `${DAY} 11:01:00.000000000`,
    },
  ];
  for (const c of connections) {
    await insertNetworkEvents(config, [
      {
        agentId: agent,
        orgId: org,
        eventId: c.eventId,
        processPid: 4,
        srcIp: c.srcIp,
        srcPort: 51515,
        dstIp: "10.0.0.5",
        dstPort: c.dstPort,
        direction: "inbound",
        time: c.time,
      },
    ]);
  }

  await runDetectionCycle(detectConfig(config, org));

  const b = bucket(`${DAY} 11:00:10`);
  expect(bucket(`${DAY} 11:01:00`)).toBe(b);
  const alerts = await alertsOf(agent, N5);
  expect([...alerts.keys()].sort()).toEqual(
    [`${agent}::${N5}::net/inbound/3389::${b}`, `${agent}::${N5}::net/inbound/445::${b}`].sort(),
  );
  // The 3389 alert cites the first connection alone.
  expect(alerts.get(`${agent}::${N5}::net/inbound/3389::${b}`)).toEqual([first]);
  expect(await getAlerts(config, { agentId: agent })).toHaveLength(2);
});

test("v1det_ac_007: L6 matches on two failed logons of different users and addresses, of one logon type, in one bucket are one alert; another logon type is a second", async () => {
  const org = "v1det-ac-007-l6";
  const agent = randomUUID();
  await enrollTestAgent(config, agent, org);
  const lockedOut = { statusId: 2 as const, statusCode: "0xc0000234", statusDetail: "0x0" };
  const logons = [
    {
      ...lockedOut,
      userUid: "S-1-5-21-1111111111-2222222222-3333333333-1101",
      userName: "alice",
      logonTypeId: 3,
      srcIp: "203.0.113.10",
      time: `${DAY} 12:00:05.000000000`,
    },
    {
      ...lockedOut,
      userUid: "S-1-5-21-1111111111-2222222222-3333333333-1102",
      userName: "bob",
      logonTypeId: 3,
      srcIp: "198.51.100.20",
      time: `${DAY} 12:00:50.000000000`,
    },
    {
      ...lockedOut,
      userUid: "S-1-5-21-1111111111-2222222222-3333333333-1101",
      userName: "alice",
      logonTypeId: 10,
      srcIp: "203.0.113.10",
      time: `${DAY} 12:01:30.000000000`,
    },
  ];
  const ids: string[] = [];
  for (const l of logons) {
    const eventId = randomUUID();
    ids.push(eventId);
    await insertLogonEvents(config, [{ ...l, agentId: agent, orgId: org, eventId }]);
  }

  await runDetectionCycle(detectConfig(config, org));

  const b = bucket(`${DAY} 12:00:05`);
  expect(bucket(`${DAY} 12:01:30`)).toBe(b);
  const alerts = await alertsOf(agent, L6);
  expect([...alerts.keys()].sort()).toEqual(
    [`${agent}::${L6}::logon/3/2::${b}`, `${agent}::${L6}::logon/10/2::${b}`].sort(),
  );
  expect(alerts.get(`${agent}::${L6}::logon/3/2::${b}`)).toEqual([ids[0]]);
  expect(alerts.get(`${agent}::${L6}::logon/10/2::${b}`)).toEqual([ids[2]]);
  expect(await getAlerts(config, { agentId: agent })).toHaveLength(2);
});

test("v1det_ac_007: a 1007 alert's dedup_key is byte for byte the key it was before", async () => {
  const org = "v1det-ac-007-process";
  const agent = randomUUID();
  await enrollTestAgent(config, agent, org);
  const parentTime = `${DAY} 13:00:00.000000000`;
  const childTime = `${DAY} 13:00:01.000000000`;
  await insertCgesEvent(config, {
    agentId: agent,
    orgId: org,
    eventId: randomUUID(),
    activityId: 1,
    processPid: 7100,
    processName: "winword.exe",
    imageFileName: "C:\\Program Files\\Microsoft Office\\root\\Office16\\winword.exe",
    time: parentTime,
  });
  await insertCgesEvent(config, {
    agentId: agent,
    orgId: org,
    eventId: randomUUID(),
    activityId: 1,
    processPid: 7101,
    processName: "powershell.exe",
    imageFileName: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    processParentPid: 7100,
    time: childTime,
  });

  await runDetectionCycle(detectConfig(config, org));

  const alerts = await getAlerts(config, { agentId: agent });
  expect(alerts.map((a) => a.dedup_key)).toEqual([
    `${agent}::rule.office_spawns_script_host::powershell.exe::${bucket(childTime)}`,
  ]);
});

test("v1det_ac_007: an L4 alert cites the logon alone, and neither it, its incident nor its email holds the logon's person or address", async () => {
  const org = "v1det-ac-007-l4";
  const agent = randomUUID();
  await enrollTestAgent(config, agent, org);
  const person = {
    userUid: "S-1-5-21-4444444444-5555555555-6666666666-1104",
    userName: "carol.v1det",
    userDomain: "CONTOSO-V1DET",
    srcIp: "198.51.100.23",
    srcHostname: "CAROL-LAPTOP-V1DET",
  };
  const logonId = randomUUID();
  const time = `${DAY} 14:00:07.000000000`;
  await insertLogonEvents(config, [
    { ...person, agentId: agent, orgId: org, eventId: logonId, statusId: 1, logonTypeId: 10, time },
  ]);

  const { notify, sent } = spyNotify();
  await runDetectionCycle(detectConfig(config, org), notify);

  const alerts = await getAlerts(config, { agentId: agent });
  expect(alerts.map((a) => a.rule_id)).toEqual([L4]);
  const alert = alerts[0];
  expect(alert?.source_events).toEqual([logonId]);
  expect(alert?.event_time.toISOString()).toBe(`${DAY}T14:00:07.000Z`);

  const incidents = await getIncidents(config, { agentId: agent });
  expect(incidents).toHaveLength(1);
  expect(sent).toHaveLength(1);
  const row = await alertRow(alert?.alert_id ?? "");
  const surfaces: Array<[string, string]> = [
    ["the alert's title", String(row.title)],
    ["the alert's dedup_key", alert?.dedup_key ?? ""],
    ["the incident's grouping_key", incidents[0]?.grouping_key ?? ""],
    ["the incident's title", incidents[0]?.title ?? ""],
    ["the email's subject", sent[0]?.subject ?? ""],
    ["the email's text", sent[0]?.text ?? ""],
  ];
  for (const [surface, text] of surfaces) {
    expect(text.length, surface).toBeGreaterThan(0);
    for (const value of Object.values(person)) {
      expect(text.toLowerCase(), `${surface} holds ${value}`).not.toContain(value.toLowerCase());
    }
  }
  // No column of the alert's row holds the logon's name or domain.
  const columns = JSON.stringify(row).toLowerCase();
  expect(columns).not.toContain(person.userName.toLowerCase());
  expect(columns).not.toContain(person.userDomain.toLowerCase());
});

/** Every column of one alert row, as Postgres writes it in JSON. */
async function alertRow(alertId: string): Promise<Record<string, unknown>> {
  const pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
  try {
    const r = await pool.query<{ row: Record<string, unknown> }>(
      "SELECT to_jsonb(a) AS row FROM alerts a WHERE alert_id = $1",
      [alertId],
    );
    const row = r.rows[0]?.row;
    if (row === undefined) throw new Error(`no alert ${alertId}`);
    return row;
  } finally {
    await pool.end();
  }
}
