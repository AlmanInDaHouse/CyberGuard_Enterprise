import pg from "pg";
import { beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { runDetectionCycle } from "../src/detect/index.js";
import {
  type InsertLogonEventRow,
  enrollTestAgent,
  getAlerts,
  getIncidents,
  insertCgesEvents,
  insertLogonEvents,
  insertNetworkEvents,
} from "./helpers/db.js";
import { detectConfig } from "./helpers/detect.js";
import { spyNotify } from "./helpers/notify.js";

// SPEC-034 corr_ac_005 — the alert of a correlation (§Data contracts §5), each cycle over the
// whole of rules/windows/. Its dedup_key is `<agent>::<rule>::corr/<class>::<bucket>`, one per
// agent, rule and 5-minute bucket, by the batch's first firing end in arrival order: an L1
// burst writes one alert, its end's event_time, its end first among at most 20 cited events;
// one failure writes none; two sources in a bucket one; the next bucket another. A class 4001
// rule that reads Image keys on the actor's process name. L2's and L3's alerts, their
// incidents and emails hold no name, domain, SID or address outside match_fields.

// Debt #3: the orgs this file writes carry a prefix of its own run.
const ID_PREFIX = globalThis.crypto.randomUUID().slice(0, 8);

const L1 = "rule.failed_logon_burst_from_source";
const L2 = "rule.password_spray_from_source";
const L3 = "rule.logon_success_after_failures";
const N1 = "rule.lolbin_or_script_host_outbound_public";
const DAY = "2026-12-14";

let config: Config;

beforeAll(() => {
  config = inject("ingestConfig");
});

/** The 5-minute dedup bucket of a `time` literal (ADR-0012 §8). */
function bucket(time: string): number {
  return Math.floor(Date.parse(`${time.slice(0, 10)}T${time.slice(11, 19)}Z`) / 1000 / 300);
}

/** `hh:mm:ss` of DAY plus `seconds`, as a DateTime64(9) literal. */
function at(hhmmss: string, seconds = 0): string {
  const iso = new Date(Date.parse(`${DAY}T${hhmmss}Z`) + seconds * 1000).toISOString();
  return `${iso.slice(0, 10)} ${iso.slice(11, 19)}.000000000`;
}

/** A wrong password of `agent` in `org` from `srcIp` at `time`, as its own POST. */
function failure(
  org: string,
  agent: string,
  srcIp: string,
  time: string,
  over: Partial<InsertLogonEventRow> = {},
): InsertLogonEventRow {
  return {
    agentId: agent,
    orgId: org,
    eventId: globalThis.crypto.randomUUID(),
    userUid: "S-1-5-21-3141592653-5897932384-6264338327-1001",
    userName: "alice.corr005",
    userDomain: "CORR005",
    statusId: 2,
    logonTypeId: 3,
    statusCode: "0xc000006d",
    statusDetail: "0xc000006a",
    srcIp,
    srcHostname: "CORR005-WS",
    authProtocol: "NTLM",
    time,
    ...over,
  };
}

/** Store each row in a POST of its own, in order: one arrival each. */
async function storeInOrder(rows: InsertLogonEventRow[]): Promise<void> {
  for (const row of rows) await insertLogonEvents(config, [row]);
}

/** A fresh org with one enrolled agent. */
async function fresh(name: string): Promise<{ org: string; agent: string }> {
  const org = `corr-ac-005-${name}-${ID_PREFIX}`;
  const agent = globalThis.crypto.randomUUID();
  await enrollTestAgent(config, agent, org);
  return { org, agent };
}

async function alertsOf(agent: string, ruleId: string) {
  return (await getAlerts(config, { agentId: agent })).filter((a) => a.rule_id === ruleId);
}

test("corr_ac_005: an L1 burst writes one alert keyed corr/3002, its end's event_time, its end first", async () => {
  const { org, agent } = await fresh("burst");
  const burst = Array.from({ length: 25 }, (_, i) =>
    failure(org, agent, "203.0.113.7", at("10:00:00", 10 * i)),
  );
  await storeInOrder(burst);

  await runDetectionCycle(detectConfig(config, org));

  const alerts = await alertsOf(agent, L1);
  expect(alerts).toHaveLength(1);
  const tenth = burst[9] as InsertLogonEventRow;
  expect(alerts[0]?.dedup_key).toBe(`${agent}::${L1}::corr/3002::${bucket(tenth.time)}`);
  expect(alerts[0]?.event_time.toISOString()).toBe(`${DAY}T10:01:30.000Z`);
  // The first firing end, the tenth, and the nine before it.
  expect(alerts[0]?.source_events).toEqual(
    burst
      .slice(0, 10)
      .reverse()
      .map((r) => r.eventId),
  );
  expect(alerts[0]?.final_score).toBe(0.55);
});

test("corr_ac_005: an end whose window holds 25 failures cites itself first among 20", async () => {
  const { org, agent } = await fresh("cited");
  // The end arrives first; 24 failures of its window arrive after it (a clock stepping back).
  const end = failure(org, agent, "203.0.113.8", at("11:04:00"));
  const others = Array.from({ length: 24 }, (_, i) =>
    failure(org, agent, "203.0.113.8", at("11:00:00", 10 * i)),
  );
  await storeInOrder([end, ...others]);

  await runDetectionCycle(detectConfig(config, org));

  const alerts = await alertsOf(agent, L1);
  expect(alerts).toHaveLength(1);
  expect(alerts[0]?.source_events).toHaveLength(20);
  expect(alerts[0]?.source_events[0]).toBe(end.eventId);
  expect(alerts[0]?.source_events.slice(1)).toEqual(
    others
      .slice(5)
      .reverse()
      .map((r) => r.eventId),
  );
  expect(alerts[0]?.event_time.toISOString()).toBe(`${DAY}T11:04:00.000Z`);
});

test("corr_ac_005: one failure alone writes no alert", async () => {
  const { org, agent } = await fresh("alone");
  await storeInOrder([failure(org, agent, "203.0.113.9", at("12:00:00"))]);
  await runDetectionCycle(detectConfig(config, org));
  expect(await getAlerts(config, { agentId: agent })).toEqual([]);
});

test("corr_ac_005: two sources in a bucket are one alert; the next bucket another", async () => {
  const { org, agent } = await fresh("sources");
  const first = Array.from({ length: 10 }, (_, i) =>
    failure(org, agent, "203.0.113.10", at("13:00:00", 5 * i)),
  );
  const second = Array.from({ length: 10 }, (_, i) =>
    failure(org, agent, "198.51.100.10", at("13:01:00", 5 * i)),
  );
  await storeInOrder([...first, ...second]);
  await runDetectionCycle(detectConfig(config, org));
  const inBucket = await alertsOf(agent, L1);
  expect(inBucket.map((a) => a.dedup_key)).toEqual([
    `${agent}::${L1}::corr/3002::${bucket(at("13:00:00"))}`,
  ]);
  expect(inBucket[0]?.source_events[0]).toBe(first[9]?.eventId);

  // A lasting burst, one failure every 20 s across a bucket's edge: one alert per bucket.
  const { org: lastingOrg, agent: lastingAgent } = await fresh("lasting");
  const lasting = Array.from({ length: 20 }, (_, i) =>
    failure(lastingOrg, lastingAgent, "203.0.113.11", at("14:01:00", 20 * i)),
  );
  await storeInOrder(lasting);
  await runDetectionCycle(detectConfig(config, lastingOrg));
  const keys = (await alertsOf(lastingAgent, L1)).map((a) => a.dedup_key).sort();
  expect(keys).toEqual(
    [
      `${lastingAgent}::${L1}::corr/3002::${bucket(at("14:04:00"))}`,
      `${lastingAgent}::${L1}::corr/3002::${bucket(at("14:05:00"))}`,
    ].sort(),
  );
});

test("corr_ac_005: an N1 alert's subject ends with the actor's process name", async () => {
  const { org, agent } = await fresh("n1");
  const uid = `${agent}:7300:corr005`;
  await insertCgesEvents(config, [
    {
      agentId: agent,
      orgId: org,
      eventId: globalThis.crypto.randomUUID(),
      activityId: 1,
      processPid: 7300,
      processUid: uid,
      processName: "certutil.exe",
      imageFileName: "C:\\Windows\\System32\\certutil.exe",
      time: at("15:00:00"),
    },
  ]);
  const time = at("15:00:05");
  await insertNetworkEvents(config, [
    {
      agentId: agent,
      orgId: org,
      eventId: globalThis.crypto.randomUUID(),
      processPid: 7300,
      processUid: uid,
      srcIp: "10.0.0.20",
      srcPort: 50_321,
      dstIp: "203.0.113.80",
      dstPort: 443,
      direction: "outbound",
      time,
    },
  ]);
  await runDetectionCycle(detectConfig(config, org));
  const alerts = await alertsOf(agent, N1);
  expect(alerts.map((a) => a.dedup_key)).toEqual([
    `${agent}::${N1}::net/outbound/443/certutil.exe::${bucket(time)}`,
  ]);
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

test("corr_ac_005: L2 and L3 alerts, their incidents and emails hold no name, domain, SID or address outside match_fields", async () => {
  // L2: wrong passwords for five accounts from one source in twenty minutes.
  const spray = await fresh("l2");
  const sprayAccounts = ["dave.corr005", "erin.corr005", "frank.corr005", "grace.corr005"];
  const sprayRows = ["alice.corr005", ...sprayAccounts].map((userName, i) =>
    failure(spray.org, spray.agent, "198.51.100.40", at("16:00:00", 240 * i), {
      userName,
      userUid: `S-1-5-21-3141592653-5897932384-6264338327-${2001 + i}`,
    }),
  );
  await storeInOrder(sprayRows);
  // L3: five wrong passwords for one account from one source, then its success.
  const guess = await fresh("l3");
  const guessRows = [
    ...Array.from({ length: 5 }, (_, i) =>
      failure(guess.org, guess.agent, "10.20.0.15", at("17:00:00", 60 * i)),
    ),
    failure(guess.org, guess.agent, "10.20.0.15", at("17:07:00"), {
      statusId: 1,
      statusCode: "",
      statusDetail: "",
    }),
  ];
  await storeInOrder(guessRows);

  const people = [
    ...sprayRows.flatMap((r) => [r.userName, r.userUid]),
    "alice.corr005",
    "S-1-5-21-3141592653-5897932384-6264338327-1001",
    "CORR005",
    "CORR005-WS",
    "198.51.100.40",
    "10.20.0.15",
  ];
  for (const [{ org, agent }, ruleId] of [
    [spray, L2],
    [guess, L3],
  ] as const) {
    const { notify, sent } = spyNotify();
    await runDetectionCycle(detectConfig(config, org), notify);
    const alerts = await getAlerts(config, { agentId: agent });
    expect(alerts.map((a) => a.rule_id)).toEqual([ruleId]);
    const alert = alerts[0];
    expect(alert?.dedup_key).toBe(
      `${agent}::${ruleId}::corr/3002::${bucket(alert?.event_time.toISOString().replace("T", " ") ?? "")}`,
    );
    const incidents = await getIncidents(config, { agentId: agent });
    expect(incidents).toHaveLength(1);
    expect(sent).toHaveLength(1);
    const row = await alertRow(alert?.alert_id ?? "");
    const { match_fields: _matchFields, ...outside } = row;
    const surfaces: Array<[string, string]> = [
      ["the alert's title", String(row.title)],
      ["the alert's dedup_key", alert?.dedup_key ?? ""],
      ["the incident's grouping_key", incidents[0]?.grouping_key ?? ""],
      ["the incident's title", incidents[0]?.title ?? ""],
      ["the email's subject", sent[0]?.subject ?? ""],
      ["the email's text", sent[0]?.text ?? ""],
      ["the alert's row outside match_fields", JSON.stringify(outside)],
    ];
    for (const [surface, text] of surfaces) {
      expect(text.length, surface).toBeGreaterThan(0);
      for (const value of people) {
        expect(text.toLowerCase(), `${ruleId}: ${surface} holds ${value}`).not.toContain(
          value.toLowerCase(),
        );
      }
    }
  }
});
