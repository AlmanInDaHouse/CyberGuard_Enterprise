import { randomUUID } from "node:crypto";
import { createClient } from "@clickhouse/client";
import { beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { runDetectionCycle } from "../src/detect/index.js";
import { readNewEvents, getCursor as storedCursor } from "../src/detect/read-model.js";
import { enrollTestAgent, getCursor, insertCgesRows, logonRow, networkRow } from "./helpers/db.js";
import { detectConfig } from "./helpers/detect.js";

// SPEC-030 v1det_ac_001 — three classes, one cursor (§Data contracts §1). The
// forward read takes the rows of classes 1007, 4001 and 3002 of an org together, in
// (arrived_at, event_id) order, with SPEC-018's one cursor and settle margin, and no
// row of another class. The order within one INSERT is ClickHouse's, which the test
// reads back rather than assuming (the rows of one INSERT share one arrived_at).

const NOTEPAD = "C:\\Windows\\System32\\notepad.exe";
const TIME = "2026-12-01 10:00:00.000000000";
const READ_CLASSES = [1007, 4001, 3002];

let config: Config;

beforeAll(() => {
  config = inject("ingestConfig");
});

function chClient() {
  return createClient({
    url: config.INGEST_CH_URL,
    username: config.INGEST_CH_USER,
    password: config.INGEST_CH_PASSWORD,
    database: config.INGEST_CH_DB,
  });
}

/** Every row of `orgId`, any class, in the order ClickHouse gives (arrived_at, event_id). */
async function storedOrder(
  orgId: string,
): Promise<Array<{ event_id: string; class_uid: number; arrived_at: string }>> {
  const ch = chClient();
  try {
    const rs = await ch.query({
      query: `
        SELECT event_id, class_uid, arrived_at
        FROM cges_events
        WHERE org_id = {org:String}
        ORDER BY arrived_at ASC, event_id ASC
      `,
      query_params: { org: orgId },
      format: "JSONEachRow",
    });
    return await rs.json();
  } finally {
    await ch.close();
  }
}

/** ClickHouse's now64(3) less `ms`, as a DateTime64(3) literal in UTC. */
async function chNowMinus(ms: number): Promise<string> {
  const ch = chClient();
  try {
    const rs = await ch.query({
      query: "SELECT toString(subtractMilliseconds(now64(3, 'UTC'), {ms:UInt32})) AS t",
      query_params: { ms },
      format: "JSONEachRow",
    });
    const t = (await rs.json<{ t: string }>())[0]?.t;
    if (t === undefined) throw new Error("ClickHouse returned no now64(3)");
    return t;
  } finally {
    await ch.close();
  }
}

/** A benign Process Activity Launch of class 1007, or a row of `classUid` in its columns. */
function processRow(
  agentId: string,
  orgId: string,
  eventId: string,
  classUid = 1007,
): Record<string, unknown> {
  return {
    agent_id: agentId,
    org_id: orgId,
    event_id: eventId,
    class_uid: classUid,
    activity_id: 1,
    process_pid: 5000,
    process_uid: "",
    process_name: "notepad.exe",
    process_parent_pid: null,
    image_file_name: NOTEPAD,
    time: TIME,
  };
}

function connection(agentId: string, orgId: string, eventId: string): Record<string, unknown> {
  return networkRow({
    agentId,
    orgId,
    eventId,
    processPid: 5000,
    srcIp: "192.0.2.10",
    srcPort: 49152,
    dstIp: "198.51.100.7",
    dstPort: 443,
    direction: "outbound",
    time: TIME,
  });
}

function logon(agentId: string, orgId: string, eventId: string): Record<string, unknown> {
  return logonRow({
    agentId,
    orgId,
    eventId,
    userUid: "S-1-5-21-1111111111-2222222222-3333333333-1001",
    userName: "alice",
    statusId: 1,
    logonTypeId: 2,
    time: TIME,
  });
}

test("v1det_ac_001: one cycle reads the three classes in arrival order, not a 1001 row, and ends its cursor on the batch's last row", async () => {
  const org = "v1det-ac-001";
  const agent = randomUUID();
  await enrollTestAgent(config, agent, org);
  const id = () => randomUUID();
  const inserts = [
    [processRow(agent, org, id()), connection(agent, org, id()), logon(agent, org, id())],
    [logon(agent, org, id()), processRow(agent, org, id()), connection(agent, org, id())],
    [connection(agent, org, id()), connection(agent, org, id())],
  ];
  for (const rows of inserts) await insertCgesRows(config, rows);
  // A row of class 1001 (File System Activity), written directly, arrives last.
  const fileRowId = id();
  await insertCgesRows(config, [processRow(agent, org, fileRowId, 1001)]);

  const stored = await storedOrder(org);
  expect(stored).toHaveLength(9);
  expect(stored.at(-1)?.event_id).toBe(fileRowId);
  const expected = stored.filter((r) => READ_CLASSES.includes(r.class_uid));

  // The read: the eight rows of the three classes, in (arrived_at, event_id) order.
  const cfg = detectConfig(config, org);
  const batch = await readNewEvents(cfg, await storedCursor(cfg), 1000);
  expect(batch.events.map((e) => e.eventId)).toEqual(expected.map((r) => r.event_id));
  expect(batch.events.map((e) => e.classUid)).toEqual(expected.map((r) => r.class_uid));
  expect(batch.events.map((e) => e.eventId)).not.toContain(fileRowId);
  // Each insert's rows come after the earlier insert's.
  const position = (eventId: unknown) => batch.events.findIndex((e) => e.eventId === eventId);
  const lastOf = (rows: Array<Record<string, unknown>>) =>
    Math.max(...rows.map((r) => position(r.event_id)));
  const firstOf = (rows: Array<Record<string, unknown>>) =>
    Math.min(...rows.map((r) => position(r.event_id)));
  expect(lastOf(inserts[0] ?? [])).toBeLessThan(firstOf(inserts[1] ?? []));
  expect(lastOf(inserts[1] ?? [])).toBeLessThan(firstOf(inserts[2] ?? []));

  // The cycle: eventsEvaluated counts them, and the cursor ends on the last, of class 4001.
  const result = await runDetectionCycle(cfg);
  expect(result.eventsEvaluated).toBe(8);
  const last = expected.at(-1);
  expect(last?.class_uid).toBe(4001);
  const cursor = await getCursor(config, org);
  expect(cursor?.eventId).toBe(last?.event_id);
  expect(cursor?.arrivedAt).toBe(last?.arrived_at);
  expect(result.processedThrough).toEqual(cursor);

  // The 1001 row is never read: the next cycle reads nothing.
  const again = await runDetectionCycle(cfg);
  expect(again.eventsEvaluated).toBe(0);
});

test("v1det_ac_001: in an org whose rows are all of class 3002, a cycle advances the cursor to its last row", async () => {
  const org = "v1det-ac-001-logons";
  const agent = randomUUID();
  await enrollTestAgent(config, agent, org);
  await insertCgesRows(config, [logon(agent, org, randomUUID()), logon(agent, org, randomUUID())]);
  await insertCgesRows(config, [logon(agent, org, randomUUID())]);
  const stored = await storedOrder(org);
  expect(stored.map((r) => r.class_uid)).toEqual([3002, 3002, 3002]);

  const result = await runDetectionCycle(detectConfig(config, org));
  expect(result.eventsEvaluated).toBe(3);
  const last = stored.at(-1);
  expect(await getCursor(config, org)).toEqual({
    arrivedAt: last?.arrived_at,
    eventId: last?.event_id,
  });
});

test("v1det_ac_001: a row of class 4001 younger than the settle margin is not read until a cycle whose margin it has passed", async () => {
  const org = "v1det-ac-001-settle";
  const agent = randomUUID();
  await enrollTestAgent(config, agent, org);
  const eventId = randomUUID();
  const arrivedAt = await chNowMinus(30 * 60_000);
  await insertCgesRows(config, [{ ...connection(agent, org, eventId), arrived_at: arrivedAt }]);
  const withMargin = (settleMarginMs: number) => ({ ...detectConfig(config, org), settleMarginMs });

  // A one-hour margin: the 30 min-old row is not read, and the cursor does not move.
  const early = await runDetectionCycle(withMargin(3_600_000));
  expect(early.eventsEvaluated).toBe(0);
  expect(await getCursor(config, org)).toBeNull();

  // A one-minute margin: it has passed, and the row is read.
  const late = await runDetectionCycle(withMargin(60_000));
  expect(late.eventsEvaluated).toBe(1);
  const cursor = await getCursor(config, org);
  expect(cursor?.eventId).toBe(eventId);
  expect(cursor?.arrivedAt).toBe(arrivedAt);
});
