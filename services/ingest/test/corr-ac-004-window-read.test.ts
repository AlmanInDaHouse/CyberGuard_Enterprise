import { createClient } from "@clickhouse/client";
import { beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { parseRule } from "../src/detect/engine.js";
import { readCorrelationWindow } from "../src/detect/read-model.js";
import type { DetectCursor, NormalizedLogonEvent, SigmaRule } from "../src/detect/types.js";
import {
  type InsertLogonEventRow,
  insertCgesRows,
  insertLogonEvents,
  insertNetworkEvents,
  logonRow,
} from "./helpers/db.js";
import { detectConfig } from "./helpers/detect.js";
import { logonEvt, rawCategoryRule } from "./helpers/eval.js";

// SPEC-034 corr_ac_004 — the window read (§Data contracts §4). One query reads, for a rule's
// ends, the rows of its class and their groups inside the ends' ranges, at or before the
// batch's last row: rows after that row, of another org, class or agent, or outside the ranges
// are not read; a row stored `2001:DB8::5`, or with L3's `ALICE`, is read for an end's
// `2001:db8::5`, `alice`; a copy is read once, and an id two agents carry once for each; 10 001
// rows of a group return the 10 000 newest, logged as capped, and for L3, whose account is no
// key of the read, a source's accounts share that cap. Exercised on readCorrelationWindow, each
// test in an org of its own.

// Debt #3: the orgs this file writes carry a prefix of its own run.
const ID_PREFIX = globalThis.crypto.randomUUID().slice(0, 8);

const END_TIME = "2026-12-13 10:10:00.000000000";

/** L1's shape: ten failures from one source in five minutes. */
const BURST: SigmaRule = parseRule(
  rawCategoryRule(
    "authentication",
    { failed: { EventID: 4625, "IpAddress|exists": true }, condition: "failed" },
    {
      id: "rule.corr_ac_004_burst",
      correlation: {
        type: "event_count",
        "group-by": ["IpAddress"],
        timespan: "5m",
        condition: { gte: 10 },
      },
    },
  ),
);

/** L3's shape: wrong passwords for one account from one source, then its success. */
const SEQUENCE: SigmaRule = parseRule(
  rawCategoryRule(
    "authentication",
    {
      wrong_password: { EventID: 4625, SubStatus: "0xc000006a", "IpAddress|exists": true },
      success: { EventID: 4624, "IpAddress|exists": true },
      condition: "wrong_password or success",
    },
    {
      id: "rule.corr_ac_004_sequence",
      correlation: {
        type: "temporal_ordered",
        "group-by": ["IpAddress", "TargetUserName"],
        timespan: "10m",
        sequence: [{ block: "wrong_password", gte: 5 }, { block: "success" }],
      },
    },
  ),
);

let config: Config;

beforeAll(() => {
  config = inject("ingestConfig");
});

/** `END_TIME` less `seconds`, in the same form. */
function before(seconds: number, millis = 0): string {
  const ms = Date.parse("2026-12-13T10:10:00Z") - seconds * 1000 + millis;
  const iso = new Date(ms).toISOString();
  return `${iso.slice(0, 10)} ${iso.slice(11, 23)}000000`;
}

/** A failed logon (a wrong password) of `agent` in `org` from `srcIp` at `time`. */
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
    userUid: "S-1-5-21-7-8-9-1001",
    userName: "alice",
    statusId: 2,
    logonTypeId: 3,
    statusCode: "0xc000006d",
    statusDetail: "0xc000006a",
    srcIp,
    time,
    ...over,
  };
}

/** The end of a stored row, as the forward read normalizes it. */
function endOf(row: InsertLogonEventRow): NormalizedLogonEvent {
  return logonEvt({
    eventId: row.eventId,
    agentId: row.agentId,
    statusId: row.statusId,
    logonTypeId: row.logonTypeId,
    statusCode: row.statusCode ?? null,
    statusDetail: row.statusDetail ?? null,
    srcIp: row.srcIp ?? null,
    srcHostname: null,
    userUid: row.userUid,
    userName: row.userName,
    time: row.time,
  });
}

/** The org's last row in arrival order: the batch's last row once the test stores no more. */
async function lastRow(org: string): Promise<DetectCursor> {
  const ch = createClient({
    url: config.INGEST_CH_URL,
    username: config.INGEST_CH_USER,
    password: config.INGEST_CH_PASSWORD,
    database: config.INGEST_CH_DB,
  });
  try {
    const rs = await ch.query({
      query: `SELECT toString(arrived_at) AS at, toString(event_id) AS id FROM cges_events
              WHERE org_id = {org:String} ORDER BY arrived_at DESC, event_id DESC LIMIT 1`,
      query_params: { org },
      format: "JSONEachRow",
    });
    const [row] = await rs.json<{ at: string; id: string }>();
    if (row === undefined) throw new Error(`no row in ${org}`);
    return { arrivedAt: row.at, eventId: row.id };
  } finally {
    await ch.close();
  }
}

/** The (agent, event id) of each row read, sorted. */
const keysOf = (rows: readonly { agentId: string; eventId: string }[]) =>
  rows.map((r) => `${r.agentId}/${r.eventId}`).sort();

test("corr_ac_004: rows after the batch's last row, of another org, class or agent, or outside the ranges are not read", async () => {
  const org = `corr-ac-004-bounds-${ID_PREFIX}`;
  const otherOrg = `corr-ac-004-bounds-other-${ID_PREFIX}`;
  const agent = globalThis.crypto.randomUUID();
  const otherAgent = globalThis.crypto.randomUUID();
  const source = "203.0.113.7";
  const inWindow = failure(org, agent, source, before(60));
  const atEdge = failure(org, agent, source, before(300));
  const end = failure(org, agent, source, END_TIME);
  await insertLogonEvents(config, [
    inWindow,
    atEdge,
    failure(org, agent, source, before(301)),
    failure(otherOrg, agent, source, before(30)),
    failure(org, otherAgent, source, before(30)),
    failure(org, agent, "198.51.100.1", before(30)),
  ]);
  await insertNetworkEvents(config, [
    {
      agentId: agent,
      orgId: org,
      eventId: globalThis.crypto.randomUUID(),
      processPid: 4,
      srcIp: source,
      srcPort: 50_000,
      dstIp: "10.0.0.5",
      dstPort: 445,
      direction: "inbound",
      time: before(30),
    },
  ]);
  await insertLogonEvents(config, [end]);
  const last = await lastRow(org);
  // After the batch's last row: a later arrival, its time inside the window.
  await insertLogonEvents(config, [failure(org, agent, source, before(20))]);

  const { rows, capped } = await readCorrelationWindow(
    detectConfig(config, org),
    BURST,
    [endOf(end)],
    last,
  );
  expect(keysOf(rows)).toEqual(keysOf([inWindow, atEdge, end]));
  expect(capped).toBe(false);
});

test("corr_ac_004: a row stored 2001:DB8::5 for ALICE is read for an end's 2001:db8::5 and alice", async () => {
  const org = `corr-ac-004-forms-${ID_PREFIX}`;
  const agent = globalThis.crypto.randomUUID();
  const stored = failure(org, agent, "2001:DB8::5", before(60), { userName: "ALICE" });
  const elsewhere = failure(org, agent, "2001:db8::6", before(60));
  const end = failure(org, agent, "2001:db8::5", END_TIME, {
    statusId: 1,
    statusCode: "",
    statusDetail: "",
  });
  await insertLogonEvents(config, [stored, elsewhere]);
  await insertLogonEvents(config, [end]);

  const { rows } = await readCorrelationWindow(
    detectConfig(config, org),
    SEQUENCE,
    [endOf(end)],
    await lastRow(org),
  );
  const ids = rows.map((r) => r.eventId);
  expect(ids).toContain(stored.eventId);
  expect(ids).toContain(end.eventId);
  expect(ids).not.toContain(elsewhere.eventId);
  const read = rows.find((r) => r.eventId === stored.eventId) as NormalizedLogonEvent;
  expect(read.userName).toBe("ALICE");
  expect(read.srcIp).toBe("2001:DB8::5");
});

test("corr_ac_004: a copy is read once, and an id two agents carry once for each", async () => {
  const org = `corr-ac-004-copies-${ID_PREFIX}`;
  const agent = globalThis.crypto.randomUUID();
  const otherAgent = globalThis.crypto.randomUUID();
  const source = "198.51.100.40";
  const copied = failure(org, agent, source, before(40));
  // A resend: the same row again, a later arrival.
  await insertLogonEvents(config, [copied]);
  await insertLogonEvents(config, [copied]);
  // The same event id under another agent, which reuses it.
  const reused = { ...copied, agentId: otherAgent };
  await insertLogonEvents(config, [reused]);
  const end = failure(org, agent, source, END_TIME);
  const otherEnd = failure(org, otherAgent, source, END_TIME);
  await insertLogonEvents(config, [end, otherEnd]);

  const { rows } = await readCorrelationWindow(
    detectConfig(config, org),
    BURST,
    [endOf(end), endOf(otherEnd)],
    await lastRow(org),
  );
  expect(keysOf(rows)).toEqual(keysOf([copied, reused, end, otherEnd]));
});

test("corr_ac_004: 10 001 rows of a group return the 10 000 newest, logged as capped", async () => {
  const org = `corr-ac-004-cap-${ID_PREFIX}`;
  const agent = globalThis.crypto.randomUUID();
  const source = "203.0.113.9";
  // The group's rows, 5 ms apart, the newest the end, all inside its five minutes.
  const group = Array.from({ length: 10_001 }, (_, i) =>
    failure(org, agent, source, before(100, i * 5)),
  );
  const end = group[10_000] as InsertLogonEventRow;
  await insertCgesRows(config, group.map(logonRow));

  const logged: Array<[string, Record<string, unknown>]> = [];
  const { rows, capped } = await readCorrelationWindow(
    { ...detectConfig(config, org), log: (event, fields) => logged.push([event, fields]) },
    BURST,
    [endOf(end)],
    await lastRow(org),
  );
  expect(rows).toHaveLength(10_000);
  expect(keysOf(rows)).toEqual(keysOf(group.slice(1)));
  expect(capped).toBe(true);
  expect(logged).toEqual([
    ["detect_correlation_capped", { orgId: org, ruleId: "rule.corr_ac_004_burst" }],
  ]);
});

test("corr_ac_004: L3's cap is per agent and address, its accounts sharing the 10 000 newest", async () => {
  const org = `corr-ac-004-cap-names-${ID_PREFIX}`;
  const agent = globalThis.crypto.randomUUID();
  const source = "203.0.113.10";
  // Two accounts' wrong passwords from one source, alternating, 5 ms apart, and alice's
  // success the newest: a string group-by column is no key of the read (§Data contracts §4),
  // so its accounts share one cap, which correlate's exact groups then split.
  const failures = Array.from({ length: 10_000 }, (_, i) =>
    failure(org, agent, source, before(100, i * 5), { userName: i % 2 === 0 ? "alice" : "bob" }),
  );
  const end = failure(org, agent, source, before(100, 10_000 * 5), {
    statusId: 1,
    statusCode: "",
    statusDetail: "",
  });
  const group = [...failures, end];
  await insertCgesRows(config, group.map(logonRow));

  const logged: Array<[string, Record<string, unknown>]> = [];
  const { rows, capped } = await readCorrelationWindow(
    { ...detectConfig(config, org), log: (event, fields) => logged.push([event, fields]) },
    SEQUENCE,
    [endOf(end)],
    await lastRow(org),
  );
  expect(rows).toHaveLength(10_000);
  expect(keysOf(rows)).toEqual(keysOf(group.slice(1)));
  expect(capped).toBe(true);
  expect(logged).toEqual([
    ["detect_correlation_capped", { orgId: org, ruleId: "rule.corr_ac_004_sequence" }],
  ]);
});
