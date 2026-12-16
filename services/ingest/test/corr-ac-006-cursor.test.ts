import { beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { runDetectionCycle } from "../src/detect/index.js";
import {
  type InsertLogonEventRow,
  clickHousePresent,
  enrollTestAgent,
  getAlerts,
  getCursor,
  getIncidents,
  insertCgesRows,
  insertLogonEvents,
  logonRow,
} from "./helpers/db.js";
import { detectConfig, spiedStores } from "./helpers/detect.js";
import { spyNotify } from "./helpers/notify.js";

// SPEC-034 corr_ac_006 — the cursor (§Data contracts §3, §Operational §1). A window holds only
// rows the cursor passes with the batch, past the settle margin: nine failures in one cycle and
// the tenth in the next fire in the next; a row inside the settle margin is in no window. The
// window reads run before any alert of the cycle is written: a failed read writes nothing, the
// cursor stays, and the re-run writes one alert, incident and notification.

// Debt #3: the orgs this file writes carry a prefix of its own run.
const ID_PREFIX = globalThis.crypto.randomUUID().slice(0, 8);

const L1 = "rule.failed_logon_burst_from_source";
const L7 = "rule.new_credentials_logon";

let config: Config;

beforeAll(() => {
  config = inject("ingestConfig");
});

/** `hh:mm:ss` of 2026-12-15 plus `seconds`, as a DateTime64(9) literal. */
function at(hhmmss: string, seconds = 0): string {
  const iso = new Date(Date.parse(`2026-12-15T${hhmmss}Z`) + seconds * 1000).toISOString();
  return `${iso.slice(0, 10)} ${iso.slice(11, 19)}.000000000`;
}

/** A wrong password of `agent` in `org` from 203.0.113.7 at `time`. */
function failure(org: string, agent: string, time: string): InsertLogonEventRow {
  return {
    agentId: agent,
    orgId: org,
    eventId: globalThis.crypto.randomUUID(),
    userUid: "S-1-5-21-2718281828-4590452353-6028747135-1001",
    userName: "alice",
    statusId: 2,
    logonTypeId: 3,
    statusCode: "0xc000006d",
    statusDetail: "0xc000006a",
    srcIp: "203.0.113.7",
    time,
  };
}

async function storeInOrder(rows: InsertLogonEventRow[]): Promise<void> {
  for (const row of rows) await insertLogonEvents(config, [row]);
}

async function fresh(name: string): Promise<{ org: string; agent: string }> {
  const org = `corr-ac-006-${name}-${ID_PREFIX}`;
  const agent = globalThis.crypto.randomUUID();
  await enrollTestAgent(config, agent, org);
  return { org, agent };
}

/** A DateTime64(3) literal `ms` after `present`, itself one. */
function shifted(present: string, ms: number): string {
  const t = Date.parse(`${present.slice(0, 10)}T${present.slice(11, 23)}Z`) + ms;
  return new Date(t).toISOString().replace("T", " ").replace("Z", "");
}

test("corr_ac_006: nine failures in one cycle and the tenth in the next fire in the next", async () => {
  const { org, agent } = await fresh("split");
  const nine = Array.from({ length: 9 }, (_, i) => failure(org, agent, at("10:00:00", 10 * i)));
  await storeInOrder(nine);
  const first = await runDetectionCycle(detectConfig(config, org));
  expect(first.eventsEvaluated).toBe(9);
  expect(await getAlerts(config, { agentId: agent })).toEqual([]);

  const tenth = failure(org, agent, at("10:01:30"));
  await storeInOrder([tenth]);
  const second = await runDetectionCycle(detectConfig(config, org));
  expect(second.eventsEvaluated).toBe(1);
  const alerts = await getAlerts(config, { agentId: agent });
  expect(alerts.map((a) => a.rule_id)).toEqual([L1]);
  expect(alerts[0]?.source_events).toEqual([tenth, ...nine.reverse()].map((r) => r.eventId));
});

test("corr_ac_006: a row inside the settle margin is in no window", async () => {
  const { org, agent } = await fresh("margin");
  const present = await clickHousePresent(config);
  // Eight failures and the batch's last row, all past a 20 s margin; a ninth failure in the
  // window of that last row, arrived inside the margin.
  const past = Array.from({ length: 8 }, (_, i) => failure(org, agent, at("11:00:00", 10 * i)));
  const last = failure(org, agent, at("11:01:30"));
  const inMargin = failure(org, agent, at("11:01:20"));
  await insertCgesRows(config, [
    ...[...past, last].map((r, i) => ({
      ...logonRow(r),
      arrived_at: shifted(present, -60_000 + i),
    })),
    { ...logonRow(inMargin), arrived_at: shifted(present, 0) },
  ]);
  // A tenth failure, inside the margin too: with it and the ninth, the window would hold ten.
  const tenth = failure(org, agent, at("11:01:25"));
  await insertCgesRows(config, [{ ...logonRow(tenth), arrived_at: shifted(present, 1) }]);

  const result = await runDetectionCycle({ ...detectConfig(config, org), settleMarginMs: 20_000 });
  expect(result.eventsEvaluated).toBe(9);
  expect(result.processedThrough?.eventId).toBe(last.eventId);
  expect(await getAlerts(config, { agentId: agent })).toEqual([]);
});

test("corr_ac_006: a failed window read writes nothing and leaves the cursor; the re-run writes one alert, incident and notification", async () => {
  const { org, agent } = await fresh("failed");
  await storeInOrder(
    Array.from({ length: 10 }, (_, i) => failure(org, agent, at("12:00:00", 10 * i))),
  );
  const spied = spiedStores(config);
  const failed = spyNotify();
  try {
    spied.failNext((q) => q.includes("LIMIT 10000 BY"));
    await expect(
      runDetectionCycle({ ...detectConfig(config, org), stores: spied.stores }, failed.notify),
    ).rejects.toThrow(/injected ClickHouse failure/);
  } finally {
    await spied.close();
  }
  expect(await getAlerts(config, { agentId: agent })).toEqual([]);
  expect(await getIncidents(config, { agentId: agent })).toEqual([]);
  expect(failed.sent).toEqual([]);
  expect(await getCursor(config, org)).toBeNull();

  const { notify, sent } = spyNotify();
  const rerun = await runDetectionCycle(detectConfig(config, org), notify);
  expect(rerun.eventsEvaluated).toBe(10);
  expect((await getAlerts(config, { agentId: agent })).map((a) => a.rule_id)).toEqual([L1]);
  expect(await getIncidents(config, { agentId: agent })).toHaveLength(1);
  expect(sent).toHaveLength(1);
});

test("corr_ac_006: the window reads run before any alert of the cycle: a single-event match earlier in the batch is not written when one fails", async () => {
  const { org, agent } = await fresh("before");
  // An L7 logon first in the batch, then the burst.
  await storeInOrder([
    {
      agentId: agent,
      orgId: org,
      eventId: globalThis.crypto.randomUUID(),
      userUid: "S-1-5-21-2718281828-4590452353-6028747135-1002",
      userName: "svc",
      statusId: 1,
      logonTypeId: 9,
      time: at("13:00:00"),
    },
    ...Array.from({ length: 10 }, (_, i) => failure(org, agent, at("13:00:01", 10 * i))),
  ]);
  const spied = spiedStores(config);
  try {
    spied.failNext((q) => q.includes("LIMIT 10000 BY"));
    await expect(
      runDetectionCycle({ ...detectConfig(config, org), stores: spied.stores }),
    ).rejects.toThrow(/injected ClickHouse failure/);
  } finally {
    await spied.close();
  }
  expect(await getAlerts(config, { agentId: agent })).toEqual([]);
  expect(await getCursor(config, org)).toBeNull();

  await runDetectionCycle(detectConfig(config, org));
  expect((await getAlerts(config, { agentId: agent })).map((a) => a.rule_id).sort()).toEqual(
    [L1, L7].sort(),
  );
});
