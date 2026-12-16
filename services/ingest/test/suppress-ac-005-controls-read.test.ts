import { type ClickHouseClient, createClient } from "@clickhouse/client";
import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { runDetectionCycle } from "../src/detect/index.js";
import { alertControls, ensureCatalogRules, insertSuppression } from "./helpers/controls.js";
import { enrollTestAgent, getCursor, insertCgesEvents } from "./helpers/db.js";
import { detectConfig } from "./helpers/detect.js";
import { CMD, POWERSHELL, WINWORD } from "./helpers/soar.js";

// suppress_ac_005 — SPEC-031 §Operational §2 step 1 and *Failures*: once per cycle, before the
// events are read, two statements read the org's controls, on the service's pool when the cycle
// has one. A failure of that read throws out of the cycle before any event is evaluated, the
// cursor where it was. A read that returns 1000 suppressions applies them, the earliest 1000 by
// `(created_at, suppression_id)`, and the cycle logs `detect_suppressions_capped`.

const ID_PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const RULE = "rule.office_spawns_script_host";

let config: Config;
let pool: pg.Pool;
let ch: ClickHouseClient;
let eventSeq = 0;

beforeAll(async () => {
  config = inject("ingestConfig");
  pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
  ch = createClient({
    url: config.INGEST_CH_URL,
    username: config.INGEST_CH_USER,
    password: config.INGEST_CH_PASSWORD,
    database: config.INGEST_CH_DB,
  });
  await ensureCatalogRules(config, [{ ruleId: RULE }]);
});
afterAll(async () => {
  await pool?.end();
  await ch?.close();
});

/** Whether a statement reads one of the controls' tables. */
const onControls = (text: string) => /\b(rule_states|alert_suppressions)\b/.test(text);

/**
 * The pool as a cycle's stores carry it, each statement's text recorded; a statement on the
 * controls fails when `failControls` is set.
 */
function recordingPool(failControls = false): { pool: pg.Pool; texts: string[] } {
  const texts: string[] = [];
  const proxy = new Proxy(pool, {
    get(target, prop, receiver) {
      if (prop !== "query") return Reflect.get(target, prop, receiver);
      return (text: unknown, ...rest: unknown[]) => {
        const sql = typeof text === "string" ? text : String((text as { text?: unknown }).text);
        texts.push(sql);
        if (failControls && onControls(sql)) {
          return Promise.reject(new Error("the controls' read failed (test)"));
        }
        return (target.query as (...a: unknown[]) => unknown).call(target, text, ...rest);
      };
    },
  });
  return { pool: proxy, texts };
}

async function officeSpawn(orgId: string, agentId: string): Promise<void> {
  eventSeq += 2;
  const pid = 9500 + eventSeq;
  await insertCgesEvents(config, [
    {
      agentId,
      orgId,
      eventId: `${ID_PREFIX}-0350-4000-89ab-${String(eventSeq).padStart(12, "0")}`,
      activityId: 1,
      processPid: pid,
      processName: "winword.exe",
      imageFileName: WINWORD,
      time: "2026-12-15 13:00:00.000000000",
    },
    {
      agentId,
      orgId,
      eventId: `${ID_PREFIX}-0350-4000-89ab-${String(eventSeq + 1).padStart(12, "0")}`,
      activityId: 1,
      processPid: pid + 1,
      processName: "cmd.exe",
      imageFileName: CMD,
      processParentPid: pid,
      time: "2026-12-15 13:00:01.000000000",
    },
  ]);
}

test("suppress_ac_005: a cycle runs exactly two statements on the controls, on the service's pool", async () => {
  const org = `suppress-ac-005-a-${ID_PREFIX}`;
  const agent = globalThis.crypto.randomUUID();
  await enrollTestAgent(config, agent, org);
  await insertSuppression(config, { orgId: org, ruleId: RULE, image: POWERSHELL });
  await officeSpawn(org, agent);

  const recording = recordingPool();
  const result = await runDetectionCycle({
    ...detectConfig(config, org),
    stores: { pool: recording.pool, ch },
  });
  expect(result.alertsWritten).toBe(1);
  expect(recording.texts.filter(onControls)).toHaveLength(2);
  // Both before the first statement of the cursor's.
  const firstCursor = recording.texts.findIndex((t) => t.includes("detect_watermark"));
  const controls = recording.texts.flatMap((t, i) => (onControls(t) ? [i] : []));
  expect(Math.max(...controls)).toBeLessThan(firstCursor);
});

test("suppress_ac_005: a failed read of the controls throws before any event is evaluated, and the cursor stays", async () => {
  const org = `suppress-ac-005-b-${ID_PREFIX}`;
  const agent = globalThis.crypto.randomUUID();
  await enrollTestAgent(config, agent, org);
  await officeSpawn(org, agent);

  const recording = recordingPool(true);
  await expect(
    runDetectionCycle({ ...detectConfig(config, org), stores: { pool: recording.pool, ch } }),
  ).rejects.toThrow("the controls' read failed (test)");
  expect(await getCursor(config, org)).toBeNull();
  expect(await alertControls(config, org)).toEqual([]);

  // The next cycle, its read sound, reads the same events.
  const result = await runDetectionCycle(detectConfig(config, org));
  expect(result.eventsEvaluated).toBe(2);
  expect(result.alertsWritten).toBe(1);
});

test("suppress_ac_005: with 1001 active suppressions the cycle applies the earliest 1000 and logs detect_suppressions_capped", async () => {
  const org = `suppress-ac-005-c-${ID_PREFIX}`;
  const first = globalThis.crypto.randomUUID();
  const last = globalThis.crypto.randomUUID();
  await enrollTestAgent(config, first, org);
  await enrollTestAgent(config, last, org);
  // One insert: one creation time, so the order is the ids'. The earliest names `first`, the
  // 1001st names `last`, the 999 between them agents of no event.
  const id = (n: number) => `${ID_PREFIX}-0000-4000-8000-${String(n).padStart(12, "0")}`;
  await pool.query(
    `INSERT INTO alert_suppressions
       (suppression_id, org_id, rule_id, agent_id, reason, created_by, expires_at)
     SELECT ($5 || '-0000-4000-8000-' || lpad(n::text, 12, '0'))::uuid, $1, $2,
            CASE n WHEN 0 THEN $3::uuid WHEN 1000 THEN $4::uuid ELSE gen_random_uuid() END,
            'one of many', gen_random_uuid(), now() + interval '30 days'
       FROM generate_series(0, 1000) AS n`,
    [org, RULE, first, last, ID_PREFIX],
  );
  await officeSpawn(org, first);
  await officeSpawn(org, last);

  const lines: { event: string; fields: Record<string, unknown> }[] = [];
  const result = await runDetectionCycle({
    ...detectConfig(config, org),
    log: (event, fields) => lines.push({ event, fields }),
  });
  expect(result.alertsWritten).toBe(2);
  expect(result.alertsSuppressed).toBe(1);
  const alerts = await alertControls(config, org);
  const byAgent = new Map(alerts.map((a) => [a.agent_id, a.suppression_id]));
  expect(byAgent.get(first)).toBe(id(0));
  expect(byAgent.get(last)).toBeNull();
  expect(lines).toEqual([
    { event: "detect_suppressions_capped", fields: { orgId: org, limit: 1000 } },
  ]);
});
