// SPEC-031 §Operational §2, *Its cost*: one detection cycle of 1000 events, without active
// suppressions and with 500, on the development host; the implementation records both times in
// its handoff. Not a test of the suite: run it alone with bench/vitest.measure.config.ts
// (bench/README.md). It needs Docker, not elevation. It prints one JSON line per cycle, whose
// `event` is `measure_suppressions_cycle`, and one for the matcher alone,
// `measure_suppressions_matcher`; it asserts only that each cycle read its 1000 events and that
// the 500 suppressions marked no alert.
//
// The events are 500 pairs, each an agent's winword.exe spawning powershell.exe, all in one
// insert: 1000 events the cycle reads in one batch, and one match of
// rule.office_spawns_script_host per child, each its own alert (its dedup key names its agent)
// and its own incident. The 500 suppressions are of that rule and the worst case of the matcher:
// each sets the child's image, which holds, and a parent image that does not, so that every
// match checks all 500 to the second condition and none marks it. The alerts, their grouping and
// everything else the cycle does are then the same with and without them. The cycle runs on one
// pool and one ClickHouse client, as the production driver's does, with the rule set loaded once
// and no notifier or playbook runner.
import { performance } from "node:perf_hooks";
import { createClient } from "@clickhouse/client";
import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../../src/config.js";
import { controlsFrom, findSuppression } from "../../src/detect/controls.js";
import { loadRules } from "../../src/detect/engine.js";
import { runDetectionCycle } from "../../src/detect/index.js";
import type { DetectStores, SigmaRule } from "../../src/detect/types.js";
import { ensureCatalogRules } from "../../test/helpers/controls.js";
import { type InsertCgesEventRow, insertCgesEvents } from "../../test/helpers/db.js";
import { RULES_WINDOWS_DIR, detectConfig } from "../../test/helpers/detect.js";
import { POWERSHELL, WINWORD } from "../../test/helpers/soar.js";

const RULE = "rule.office_spawns_script_host";
const PAIRS = 500;
const SUPPRESSIONS = 500;
const RUNS = Number(process.env.CG_MEASURE_SUPPRESSIONS_RUNS ?? "3");
const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);

const config: Config = inject("ingestConfig");
let pool: pg.Pool;
let stores: DetectStores;
let rules: SigmaRule[];

function out(event: string, fields: Record<string, unknown>): void {
  console.info(JSON.stringify({ event, ...fields }));
}

beforeAll(async () => {
  pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
  stores = {
    pool,
    ch: createClient({
      url: config.INGEST_CH_URL,
      username: config.INGEST_CH_USER,
      password: config.INGEST_CH_PASSWORD,
      database: config.INGEST_CH_DB,
    }),
  };
  rules = loadRules(RULES_WINDOWS_DIR);
  await ensureCatalogRules(config, [{ ruleId: RULE }]);
});
afterAll(async () => {
  await stores?.ch.close();
  await pool?.end();
});

/** The org's 1000 events: PAIRS agents, enrolled, each a winword.exe and the powershell.exe it
 *  spawns. */
async function insertPairs(orgId: string): Promise<void> {
  const agents = Array.from({ length: PAIRS }, () => globalThis.crypto.randomUUID());
  await pool.query(
    `INSERT INTO agents (agent_id, org_id, pubkey, cert_pem, expires_at)
     SELECT a, $2, $3, 'test-cert', now() + interval '1 day' FROM unnest($1::uuid[]) AS a`,
    [agents, orgId, Buffer.from([0])],
  );
  const rows: InsertCgesEventRow[] = [];
  for (const agentId of agents) {
    rows.push(
      {
        agentId,
        orgId,
        eventId: globalThis.crypto.randomUUID(),
        activityId: 1,
        processPid: 4000,
        processName: "winword.exe",
        imageFileName: WINWORD,
        time: "2026-12-16 09:00:00.000000000",
      },
      {
        agentId,
        orgId,
        eventId: globalThis.crypto.randomUUID(),
        activityId: 1,
        processPid: 4001,
        processName: "powershell.exe",
        imageFileName: POWERSHELL,
        processParentPid: 4000,
        time: "2026-12-16 09:00:01.000000000",
      },
    );
  }
  await insertCgesEvents(config, rows);
}

/** SUPPRESSIONS active suppressions of RULE in `orgId`, none of which holds for a pair. */
async function insertSuppressions(orgId: string): Promise<void> {
  await pool.query(
    `INSERT INTO alert_suppressions
       (suppression_id, org_id, rule_id, image, parent_image, reason, created_by, expires_at)
     SELECT gen_random_uuid(), $1, $2, $3, 'C:\\Tools\\launcher-' || n || '.exe',
            'measure', gen_random_uuid(), now() + interval '30 days'
       FROM generate_series(1, $4::int) AS n`,
    [orgId, RULE, POWERSHELL, SUPPRESSIONS],
  );
}

test("measure_suppressions: one cycle of 1000 events, without suppressions and with 500", async () => {
  const written: number[] = [];
  for (let run = 1; run <= RUNS; run++) {
    for (const suppressions of [0, SUPPRESSIONS]) {
      const orgId = `measure-suppressions-${PREFIX}-${run}-${suppressions}`;
      await insertPairs(orgId);
      if (suppressions > 0) await insertSuppressions(orgId);
      const started = performance.now();
      const result = await runDetectionCycle({
        ...detectConfig(config, orgId),
        rules,
        stores,
      });
      const ms = performance.now() - started;
      expect(result.eventsEvaluated).toBe(2 * PAIRS);
      expect(result.alertsSuppressed).toBe(0);
      written.push(result.alertsWritten);
      out("measure_suppressions_cycle", {
        run,
        suppressions,
        events: result.eventsEvaluated,
        alertsWritten: result.alertsWritten,
        ms: Math.round(ms),
      });
    }
  }
  // Every cycle wrote the same alerts.
  expect(new Set(written).size).toBe(1);

  // The matcher alone, as a cycle calls it: each of the 500 matches against the 500.
  const controls = controlsFrom(
    [],
    Array.from({ length: SUPPRESSIONS }, (_, n) => ({
      suppression_id: globalThis.crypto.randomUUID(),
      rule_id: RULE,
      agent_id: null,
      image: POWERSHELL,
      parent_image: `C:\\Tools\\launcher-${n}.exe`,
      src_ip: null,
      dst_ip: null,
      user_name: null,
    })),
  );
  const agents = Array.from({ length: PAIRS }, () => globalThis.crypto.randomUUID());
  const samples: number[] = [];
  for (let i = 0; i < 21; i++) {
    const started = performance.now();
    for (const agentId of agents) {
      const found = findSuppression(controls, RULE, agentId, {
        image: POWERSHELL,
        parentImage: WINWORD,
      });
      if (found !== null) throw new Error("a suppression held");
    }
    samples.push(performance.now() - started);
  }
  samples.sort((a, b) => a - b);
  out("measure_suppressions_matcher", {
    matches: PAIRS,
    suppressions: SUPPRESSIONS,
    median_ms: Number((samples[10] ?? 0).toFixed(2)),
    max_ms: Number((samples.at(-1) ?? 0).toFixed(2)),
  });
}, 1_800_000);
