import { afterAll, afterEach, beforeAll, expect, inject, test, vi } from "vitest";
import { type IngestServer, startIngest } from "../src/server.js";
import { migrateAi, runtimeConfig } from "./helpers/ai.js";
import { type RuntimePostgres, startRuntimePostgres } from "./helpers/runtime-postgres.js";
import { insertAgent } from "./helpers/silence.js";
import { seedOfficeSpawn } from "./helpers/soar.js";

// triage_ac_012, ingest's part: the one thing ingest does for the AI does not hold detection, also when
// it never ends. The schema missing is triage-ac-015-023-expiry.test.ts's, and the bundle's part, with
// the vendor and the AI's containers failing, is deploy/docker/test/ai.test.mjs's.

const ORG = `ai-goes-on-${Date.now()}`;

let stack: RuntimePostgres;
let server: IngestServer | undefined;

beforeAll(async () => {
  stack = await startRuntimePostgres(inject("ingestConfig"));
  await migrateAi(stack);
}, 240_000);
afterEach(async () => {
  await server?.close();
  server = undefined;
});
afterAll(async () => {
  await stack?.stop();
});

/** The calls of the function that are running now. */
const running = async (): Promise<number[]> =>
  (
    await stack.superPool.query<{ pid: number }>(
      `SELECT pid FROM pg_stat_activity
        WHERE usename = 'cg_ingest' AND state = 'active' AND query LIKE '%delete_expired%'`,
    )
  ).rows.map((row) => row.pid);

test("triage_ac_012 (the deletion that does not end): an event that a rule matches gives its alert and its incident, and one call runs and not two", async () => {
  await stack.superPool.query(
    `CREATE OR REPLACE FUNCTION ai.delete_expired(OUT texts_gone bigint, OUT maps_gone bigint,
       OUT marks_gone bigint, OUT acts_gone bigint, OUT copies_gone bigint)
       LANGUAGE plpgsql SECURITY DEFINER SET search_path = ai, pg_temp
       AS $$ BEGIN PERFORM pg_sleep(600); END $$`,
  );
  server = await startIngest(runtimeConfig(stack, { INGEST_DETECT_INTERVAL_MS: 500 }), {
    aiIntervalMs: 250,
  });
  await vi.waitFor(async () => expect(await running()).toHaveLength(1), { timeout: 10_000 });

  const agentId = await insertAgent(stack.superPool, { ago: 1, orgId: ORG });
  await seedOfficeSpawn(stack.runtime, ORG, agentId);
  await vi.waitFor(
    async () => {
      const alerts = await stack.superPool.query(
        `SELECT a.alert_id FROM alerts a JOIN incidents i ON a.alert_id = ANY (i.alert_ids)
          WHERE a.org_id = $1`,
        [ORG],
      );
      expect(alerts.rows.length).toBeGreaterThan(0);
    },
    { timeout: 20_000, interval: 100 },
  );
  const calls = await running();
  expect(calls).toHaveLength(1);
  // So that the stop, which waits for the call, ends.
  await stack.superPool.query("SELECT pg_terminate_backend($1)", [calls[0]]);
});
