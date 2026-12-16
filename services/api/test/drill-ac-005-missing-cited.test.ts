import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { computeChainHex } from "../src/forensic/hashchain.js";
import type { TimelineEvent } from "../src/read/types.js";
import { buildTestApp, seedSession } from "./helpers/db.js";
import { adminClickHouse, insertCgesEvent } from "./helpers/events-schema.js";
import { ensureAgent, insertAlertRow, insertIncidentRow } from "./helpers/read-schema.js";

// drill_ac_005 — SPEC-010 Amendment 2026-12-15, item 3: the cited ids the store did not
// return. Two alerts cite four ids, one of them cited by both, one never stored, and one whose
// row is deleted from ClickHouse before the read: the drill answers the two rows left, with a
// `missing_cited_events` of 2 (a set difference, not the citations' count less the rows'). An
// incident with no `source_events` answers 0. An analyst's export of the first carries the same
// count, and its `chain_root` is the chain over its `events`: with its count changed to 7, the
// export still verifies (the count is outside the chain).

const PACKAGE_DIR = join(dirname(fileURLToPath(import.meta.url)), "..");
const ORG = "drill-ac-005";

let apph: Awaited<ReturnType<typeof buildTestApp>>;
let config: Config;
let dir: string;

beforeAll(async () => {
  config = inject("apiConfig");
  apph = await buildTestApp(config);
  dir = mkdtempSync(join(tmpdir(), "cg-drill-005-"));
});
afterAll(async () => {
  await apph?.close();
  if (dir) rmSync(dir, { recursive: true, force: true });
});

async function recordedFingerprint(): Promise<string> {
  const pool = new pg.Pool({ connectionString: config.API_PG_URL });
  try {
    const r = await pool.query<{ public_key: Buffer }>(
      "SELECT public_key FROM forensic_key WHERE id = 1",
    );
    const key = r.rows[0]?.public_key as Buffer;
    return `sha256:${createHash("sha256").update(key).digest("hex")}`;
  } finally {
    await pool.end();
  }
}

test("drill_ac_005: the cited ids the store did not return, counted once each, outside the chain", async () => {
  const agentId = globalThis.crypto.randomUUID();
  const incidentId = globalThis.crypto.randomUUID();
  const alert1 = globalThis.crypto.randomUUID();
  const alert2 = globalThis.crypto.randomUUID();
  const shared = globalThis.crypto.randomUUID(); // cited by both alerts, stored
  const kept = globalThis.crypto.randomUUID(); // stored
  const neverStored = globalThis.crypto.randomUUID();
  const deleted = globalThis.crypto.randomUUID(); // stored, then deleted

  await ensureAgent(config, agentId, ORG);
  for (const [eventId, time] of [
    [shared, "2026-12-15 09:00:00.000000000"],
    [kept, "2026-12-15 09:00:01.000000000"],
    [deleted, "2026-12-15 09:00:02.000000000"],
  ] as const) {
    await insertCgesEvent(config, { agentId, eventId, orgId: ORG, time });
  }
  await insertAlertRow(config, {
    alertId: alert1,
    agentId,
    orgId: ORG,
    sourceEvents: [shared, kept, neverStored],
  });
  await insertAlertRow(config, {
    alertId: alert2,
    agentId,
    orgId: ORG,
    sourceEvents: [shared, deleted],
  });
  await insertIncidentRow(config, { incidentId, agentId, orgId: ORG, alertIds: [alert1, alert2] });

  // The row is gone before the read: the mutation has completed (mutations_sync = 2).
  const admin = adminClickHouse(config);
  try {
    await admin.command({
      query: "ALTER TABLE cges_events DELETE WHERE event_id = {id:UUID}",
      query_params: { id: deleted },
      clickhouse_settings: { mutations_sync: "2" },
    });
    const left = await admin.query({
      query: "SELECT count() AS n FROM cges_events WHERE event_id = {id:UUID}",
      query_params: { id: deleted },
      format: "JSONEachRow",
    });
    expect(((await left.json()) as { n: string }[])[0]?.n).toBe("0");
  } finally {
    await admin.close();
  }

  await seedSession(config, {
    token: "tok-drill-ac005",
    userId: globalThis.crypto.randomUUID(),
    role: "analyst",
    orgId: ORG,
  });
  const res = await apph.app.inject({
    method: "GET",
    url: `/v1/incidents/${incidentId}/events`,
    cookies: { cgsess: "tok-drill-ac005" },
  });
  expect(res.statusCode).toBe(200);
  const body = res.json() as {
    incident_id: string;
    events: TimelineEvent[];
    missing_cited_events: number;
  };
  expect(body.events.map((e) => e.event_id)).toEqual([shared, kept]);
  // Four distinct ids cited (five citations), two returned: two missing.
  expect(body.missing_cited_events).toBe(2);

  // An incident with no source_events: its alert list resolves to no alert of the org.
  const emptyIncident = globalThis.crypto.randomUUID();
  await insertIncidentRow(config, {
    incidentId: emptyIncident,
    agentId,
    orgId: ORG,
    alertIds: [globalThis.crypto.randomUUID()],
  });
  const empty = await apph.app.inject({
    method: "GET",
    url: `/v1/incidents/${emptyIncident}/events`,
    cookies: { cgsess: "tok-drill-ac005" },
  });
  expect(empty.statusCode).toBe(200);
  expect(empty.json()).toEqual({ incident_id: emptyIncident, events: [], missing_cited_events: 0 });

  // The export carries the same count beside its events; the chain is over the events alone.
  const exp = await apph.app.inject({
    method: "GET",
    url: `/v1/incidents/${incidentId}/forensic-export`,
    cookies: { cgsess: "tok-drill-ac005" },
  });
  expect(exp.statusCode).toBe(200);
  const doc = exp.json() as {
    events: TimelineEvent[];
    missing_cited_events: number;
    chain_root: string;
  };
  expect(doc.missing_cited_events).toBe(2);
  expect(doc.events).toEqual(body.events);
  expect(doc.chain_root).toBe(await computeChainHex(doc.events));

  // With its count changed, the export still verifies: the count is outside the chain.
  const file = join(dir, "count-changed.json");
  writeFileSync(file, JSON.stringify({ ...doc, missing_cited_events: 7 }));
  const r = spawnSync(
    process.execPath,
    [
      "--import",
      "tsx",
      "src/cli/verify-export.ts",
      "--fingerprint",
      await recordedFingerprint(),
      file,
    ],
    { cwd: PACKAGE_DIR, encoding: "utf8", timeout: 60_000 },
  );
  expect(r.status, r.stderr).toBe(0);
  expect(r.stdout.trim()).toBe(`verified: 2 events, chain head ${doc.chain_root}`);
});
