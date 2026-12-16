import { createClient } from "@clickhouse/client";
import { beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { advanceCursor, getCursor, readNewEvents } from "../src/detect/read-model.js";
import { type InsertCgesEventRow, insertCgesEvents } from "./helpers/db.js";
import { detectConfig, processEvents } from "./helpers/detect.js";

// SPEC-018 late_ac_009 (Amendment 2026-12-06, ADR-0012 Amendment 2026-12-06): the parent
// look-back collapses duplicates by event, with ADR-0012 §2's GROUP BY event_id +
// argMax(_, arrived_at) form instead of FINAL. Two parents are stored as a resend stores them,
// each row twice with the same org_id, time and event_id and a later arrived_at: a child of
// the first resolves to it as with one copy; a child of the second, after its Terminate,
// resolves to none; and neither parent query in system.query_log reads with FINAL. Exercised
// on readNewEvents directly, in an org of its own.

// Debt #3: the ids this file builds start with a prefix of its own run, so no other
// file's rows in the shared stores can carry them.
const ID_PREFIX = globalThis.crypto.randomUUID().slice(0, 8);

const PARENT_NANOS = `${Date.parse("2026-09-28T08:00:00Z")}000000`;
const FIRST_PID = 7004;
const SECOND_PID = 7008;

let config: Config;
let seq = 0;

beforeAll(() => {
  config = inject("ingestConfig");
});

function eventId(): string {
  seq += 1;
  return `${ID_PREFIX}-def0-4000-89ab-${String(seq).padStart(12, "0")}`;
}

test("a parent stored twice resolves as one, and the parent queries read without FINAL", async () => {
  const org = `late-ac-009-${ID_PREFIX}`;
  const cfg = detectConfig(config, org);
  const agent = globalThis.crypto.randomUUID();
  const uid = (pid: number) => `${agent}:${pid}:${PARENT_NANOS}`;

  // The two parents' rows: the first's Launch; the second's Launch and its Terminate.
  const parents: InsertCgesEventRow[] = [
    {
      agentId: agent,
      orgId: org,
      eventId: eventId(),
      activityId: 1,
      processPid: FIRST_PID,
      processUid: uid(FIRST_PID),
      processName: "first-parent.exe",
      imageFileName: "first-parent.exe",
      time: "2026-09-28 08:00:00.000000000",
    },
    {
      agentId: agent,
      orgId: org,
      eventId: eventId(),
      activityId: 1,
      processPid: SECOND_PID,
      processUid: uid(SECOND_PID),
      processName: "second-parent.exe",
      imageFileName: "second-parent.exe",
      time: "2026-09-28 08:10:00.000000000",
    },
    {
      agentId: agent,
      orgId: org,
      eventId: eventId(),
      activityId: 2,
      processPid: SECOND_PID,
      processUid: uid(SECOND_PID),
      processName: "second-parent.exe",
      imageFileName: "second-parent.exe",
      time: "2026-09-28 09:00:00.000000000",
    },
  ];
  // Each row twice, as a resend stores it: the second INSERT stamps a later arrived_at.
  await insertCgesEvents(config, parents);
  await insertCgesEvents(config, parents);

  // Earlier cycles read the parents and move the cursor past them; the next batch holds
  // the children only.
  for (;;) {
    const { events, cursor } = await readNewEvents(cfg, await getCursor(cfg), 1000);
    if (cursor !== null) await advanceCursor(cfg, cursor);
    if (events.length < 1000) break;
  }

  const children: InsertCgesEventRow[] = [FIRST_PID, SECOND_PID].map((ppid, i) => ({
    agentId: agent,
    orgId: org,
    eventId: eventId(),
    activityId: 1,
    processPid: 30_000 + 4 * i,
    processUid: "",
    processName: "child.exe",
    imageFileName: "child.exe",
    processParentPid: ppid,
    time: "2026-09-28 10:00:00.000000000",
  }));
  await insertCgesEvents(config, children);

  const { events } = await readNewEvents(cfg, await getCursor(cfg), 1000);
  expect(events).toHaveLength(2);
  const byId = new Map(processEvents(events).map((e) => [e.eventId, e]));
  expect(byId.get(children[0]?.eventId ?? "")?.parentImage).toBe("first-parent.exe");
  // The second parent terminated before its child: not its parent.
  expect(byId.get(children[1]?.eventId ?? "")?.parentImage).toBeNull();

  // The two parent queries of that read, as ClickHouse logged them, its parameters
  // substituted: the org is this run's own, and the drain above sent none (no row it read
  // names a parent), so no clock bounds the search.
  const ch = createClient({
    url: config.INGEST_CH_URL,
    username: config.INGEST_CH_USER,
    password: config.INGEST_CH_PASSWORD,
    database: config.INGEST_CH_DB,
  });
  try {
    await ch.command({ query: "SYSTEM FLUSH LOGS" });
    const rs = await ch.query({
      query: `SELECT query FROM system.query_log
              WHERE type = 'QueryFinish'
                AND position(query, {org:String}) > 0
                AND position(query, '(agent_id, process_pid) IN') > 0
                AND position(query, 'system.query_log') = 0`,
      query_params: { org },
      format: "JSONEachRow",
    });
    const logged = (await rs.json<{ query: string }>()).map((r) => r.query);
    expect(logged).toHaveLength(2);
    for (const query of logged) {
      expect(query).not.toMatch(/\bFINAL\b/);
      expect(query).toMatch(/GROUP BY event_id\b/);
    }
  } finally {
    await ch.close();
  }
});
