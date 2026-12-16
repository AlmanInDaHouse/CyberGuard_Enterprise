import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { buildTestApp, seedSession } from "./helpers/db.js";
import { adminClickHouse } from "./helpers/events-schema.js";
import { type MixedIncident, seedMixedIncident } from "./helpers/mixed-classes.js";

// drill_ac_006 — SPEC-010 Amendment 2026-12-15, item 4 (ADR-0015 Amendment 2026-12-15, item
// 4): a logon's user by role. On drill_ac_004's incident, an admin's and an analyst's logon
// row carry the seeded `user_name` and `user_domain`. A viewer's carries the seeded `user_uid`
// and both `null`; its body holds neither seeded value, and ClickHouse's `query_log` row of
// its query, read by the test's administrator client after `SYSTEM FLUSH LOGS`, names neither
// in its `columns`: the api withholds them before ClickHouse is asked.

let apph: Awaited<ReturnType<typeof buildTestApp>>;
let config: Config;
let seeded: MixedIncident;

beforeAll(async () => {
  config = inject("apiConfig");
  apph = await buildTestApp(config);
  seeded = await seedMixedIncident(config, "drill-ac-006");
  for (const role of ["admin", "analyst", "viewer"] as const) {
    await seedSession(config, {
      token: `tok-drill-ac006-${role}`,
      userId: globalThis.crypto.randomUUID(),
      role,
      orgId: seeded.orgId,
    });
  }
});
afterAll(async () => {
  await apph?.close();
});

async function drill(role: string) {
  const res = await apph.app.inject({
    method: "GET",
    url: `/v1/incidents/${seeded.incidentId}/events`,
    cookies: { cgsess: `tok-drill-ac006-${role}` },
  });
  expect(res.statusCode).toBe(200);
  const body = res.json() as { events: Record<string, unknown>[] };
  const logon = body.events.find((e) => e.class_uid === 3002);
  expect(logon).toBeDefined();
  return { raw: res.body, logon: logon as Record<string, unknown> };
}

/** The columns each finished query of the drill's read read, oldest first: the queries of
 *  `cges_events` whose text names the logon's id. */
async function drillQueriesColumns(): Promise<string[][]> {
  const admin = adminClickHouse(config);
  try {
    await admin.command({ query: "SYSTEM FLUSH LOGS" });
    const rs = await admin.query({
      query: `SELECT columns FROM system.query_log
              WHERE type = 'QueryFinish' AND query_kind = 'Select'
                AND has(tables, 'cyberguard.cges_events')
                AND position(query, {id:String}) > 0
              ORDER BY event_time_microseconds`,
      query_params: { id: seeded.logonEventId },
      format: "JSONEachRow",
    });
    return ((await rs.json()) as { columns: string[] }[]).map((r) => r.columns);
  } finally {
    await admin.close();
  }
}

test("drill_ac_006: a viewer's logon row carries the uid alone, and its query read neither name column", async () => {
  const viewer = await drill("viewer");
  expect(viewer.logon.user_uid).toBe(seeded.userUid);
  expect(viewer.logon.user_name).toBeNull();
  expect(viewer.logon.user_domain).toBeNull();
  expect("user_name" in viewer.logon && "user_domain" in viewer.logon).toBe(true);
  expect(viewer.raw).not.toContain(seeded.userName);
  expect(viewer.raw).not.toContain(seeded.userDomain);

  // The viewer's query is the one query of the drill's read so far.
  const [viewerColumns, ...others] = await drillQueriesColumns();
  expect(others).toEqual([]);
  expect(viewerColumns).toBeDefined();
  const columns = viewerColumns as string[];
  // The log names the columns it read: the uid among them, neither name column.
  expect(columns).toContain("cyberguard.cges_events.user_uid");
  expect(columns).not.toContain("cyberguard.cges_events.user_name");
  expect(columns).not.toContain("cyberguard.cges_events.user_domain");
});

test("drill_ac_006: an admin's and an analyst's logon row carry the seeded name and domain", async () => {
  for (const role of ["admin", "analyst"]) {
    const { logon } = await drill(role);
    expect(logon.user_name, role).toBe(seeded.userName);
    expect(logon.user_domain, role).toBe(seeded.userDomain);
    expect(logon.user_uid, role).toBe(seeded.userUid);
  }
  // Their queries read both columns: the check above would see them.
  const [, ...theirs] = await drillQueriesColumns();
  expect(theirs.length).toBe(2);
  for (const columns of theirs) {
    expect(columns).toContain("cyberguard.cges_events.user_name");
    expect(columns).toContain("cyberguard.cges_events.user_domain");
  }
});
