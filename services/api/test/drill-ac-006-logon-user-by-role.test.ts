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
//
// Each test seeds its own copy of the incident, in an org of its own, so that the queries
// whose text names its logon's id are its own, whatever ran before it.

let apph: Awaited<ReturnType<typeof buildTestApp>>;
let config: Config;

beforeAll(async () => {
  config = inject("apiConfig");
  apph = await buildTestApp(config);
});
afterAll(async () => {
  await apph?.close();
});

/** drill_ac_004's incident in `orgId`, with a session of each role named `tok-<orgId>-<role>`. */
async function seed(orgId: string): Promise<MixedIncident> {
  const seeded = await seedMixedIncident(config, orgId);
  for (const role of ["admin", "analyst", "viewer"] as const) {
    await seedSession(config, {
      token: `tok-${orgId}-${role}`,
      userId: globalThis.crypto.randomUUID(),
      role,
      orgId,
    });
  }
  return seeded;
}

async function drill(seeded: MixedIncident, role: string) {
  const res = await apph.app.inject({
    method: "GET",
    url: `/v1/incidents/${seeded.incidentId}/events`,
    cookies: { cgsess: `tok-${seeded.orgId}-${role}` },
  });
  expect(res.statusCode).toBe(200);
  const body = res.json() as { events: Record<string, unknown>[] };
  const logon = body.events.find((e) => e.class_uid === 3002);
  expect(logon).toBeDefined();
  return { raw: res.body, logon: logon as Record<string, unknown> };
}

/** The columns each finished query of the drill's read read: the queries of `cges_events`
 *  whose text names the seeded logon's id. */
async function drillQueriesColumns(seeded: MixedIncident): Promise<string[][]> {
  const admin = adminClickHouse(config);
  try {
    await admin.command({ query: "SYSTEM FLUSH LOGS" });
    const rs = await admin.query({
      query: `SELECT columns FROM system.query_log
              WHERE type = 'QueryFinish' AND query_kind = 'Select'
                AND has(tables, 'cyberguard.cges_events')
                AND position(query, {id:String}) > 0`,
      query_params: { id: seeded.logonEventId },
      format: "JSONEachRow",
    });
    return ((await rs.json()) as { columns: string[] }[]).map((r) => r.columns);
  } finally {
    await admin.close();
  }
}

test("drill_ac_006: a viewer's logon row carries the uid alone, and its query read neither name column", async () => {
  const seeded = await seed("drill-ac-006-viewer");
  const viewer = await drill(seeded, "viewer");
  expect(viewer.logon.user_uid).toBe(seeded.userUid);
  expect(viewer.logon.user_name).toBeNull();
  expect(viewer.logon.user_domain).toBeNull();
  expect("user_name" in viewer.logon && "user_domain" in viewer.logon).toBe(true);
  expect(viewer.raw).not.toContain(seeded.userName);
  expect(viewer.raw).not.toContain(seeded.userDomain);

  // The viewer's query is the one query of this incident's drill.
  const queries = await drillQueriesColumns(seeded);
  expect(queries.length).toBe(1);
  const columns = queries[0] as string[];
  // The log names the columns it read: the uid among them, neither name column.
  expect(columns).toContain("cyberguard.cges_events.user_uid");
  expect(columns).not.toContain("cyberguard.cges_events.user_name");
  expect(columns).not.toContain("cyberguard.cges_events.user_domain");
});

test("drill_ac_006: an admin's and an analyst's logon row carry the seeded name and domain", async () => {
  const seeded = await seed("drill-ac-006-named");
  for (const role of ["admin", "analyst"]) {
    const { logon } = await drill(seeded, role);
    expect(logon.user_name, role).toBe(seeded.userName);
    expect(logon.user_domain, role).toBe(seeded.userDomain);
    expect(logon.user_uid, role).toBe(seeded.userUid);
  }
  // Their queries read both columns: the viewer's check above would see them.
  const queries = await drillQueriesColumns(seeded);
  expect(queries.length).toBe(2);
  for (const columns of queries) {
    expect(columns).toContain("cyberguard.cges_events.user_name");
    expect(columns).toContain("cyberguard.cges_events.user_domain");
  }
});
