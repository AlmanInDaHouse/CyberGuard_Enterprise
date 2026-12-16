import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { buildTestApp, seedSession } from "./helpers/db.js";
import {
  CLASS_MEMBERS,
  COMMON_MEMBERS,
  ROW_MEMBERS,
  fullRow,
  seedFailedLogonIncident,
  seedMixedIncident,
} from "./helpers/mixed-classes.js";

// drill_ac_004 — SPEC-010 Amendment 2026-12-15, items 1 and 2: an incident whose alerts cite
// a 1007, a 4001 and a 3002 event, the last two at the same `time`. The drill answers the
// three rows in `(time, event_id)` order, each with its `class_uid`; each member of a row's
// class equals its seeded column, a connection's `process_uid` "" and a successful logon's
// `status_code` "" among them; each member of another class is `null`; the three rows have
// the same members, none absent.

let apph: Awaited<ReturnType<typeof buildTestApp>>;
let config: Config;

beforeAll(async () => {
  config = inject("apiConfig");
  apph = await buildTestApp(config);
});
afterAll(async () => {
  await apph?.close();
});

test("drill_ac_004: a mixed-class timeline, each row by its class_uid, every member present", async () => {
  const seeded = await seedMixedIncident(config, "drill-ac-004");
  await seedSession(config, {
    token: "tok-drill-ac004",
    userId: globalThis.crypto.randomUUID(),
    role: "admin",
    orgId: seeded.orgId,
  });

  const res = await apph.app.inject({
    method: "GET",
    url: `/v1/incidents/${seeded.incidentId}/events`,
    cookies: { cgsess: "tok-drill-ac004" },
  });
  expect(res.statusCode).toBe(200);
  const body = res.json() as { incident_id: string; events: Record<string, unknown>[] };
  expect(body.incident_id).toBe(seeded.incidentId);
  expect(body.events.length).toBe(3);

  // The order (time, event_id), whatever the class: the process first, then the connection
  // and the logon, which share their time, by event_id.
  expect(body.events.map((e) => e.event_id)).toEqual(seeded.expected.map((e) => e.event_id));
  expect(body.events.map((e) => e.class_uid)).toEqual([1007, 4001, 3002]);

  for (const [i, row] of body.events.entries()) {
    const expected = seeded.expected[i] as Record<string, unknown>;
    // The same members on every row, none absent (JSON drops an undefined member).
    expect(Object.keys(row).sort()).toEqual(ROW_MEMBERS);
    // Its class's members as stored, "" and false included; every other member null.
    const cls = expected.class_uid as number;
    for (const m of [...COMMON_MEMBERS, ...(CLASS_MEMBERS[cls] ?? [])]) {
      expect(row[m], `${cls} ${m}`).toEqual(expected[m]);
    }
    for (const m of ROW_MEMBERS.filter((m) => !(m in expected))) {
      expect(row[m], `${cls} ${m}`).toBeNull();
    }
    expect(row).toEqual(fullRow(expected));
  }

  // The values the criterion names: a connection's empty process_uid and a successful
  // logon's empty status_code are answered as stored, not as null.
  const [, connection, logon] = body.events;
  expect(connection?.process_uid).toBe("");
  expect(connection?.process_name).toBeNull();
  expect(logon?.status_code).toBe("");
  expect(logon?.process_pid).toBeNull();
  expect(logon?.elevated_token).toBe(false);
});

test("drill_ac_004: a failed logon's codes as stored, and its stored NULL elevated_token as null", async () => {
  // Item 1: "a stored NULL included". A failure's elevated_token is stored NULL; the drill
  // answers it as stored, never as the false of a success.
  const seeded = await seedFailedLogonIncident(config, "drill-ac-004-failure");
  await seedSession(config, {
    token: "tok-drill-ac004-failure",
    userId: globalThis.crypto.randomUUID(),
    role: "admin",
    orgId: seeded.orgId,
  });

  const res = await apph.app.inject({
    method: "GET",
    url: `/v1/incidents/${seeded.incidentId}/events`,
    cookies: { cgsess: "tok-drill-ac004-failure" },
  });
  expect(res.statusCode).toBe(200);
  const body = res.json() as { events: Record<string, unknown>[] };
  expect(body.events.length).toBe(1);
  const [row] = body.events as [Record<string, unknown>];
  expect(Object.keys(row).sort()).toEqual(ROW_MEMBERS);
  expect(row).toEqual(fullRow(seeded.expected));
  expect(row.status_id).toBe(2);
  expect(row.status_code).toBe("0xC000006D");
  expect(row.status_detail).toBe("0xC000006A");
  expect(row.elevated_token).toBeNull();
});
