import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { buildTestApp, insertUserDirect, seedSession } from "./helpers/db.js";
import { auditFor, historyFor, rowState, seedIncident } from "./helpers/triage.js";

// dashapi_ac_010 (SPEC-026 §Operational §6, §Data contracts §3, *Triage*) — an assignee. An
// analyst assigns an incident to an admin, then to themself, then to no one: three
// `incident.assign` rows with their ids, three history rows, and the detail's `assignee_email`
// follows; a viewer's id, a disabled user's, an unknown one and another org's answer 400
// invalid_assignee. An incident in any status can be assigned; a stale `revision` is 409
// incident_changed.

const ORG = "dashapi-010";
const ANALYST = "tok-dashapi010-analyst";

let apph: Awaited<ReturnType<typeof buildTestApp>>;
let config: Config;
let pool: pg.Pool;
let analyst = "";
let admin = "";

async function detailOf(id: string) {
  const res = await apph.app.inject({
    method: "GET",
    url: `/v1/incidents/${id}`,
    cookies: { cgsess: ANALYST },
  });
  expect(res.statusCode, res.body).toBe(200);
  return res.json() as { revision: string; assigned_to: string | null; assignee_email: unknown };
}

function assign(id: string, body: unknown) {
  return apph.app.inject({
    method: "POST",
    url: `/v1/incidents/${id}/assignee`,
    cookies: { cgsess: ANALYST },
    headers: { "x-csrf-token": `csrf-${ANALYST}` },
    payload: body as Record<string, unknown>,
  });
}

async function untouched(id: string) {
  return {
    row: await rowState(pool, "incident", id),
    audit: await auditFor(pool, id),
    history: await historyFor(pool, id),
  };
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = new pg.Pool({ connectionString: config.API_PG_URL });
  apph = await buildTestApp(config);
  analyst = await insertUserDirect(config, {
    email: "analyst@dashapi010.test",
    role: "analyst",
    orgId: ORG,
  });
  admin = await insertUserDirect(config, {
    email: "admin@dashapi010.test",
    role: "admin",
    orgId: ORG,
  });
  await seedSession(config, { token: ANALYST, userId: analyst, role: "analyst", orgId: ORG });
});
afterAll(async () => {
  await apph?.close();
  await pool?.end();
});

test("an admin, then the analyst, then no one: three rows of each, and the detail's assignee_email follows", async () => {
  const { incidentId } = await seedIncident(config, ORG);
  const steps: [string | null, string | null][] = [
    [admin, "admin@dashapi010.test"],
    [analyst, "analyst@dashapi010.test"],
    [null, null],
  ];
  for (const [userId, email] of steps) {
    const { revision } = await detailOf(incidentId);
    const res = await assign(incidentId, { user_id: userId, revision });
    expect(res.statusCode, res.body).toBe(200);
    expect(res.headers["cache-control"]).toBe("no-store");
    const body = res.json() as { assigned_to: string | null; assignee_email: string | null };
    expect(body.assigned_to).toBe(userId);
    expect(body.assignee_email).toBe(email);
    const after = await detailOf(incidentId);
    expect(after.assigned_to).toBe(userId);
    expect(after.assignee_email).toBe(email);
  }
  const audit = await auditFor(pool, incidentId);
  expect(audit.map(({ occurred_at: _t, ...r }) => r)).toEqual([
    { action: "incident.assign", user_id: analyst, outcome: "ok", detail: { from: "", to: admin } },
    {
      action: "incident.assign",
      user_id: analyst,
      outcome: "ok",
      detail: { from: admin, to: analyst },
    },
    {
      action: "incident.assign",
      user_id: analyst,
      outcome: "ok",
      detail: { from: analyst, to: "" },
    },
  ]);
  const history = await historyFor(pool, incidentId);
  expect(history.map(({ changed_at: _t, ...h }) => h)).toEqual([
    { object_kind: "incident", field: "assigned_to", old_value: null, new_value: admin },
    { object_kind: "incident", field: "assigned_to", old_value: admin, new_value: analyst },
    { object_kind: "incident", field: "assigned_to", old_value: analyst, new_value: null },
  ]);
  expect(history.map((h) => h.changed_at)).toEqual(audit.map((a) => a.occurred_at));
});

test("an incident in any status can be assigned", async () => {
  for (const status of ["acknowledged", "contained", "resolved", "false_positive"]) {
    const { incidentId } = await seedIncident(config, ORG, { status });
    const { revision } = await detailOf(incidentId);
    const res = await assign(incidentId, { user_id: admin, revision });
    expect(res.statusCode, `${status}: ${res.body}`).toBe(200);
    expect((await rowState(pool, "incident", incidentId)).status).toBe(status);
  }
});

test("a viewer's id, a disabled user's, an unknown one and another org's are 400 invalid_assignee", async () => {
  const viewer = await insertUserDirect(config, {
    email: "viewer@dashapi010.test",
    role: "viewer",
    orgId: ORG,
  });
  const disabled = await insertUserDirect(config, {
    email: "disabled@dashapi010.test",
    role: "analyst",
    orgId: ORG,
    status: "disabled",
  });
  const unconfirmed = await insertUserDirect(config, {
    email: "unconfirmed@dashapi010.test",
    role: "analyst",
    orgId: ORG,
    totpEnrolled: false,
  });
  const otherOrg = await insertUserDirect(config, {
    email: "admin@dashapi010-other.test",
    role: "admin",
    orgId: "dashapi-010-other",
  });
  const { incidentId } = await seedIncident(config, ORG);
  const { revision } = await detailOf(incidentId);
  const before = await untouched(incidentId);
  for (const userId of [viewer, disabled, unconfirmed, globalThis.crypto.randomUUID(), otherOrg]) {
    const res = await assign(incidentId, { user_id: userId, revision });
    expect(res.statusCode, userId).toBe(400);
    expect(res.json()).toEqual({ error: "invalid_assignee" });
    expect(res.headers["cache-control"]).toBe("no-store");
  }
  expect(await untouched(incidentId)).toEqual(before);
});

test("a stale revision is 409 incident_changed, and the incident is unchanged", async () => {
  const { incidentId } = await seedIncident(config, ORG);
  const stale = (await detailOf(incidentId)).revision;
  const first = await assign(incidentId, { user_id: admin, revision: stale });
  expect(first.statusCode, first.body).toBe(200);
  const before = await untouched(incidentId);
  const res = await assign(incidentId, { user_id: analyst, revision: stale });
  expect(res.statusCode).toBe(409);
  expect(res.json()).toEqual({ error: "incident_changed" });
  expect(await untouched(incidentId)).toEqual(before);
});

test("a body its schema refuses is 400: a user_id that is not a UUID, a missing one, an extra field", async () => {
  const { incidentId } = await seedIncident(config, ORG);
  const { revision } = await detailOf(incidentId);
  const before = await untouched(incidentId);
  for (const body of [
    { user_id: "admin@dashapi010.test", revision },
    { revision },
    { user_id: admin, revision, note: "x" },
  ]) {
    const res = await assign(incidentId, body);
    expect(res.statusCode, JSON.stringify(body)).toBe(400);
    expect(res.json()).toEqual({ error: "bad_request" });
  }
  expect(await untouched(incidentId)).toEqual(before);
});
