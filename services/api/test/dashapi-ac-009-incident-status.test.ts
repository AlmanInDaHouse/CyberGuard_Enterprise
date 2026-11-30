import pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { buildTestApp, insertUserDirect, seedSession } from "./helpers/db.js";
import {
  allowAudit,
  auditFor,
  historyFor,
  refuseAudit,
  rowState,
  seedIncident,
} from "./helpers/triage.js";

// dashapi_ac_009 (SPEC-026 §Operational §6, §Data contracts §3, *Triage*) — an incident's
// status. Each allowed transition answers 200, with one `incident.status.change` row and one
// history row of the same time; a refused one, 409 transition_refused; a stale `revision`, 409
// incident_changed, and the incident unchanged; a reopening while an open incident holds its
// key, 409 incident_superseded. When the audit row cannot be written, the answer is 503, and the
// status and the history are unchanged.

const ORG = "dashapi-009";
const ANALYST = "tok-dashapi009-analyst";
const OPEN = ["open", "acknowledged", "investigating", "contained"];
const CLOSED = ["resolved", "false_positive"];
const ALL = [...OPEN, ...CLOSED];

let apph: Awaited<ReturnType<typeof buildTestApp>>;
let config: Config;
let pool: pg.Pool;
let analyst = "";

async function revisionOf(id: string): Promise<string> {
  const res = await apph.app.inject({
    method: "GET",
    url: `/v1/incidents/${id}`,
    cookies: { cgsess: ANALYST },
  });
  expect(res.statusCode, res.body).toBe(200);
  const revision = (res.json() as { revision?: unknown }).revision;
  expect(typeof revision).toBe("string");
  return revision as string;
}

function change(id: string, body: unknown) {
  return apph.app.inject({
    method: "POST",
    url: `/v1/incidents/${id}/status`,
    cookies: { cgsess: ANALYST },
    headers: { "x-csrf-token": `csrf-${ANALYST}` },
    payload: body as Record<string, unknown>,
  });
}

/** The incident, its audit rows and its history, as a refusal must leave them. */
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
    email: "analyst@dashapi009.test",
    role: "analyst",
    orgId: ORG,
  });
  await seedSession(config, { token: ANALYST, userId: analyst, role: "analyst", orgId: ORG });
});
afterAll(async () => {
  await apph?.close();
  await pool?.end();
});

const ALLOWED: [string, string][] = [
  ...OPEN.flatMap((from) =>
    ALL.filter((to) => to !== from).map((to): [string, string] => [from, to]),
  ),
  ...CLOSED.map((from): [string, string] => [from, "open"]),
];
const REFUSED: [string, string][] = [
  ...ALL.map((s): [string, string] => [s, s]),
  ...CLOSED.flatMap((from) =>
    ALL.filter((to) => to !== "open" && to !== from).map((to): [string, string] => [from, to]),
  ),
];

describe("an allowed transition", () => {
  test.each(ALLOWED)(
    "%s to %s answers 200 with one audit row and one history row of the same time",
    async (from, to) => {
      const { incidentId } = await seedIncident(config, ORG, { status: from });
      const revision = await revisionOf(incidentId);
      const res = await change(incidentId, { status: to, revision });
      expect(res.statusCode, res.body).toBe(200);
      expect(res.headers["cache-control"]).toBe("no-store");
      const detail = res.json() as { incident_id: string; status: string; revision: string };
      expect(detail.incident_id).toBe(incidentId);
      expect(detail.status).toBe(to);
      expect(detail.revision).not.toBe(revision);
      expect(detail.revision).toBe(await revisionOf(incidentId));

      const audit = await auditFor(pool, incidentId);
      expect(audit.map(({ occurred_at: _t, ...r }) => r)).toEqual([
        { action: "incident.status.change", user_id: analyst, outcome: "ok", detail: { from, to } },
      ]);
      const history = await historyFor(pool, incidentId);
      expect(history.map(({ changed_at: _t, ...h }) => h)).toEqual([
        { object_kind: "incident", field: "status", old_value: from, new_value: to },
      ]);
      expect(history[0]?.changed_at).toBe(audit[0]?.occurred_at);
      expect((await rowState(pool, "incident", incidentId)).status).toBe(to);
    },
  );
});

describe("a refused transition", () => {
  test.each(REFUSED)("%s to %s is 409 transition_refused and changes nothing", async (from, to) => {
    const { incidentId } = await seedIncident(config, ORG, { status: from });
    const revision = await revisionOf(incidentId);
    const before = await untouched(incidentId);
    const res = await change(incidentId, { status: to, revision });
    expect(res.statusCode).toBe(409);
    expect(res.json()).toEqual({ error: "transition_refused" });
    expect(res.headers["cache-control"]).toBe("no-store");
    expect(await untouched(incidentId)).toEqual(before);
  });
});

test("a stale revision is 409 incident_changed, and the incident is unchanged", async () => {
  const { incidentId } = await seedIncident(config, ORG);
  const stale = await revisionOf(incidentId);
  const first = await change(incidentId, { status: "acknowledged", revision: stale });
  expect(first.statusCode, first.body).toBe(200);
  const before = await untouched(incidentId);
  const res = await change(incidentId, { status: "investigating", revision: stale });
  expect(res.statusCode).toBe(409);
  expect(res.json()).toEqual({ error: "incident_changed" });
  expect(await untouched(incidentId)).toEqual(before);
  expect(before.row.status).toBe("acknowledged");
});

test("a reopening while an open incident holds its key is 409 incident_superseded", async () => {
  const key = `dashapi-009::superseded::${globalThis.crypto.randomUUID()}`;
  const closed = await seedIncident(config, ORG, { status: "resolved", groupingKey: key });
  const open = await seedIncident(config, ORG, {
    status: "open",
    groupingKey: key,
    agentId: closed.agentId,
  });
  const revision = await revisionOf(closed.incidentId);
  const before = await untouched(closed.incidentId);
  const res = await change(closed.incidentId, { status: "open", revision });
  expect(res.statusCode).toBe(409);
  expect(res.json()).toEqual({ error: "incident_superseded" });
  expect(await untouched(closed.incidentId)).toEqual(before);
  expect((await rowState(pool, "incident", open.incidentId)).status).toBe("open");
});

test("when the audit row cannot be written, 503, and the status and the history are unchanged", async () => {
  const { incidentId } = await seedIncident(config, ORG);
  const revision = await revisionOf(incidentId);
  const before = await untouched(incidentId);
  await refuseAudit(pool, { targetId: incidentId });
  try {
    const res = await change(incidentId, { status: "acknowledged", revision });
    expect(res.statusCode).toBe(503);
    expect(res.json()).toEqual({ error: "unavailable" });
  } finally {
    await allowAudit(pool, { targetId: incidentId });
  }
  expect(await untouched(incidentId)).toEqual(before);
  expect(before.history).toEqual([]);
});

describe("an incident the session's org does not have", () => {
  test("an unknown id and another org's incident are 404 and change nothing", async () => {
    const other = await seedIncident(config, "dashapi-009-other");
    const before = await untouched(other.incidentId);
    for (const id of [globalThis.crypto.randomUUID(), other.incidentId]) {
      const res = await change(id, { status: "acknowledged", revision: "1" });
      expect(res.statusCode).toBe(404);
      expect(res.json()).toEqual({ error: "not_found" });
    }
    expect(await untouched(other.incidentId)).toEqual(before);
  });

  test("a body its schema refuses is 400: an unknown status, a revision that is not decimal, an extra field", async () => {
    const { incidentId } = await seedIncident(config, ORG);
    const revision = await revisionOf(incidentId);
    const before = await untouched(incidentId);
    for (const body of [
      { status: "closed", revision },
      { status: "acknowledged", revision: Number(revision) },
      { status: "acknowledged", revision: "-1" },
      { status: "acknowledged" },
      { status: "acknowledged", revision, note: "x" },
    ]) {
      const res = await change(incidentId, body);
      expect(res.statusCode, JSON.stringify(body)).toBe(400);
    }
    expect(await untouched(incidentId)).toEqual(before);
  });
});
