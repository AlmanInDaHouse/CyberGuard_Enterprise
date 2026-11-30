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

// dashapi_ac_011 (SPEC-026 §Operational §6, §Data contracts §3, *Triage*) — an alert's status.
// `new` to `acknowledged` to `resolved` answers 200 twice, with the rows; `resolved` to `new` and
// `acknowledged` to `acknowledged` answer 409 transition_refused. The rest of §6's table, a stale
// `revision` (409 alert_changed) and a refused audit row (503, nothing changed) with them.

const ORG = "dashapi-011";
const ANALYST = "tok-dashapi011-analyst";

let apph: Awaited<ReturnType<typeof buildTestApp>>;
let config: Config;
let pool: pg.Pool;
let analyst = "";

/** The alert's `revision`, as the alerts list answers it. */
async function revisionOf(alertId: string): Promise<string> {
  let cursor: string | null = null;
  for (;;) {
    const res = await apph.app.inject({
      method: "GET",
      url: `/v1/alerts?limit=200${cursor ? `&cursor=${cursor}` : ""}`,
      cookies: { cgsess: ANALYST },
    });
    expect(res.statusCode, res.body).toBe(200);
    const page = res.json() as {
      items: { alert_id: string; revision?: unknown }[];
      next_cursor: string | null;
    };
    const found = page.items.find((a) => a.alert_id === alertId);
    if (found) {
      expect(typeof found.revision).toBe("string");
      return found.revision as string;
    }
    if (!page.next_cursor) throw new Error(`alert ${alertId} not listed`);
    cursor = page.next_cursor;
  }
}

function change(id: string, body: unknown) {
  return apph.app.inject({
    method: "POST",
    url: `/v1/alerts/${id}/status`,
    cookies: { cgsess: ANALYST },
    headers: { "x-csrf-token": `csrf-${ANALYST}` },
    payload: body as Record<string, unknown>,
  });
}

async function untouched(id: string) {
  return {
    row: await rowState(pool, "alert", id),
    audit: await auditFor(pool, id),
    history: await historyFor(pool, id),
  };
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = new pg.Pool({ connectionString: config.API_PG_URL });
  apph = await buildTestApp(config);
  analyst = await insertUserDirect(config, {
    email: "analyst@dashapi011.test",
    role: "analyst",
    orgId: ORG,
  });
  await seedSession(config, { token: ANALYST, userId: analyst, role: "analyst", orgId: ORG });
});
afterAll(async () => {
  await apph?.close();
  await pool?.end();
});

test("new to acknowledged to resolved answers 200 twice, with the rows", async () => {
  const { alertId } = await seedIncident(config, ORG);
  for (const to of ["acknowledged", "resolved"]) {
    const revision = await revisionOf(alertId);
    const res = await change(alertId, { status: to, revision });
    expect(res.statusCode, res.body).toBe(200);
    expect(res.headers["cache-control"]).toBe("no-store");
    const alert = res.json() as { alert_id: string; status: string; revision: string };
    expect(alert.alert_id).toBe(alertId);
    expect(alert.status).toBe(to);
    expect(alert.revision).toBe(await revisionOf(alertId));
  }
  const audit = await auditFor(pool, alertId);
  expect(audit.map(({ occurred_at: _t, ...r }) => r)).toEqual([
    {
      action: "alert.status.change",
      user_id: analyst,
      outcome: "ok",
      detail: { from: "new", to: "acknowledged" },
    },
    {
      action: "alert.status.change",
      user_id: analyst,
      outcome: "ok",
      detail: { from: "acknowledged", to: "resolved" },
    },
  ]);
  const history = await historyFor(pool, alertId);
  expect(history.map(({ changed_at: _t, ...h }) => h)).toEqual([
    { object_kind: "alert", field: "status", old_value: "new", new_value: "acknowledged" },
    { object_kind: "alert", field: "status", old_value: "acknowledged", new_value: "resolved" },
  ]);
  expect(history.map((h) => h.changed_at)).toEqual(audit.map((a) => a.occurred_at));
});

describe("§6's table", () => {
  test.each([
    ["new", "acknowledged"],
    ["new", "resolved"],
    ["new", "false_positive"],
    ["acknowledged", "resolved"],
    ["acknowledged", "false_positive"],
  ])("%s to %s is allowed", async (from, to) => {
    const { alertId } = await seedIncident(config, ORG, { alertStatus: from });
    const res = await change(alertId, { status: to, revision: await revisionOf(alertId) });
    expect(res.statusCode, res.body).toBe(200);
    expect((await rowState(pool, "alert", alertId)).status).toBe(to);
  });

  test.each([
    ["resolved", "new"],
    ["acknowledged", "acknowledged"],
    ["new", "new"],
    ["acknowledged", "new"],
    ["resolved", "resolved"],
    ["resolved", "acknowledged"],
    ["resolved", "false_positive"],
    ["false_positive", "new"],
    ["false_positive", "acknowledged"],
    ["false_positive", "resolved"],
    ["false_positive", "false_positive"],
  ])("%s to %s is 409 transition_refused and changes nothing", async (from, to) => {
    const { alertId } = await seedIncident(config, ORG, { alertStatus: from });
    const revision = await revisionOf(alertId);
    const before = await untouched(alertId);
    const res = await change(alertId, { status: to, revision });
    expect(res.statusCode).toBe(409);
    expect(res.json()).toEqual({ error: "transition_refused" });
    expect(await untouched(alertId)).toEqual(before);
  });
});

test("a stale revision is 409 alert_changed, and the alert is unchanged", async () => {
  const { alertId } = await seedIncident(config, ORG);
  const stale = await revisionOf(alertId);
  expect((await change(alertId, { status: "acknowledged", revision: stale })).statusCode).toBe(200);
  const before = await untouched(alertId);
  const res = await change(alertId, { status: "resolved", revision: stale });
  expect(res.statusCode).toBe(409);
  expect(res.json()).toEqual({ error: "alert_changed" });
  expect(await untouched(alertId)).toEqual(before);
});

test("when the audit row cannot be written, 503, and the status and the history are unchanged", async () => {
  const { alertId } = await seedIncident(config, ORG);
  const revision = await revisionOf(alertId);
  const before = await untouched(alertId);
  await refuseAudit(pool, { targetId: alertId });
  try {
    const res = await change(alertId, { status: "acknowledged", revision });
    expect(res.statusCode).toBe(503);
  } finally {
    await allowAudit(pool, { targetId: alertId });
  }
  expect(await untouched(alertId)).toEqual(before);
});

test("an unknown id and another org's alert are 404 and change nothing", async () => {
  const other = await seedIncident(config, "dashapi-011-other");
  const before = await untouched(other.alertId);
  for (const id of [globalThis.crypto.randomUUID(), other.alertId]) {
    const res = await change(id, { status: "acknowledged", revision: "1" });
    expect(res.statusCode).toBe(404);
    expect(res.json()).toEqual({ error: "not_found" });
  }
  expect(await untouched(other.alertId)).toEqual(before);
});
