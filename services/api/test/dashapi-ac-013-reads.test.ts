import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { buildTestApp, insertUserDirect, seedSession } from "./helpers/db.js";
import { norm, pdfText } from "./helpers/pdf.js";
import { seedIncident } from "./helpers/triage.js";

// dashapi_ac_013 (SPEC-026 §Data contracts §3, *the read routes' additions*) — an incident's
// detail and list item and an alert carry a `revision`, the decimal count of microseconds since
// 1970 of the row's `updated_at`, that a triage write accepts; an incident's detail and its report
// carry `assignee_email`, the email of the user `assigned_to` names in the org, or null.

const ORG = "dashapi-013";
const ANALYST = "tok-dashapi013-analyst";

let apph: Awaited<ReturnType<typeof buildTestApp>>;
let config: Config;
let pool: pg.Pool;
let analyst = "";

function get(url: string) {
  return apph.app.inject({ method: "GET", url, cookies: { cgsess: ANALYST } });
}

function post(url: string, payload: Record<string, unknown>) {
  return apph.app.inject({
    method: "POST",
    url,
    cookies: { cgsess: ANALYST },
    headers: { "x-csrf-token": `csrf-${ANALYST}` },
    payload,
  });
}

async function micros(table: "incidents" | "alerts", id: string): Promise<string> {
  const key = table === "incidents" ? "incident_id" : "alert_id";
  const r = await pool.query<{ m: string }>(
    `SELECT (extract(epoch FROM updated_at) * 1000000)::bigint::text AS m
       FROM ingest.${table} WHERE ${key} = $1`,
    [id],
  );
  return r.rows[0]?.m ?? "";
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = new pg.Pool({ connectionString: config.API_PG_URL });
  apph = await buildTestApp(config);
  analyst = await insertUserDirect(config, {
    email: "analyst@dashapi013.test",
    role: "analyst",
    orgId: ORG,
  });
  await seedSession(config, { token: ANALYST, userId: analyst, role: "analyst", orgId: ORG });
});
afterAll(async () => {
  await apph?.close();
  await pool?.end();
});

test("the incidents list item and the detail carry the incident's revision, which a status change accepts", async () => {
  const { incidentId, alertId } = await seedIncident(config, ORG);
  const list = await get("/v1/incidents?limit=200");
  expect(list.statusCode).toBe(200);
  const item = (list.json() as { items: { incident_id: string; revision?: unknown }[] }).items.find(
    (i) => i.incident_id === incidentId,
  );
  expect(item?.revision).toBe(await micros("incidents", incidentId));
  const detail = (await get(`/v1/incidents/${incidentId}`)).json() as {
    revision: string;
    alerts: { alert_id: string; revision?: unknown }[];
  };
  expect(detail.revision).toBe(item?.revision);
  expect(detail.alerts.find((a) => a.alert_id === alertId)?.revision).toBe(
    await micros("alerts", alertId),
  );
  const res = await post(`/v1/incidents/${incidentId}/status`, {
    status: "acknowledged",
    revision: item?.revision as string,
  });
  expect(res.statusCode, res.body).toBe(200);
});

test("an alert of the alerts list carries its revision, which an alert's status change accepts", async () => {
  const { alertId } = await seedIncident(config, ORG);
  const list = await get("/v1/alerts?limit=200");
  const item = (list.json() as { items: { alert_id: string; revision?: unknown }[] }).items.find(
    (a) => a.alert_id === alertId,
  );
  expect(item?.revision).toBe(await micros("alerts", alertId));
  const res = await post(`/v1/alerts/${alertId}/status`, {
    status: "acknowledged",
    revision: item?.revision as string,
  });
  expect(res.statusCode, res.body).toBe(200);
});

test("the detail's assignee_email is the email of the org's user it names, or null", async () => {
  const elsewhere = await insertUserDirect(config, {
    email: "elsewhere@dashapi013-other.test",
    role: "analyst",
    orgId: "dashapi-013-other",
  });
  const cases: [string | null, string | null][] = [
    [analyst, "analyst@dashapi013.test"],
    [elsewhere, null],
    [globalThis.crypto.randomUUID(), null],
    [null, null],
  ];
  for (const [assignedTo, email] of cases) {
    const { incidentId } = await seedIncident(config, ORG, { assignedTo });
    const detail = (await get(`/v1/incidents/${incidentId}`)).json() as {
      assigned_to: string | null;
      assignee_email?: unknown;
    };
    expect(detail.assigned_to).toBe(assignedTo);
    expect(detail.assignee_email).toBe(email);
  }
});

test("the report's header carries the assignee's email", async () => {
  const { incidentId } = await seedIncident(config, ORG, { assignedTo: analyst });
  const res = await get(`/v1/incidents/${incidentId}/report`);
  expect(res.statusCode, res.body).toBe(200);
  expect(norm(await pdfText(res.rawPayload))).toContain(
    norm("Assigned to: analyst@dashapi013.test"),
  );
});
