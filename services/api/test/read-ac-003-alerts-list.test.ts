import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { buildTestApp, seedSession } from "./helpers/db.js";
import { ensureAgent, insertAlertRow, insertIncidentRow } from "./helpers/read-schema.js";
import { request, signedIn } from "./helpers/response.js";

// read_ac_003 — GET /v1/alerts returns the alert list.
//
// An alert is seeded into the REAL table and the session is valid. Expected: 200
// with items[] of the documented AlertListItem shape. Since the Amendment 2026-12-27 an item
// also names its computer and the events it cites, and no other answer about an alert gains them.

let apph: Awaited<ReturnType<typeof buildTestApp>>;
let config: Config;

/** What every answer about an alert has (SPEC-009 §Data contracts §2, SPEC-026, SPEC-031). */
const RESOLVED = [
  "alert_id",
  "cg_mitre",
  "event_time",
  "final_score",
  "revision",
  "rule_id",
  "severity_id",
  "status",
  "suppression_id",
  "title",
];

beforeAll(async () => {
  config = inject("apiConfig");
  apph = await buildTestApp(config);
});
afterAll(async () => {
  await apph?.close();
});

test("alerts list returns items", async () => {
  const org = "read-ac-003";
  const agentId = globalThis.crypto.randomUUID();
  await ensureAgent(config, agentId, org);
  await insertAlertRow(config, { alertId: globalThis.crypto.randomUUID(), agentId, orgId: org });
  await seedSession(config, {
    token: "tok-read-ac003",
    userId: globalThis.crypto.randomUUID(),
    role: "viewer",
    orgId: org,
  });

  const res = await apph.app.inject({
    method: "GET",
    url: "/v1/alerts",
    cookies: { cgsess: "tok-read-ac003" },
  });
  // Expected: 200 with the alert items.
  expect(res.statusCode).toBe(200);
  const body = res.json();
  expect(Array.isArray(body.items)).toBe(true);
  expect(body.items.length).toBeGreaterThanOrEqual(1);
});

test("read_ac_003 (Amendment 2026-12-27): an item names its computer and the events it cites, in their order, and a built-in rule's cites none", async () => {
  const org = `read-ac-003-events-${globalThis.crypto.randomUUID().slice(0, 8)}`;
  const agents = [globalThis.crypto.randomUUID(), globalThis.crypto.randomUUID()] as const;
  for (const id of agents) await ensureAgent(config, id, org);
  // As many as an alert cites (SPEC-034), and in no order of their own.
  const events = Array.from({ length: 20 }, () => globalThis.crypto.randomUUID());
  const cited = globalThis.crypto.randomUUID();
  const silent = globalThis.crypto.randomUUID();
  await insertAlertRow(config, {
    alertId: cited,
    agentId: agents[0],
    orgId: org,
    sourceEvents: events,
  });
  await insertAlertRow(config, {
    alertId: silent,
    agentId: agents[1],
    orgId: org,
    ruleId: "cg.agent_silent",
    sourceEvents: [],
  });

  const viewer = await signedIn(config, org, "viewer");
  const res = await request(apph.app, viewer, "GET", "/v1/alerts");
  expect(res.statusCode, res.body).toBe(200);
  const { items } = res.json() as { items: Record<string, unknown>[] };
  expect(Object.fromEntries(items.map((i) => [i.alert_id, [i.agent_id, i.source_events]]))).toEqual(
    { [cited]: [agents[0], events], [silent]: [agents[1], []] },
  );
  for (const item of items) {
    expect(Object.keys(item).sort()).toEqual([...RESOLVED, "agent_id", "source_events"].sort());
  }
});

test("read_ac_003 (Amendment 2026-12-27): an incident's alerts and the answer of a status change keep the members they had", async () => {
  const org = `read-ac-003-others-${globalThis.crypto.randomUUID().slice(0, 8)}`;
  const agentId = globalThis.crypto.randomUUID();
  const alertId = globalThis.crypto.randomUUID();
  const incidentId = globalThis.crypto.randomUUID();
  await ensureAgent(config, agentId, org);
  await insertAlertRow(config, { alertId, agentId, orgId: org });
  await insertIncidentRow(config, { incidentId, agentId, orgId: org, alertIds: [alertId] });
  const analyst = await signedIn(config, org, "analyst");

  const detail = await request(apph.app, analyst, "GET", `/v1/incidents/${incidentId}`);
  expect(detail.statusCode, detail.body).toBe(200);
  const [alert, ...more] = (detail.json() as { alerts: Record<string, unknown>[] }).alerts;
  expect(more).toEqual([]);
  expect(Object.keys(alert ?? {}).sort()).toEqual(RESOLVED);

  const changed = await request(apph.app, analyst, "POST", `/v1/alerts/${alertId}/status`, {
    status: "acknowledged",
    revision: alert?.revision,
  });
  expect(changed.statusCode, changed.body).toBe(200);
  expect(Object.keys(changed.json()).sort()).toEqual(RESOLVED);
});
