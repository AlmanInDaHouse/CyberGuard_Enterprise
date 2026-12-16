import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { buildTestApp, insertUserDirect, seedSession } from "./helpers/db.js";
import {
  deleteEvent,
  ensureCatalogRule,
  insertDetectionAlert,
  insertLogonEvent,
  insertSuppressionRow,
} from "./helpers/detection.js";
import { ensureAgent } from "./helpers/read-schema.js";

// suppressapi_ac_006 — SPEC-031 §Data contracts §4 and §5: the alerts' list leaves out a
// suppressed alert by default, holds both with `include` and the suppressed one alone with `only`,
// and refuses another value; each item carries `suppression_id`. An alert's detail answers its
// matched attributes and its suppression; for a logon alert, an analyst reads the user name from
// the event while it is kept, and a viewer reads its SID, `user_name` null and `withheld:
// ["user_name"]`. Another org's alert is not found.

const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `suppressapi-006-${PREFIX}`;
const RULE = `rule.suppressapi_006_${PREFIX}`;
const LOGON_RULE = `rule.suppressapi_006_logon_${PREFIX}`;
const SID = "S-1-5-21-3623811015-3361044348-30300820-1013";

type Role = "admin" | "analyst" | "viewer";

let apph: Awaited<ReturnType<typeof buildTestApp>>;
let config: Config;
let pool: pg.Pool;
let agent = "";
const token = (role: Role) => `tok-suppressapi006-${PREFIX}-${role}`;

function get(url: string, role: Role = "analyst") {
  return apph.app.inject({ method: "GET", url, cookies: { cgsess: token(role) } });
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = new pg.Pool({ connectionString: config.API_PG_URL });
  apph = await buildTestApp(config);
  for (const role of ["admin", "analyst", "viewer"] as Role[]) {
    const userId = await insertUserDirect(config, {
      email: `${role}-${PREFIX}@suppressapi006.test`,
      role,
      orgId: ORG,
    });
    await seedSession(config, { token: token(role), userId, role, orgId: ORG });
  }
  await ensureCatalogRule(config, { ruleId: RULE });
  await ensureCatalogRule(config, { ruleId: LOGON_RULE, classUid: 3002 });
  agent = globalThis.crypto.randomUUID();
  await ensureAgent(config, agent, ORG);
});
afterAll(async () => {
  await apph?.close();
  await pool?.end();
});

test("suppressapi_ac_006: the list leaves out a suppressed alert by default; include holds both, only the suppressed one", async () => {
  const suppression = await insertSuppressionRow(config, { orgId: ORG, ruleId: RULE });
  const plain = await insertDetectionAlert(config, { agentId: agent, orgId: ORG, ruleId: RULE });
  const marked = await insertDetectionAlert(config, {
    agentId: agent,
    orgId: ORG,
    ruleId: RULE,
    suppressionId: suppression,
  });
  const listed = async (query: string) => {
    const res = await get(`/v1/alerts?agent_id=${agent}${query}`);
    expect(res.statusCode, res.body).toBe(200);
    return res
      .json()
      .items.map((a: { alert_id: string; suppression_id: string | null }) => [
        a.alert_id,
        a.suppression_id,
      ])
      .sort();
  };
  expect(await listed("")).toEqual([[plain, null]]);
  expect(await listed("&suppressed=exclude")).toEqual([[plain, null]]);
  expect(await listed("&suppressed=include")).toEqual(
    [
      [plain, null],
      [marked, suppression],
    ].sort(),
  );
  expect(await listed("&suppressed=only")).toEqual([[marked, suppression]]);
  for (const query of ["suppressed=yes", "suppressed=only&suppressed=include"]) {
    const res = await get(`/v1/alerts?${query}`);
    expect(res.statusCode, query).toBe(400);
  }
  const res = await get(`/v1/alerts?agent_id=${agent}`);
  expect(res.headers["cache-control"]).toBe("no-store");
});

test("suppressapi_ac_006: an alert's detail answers its matched attributes and its suppression", async () => {
  const suppression = await insertSuppressionRow(config, {
    orgId: ORG,
    ruleId: RULE,
    image: "C:/Tools/tool.exe",
  });
  const event = globalThis.crypto.randomUUID();
  const id = await insertDetectionAlert(config, {
    agentId: agent,
    orgId: ORG,
    ruleId: RULE,
    suppressionId: suppression,
    sourceEvents: [event],
    matchFields: { image: "C:/Tools/tool.exe", parent_image: "C:/Windows/explorer.exe" },
  });
  const res = await get(`/v1/alerts/${id}`);
  expect(res.statusCode, res.body).toBe(200);
  expect(res.headers["cache-control"]).toBe("no-store");
  const body = res.json();
  expect(body).toMatchObject({
    alert_id: id,
    rule_id: RULE,
    status: "new",
    suppression_id: suppression,
    agent_id: agent,
    source_events: [event],
    match_fields: { image: "C:/Tools/tool.exe", parent_image: "C:/Windows/explorer.exe" },
    user_name: null,
    withheld: [],
  });
  expect(body.revision).toEqual(expect.any(String));
  expect(body.suppression).toMatchObject({
    suppression_id: suppression,
    rule_id: RULE,
    conditions: { image: "C:/Tools/tool.exe" },
    state: "active",
    alerts_suppressed: 1,
  });
  // An alert written before the migration has no matched attributes, and no suppression.
  const older = await insertDetectionAlert(config, {
    agentId: agent,
    orgId: ORG,
    ruleId: RULE,
    matchFields: null,
  });
  const old = (await get(`/v1/alerts/${older}`)).json();
  expect(old.match_fields).toBeNull();
  expect(old.suppression).toBeNull();
});

test("suppressapi_ac_006: a logon alert's user name is read from its event by an analyst, null once deleted; a viewer reads the SID alone", async () => {
  const event = globalThis.crypto.randomUUID();
  await insertLogonEvent(config, {
    orgId: ORG,
    agentId: agent,
    eventId: event,
    userUid: SID,
    userName: "alice",
  });
  const id = await insertDetectionAlert(config, {
    agentId: agent,
    orgId: ORG,
    ruleId: LOGON_RULE,
    sourceEvents: [event],
    matchFields: { user_uid: SID, src_ip: "10.1.2.3" },
  });
  const analyst = (await get(`/v1/alerts/${id}`, "analyst")).json();
  expect(analyst.user_name).toBe("alice");
  expect(analyst.withheld).toEqual([]);
  expect((await get(`/v1/alerts/${id}`, "admin")).json().user_name).toBe("alice");

  const viewer = (await get(`/v1/alerts/${id}`, "viewer")).json();
  expect(viewer.match_fields.user_uid).toBe(SID);
  expect(viewer.user_name).toBeNull();
  expect(viewer.withheld).toEqual(["user_name"]);
  expect(JSON.stringify(viewer)).not.toContain("alice");

  await deleteEvent(config, event);
  const gone = (await get(`/v1/alerts/${id}`, "analyst")).json();
  expect(gone.user_name).toBeNull();
  expect(gone.match_fields.user_uid).toBe(SID);
});

test("suppressapi_ac_006: another org's alert, an unknown one and a malformed id answer 404", async () => {
  const otherAgent = globalThis.crypto.randomUUID();
  await ensureAgent(config, otherAgent, `${ORG}-other`);
  const foreign = await insertDetectionAlert(config, {
    agentId: otherAgent,
    orgId: `${ORG}-other`,
    ruleId: RULE,
  });
  for (const id of [foreign, globalThis.crypto.randomUUID(), "not-a-uuid"]) {
    const res = await get(`/v1/alerts/${id}`);
    expect(res.statusCode, id).toBe(404);
  }
});
