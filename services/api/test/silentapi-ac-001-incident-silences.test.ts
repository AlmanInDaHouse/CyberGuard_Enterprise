import type pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { buildTestApp } from "./helpers/db.js";
import { seedIncident, suitePool } from "./helpers/overview.js";
import { type Principal, request, signedIn } from "./helpers/response.js";
import { type Raised, seedAgent, seedRaised, seedSilence } from "./helpers/silence.js";

// silentapi_ac_001, a group's agents — SPEC-036 Amendment 2026-12-25 §5: the incident of a group
// lists its agents. `GET /v1/incidents/:id/silences` answers them, those still away first, each
// with its name, since when it was silent and how that ended, with how many there are and how many
// are still away. It is an admin's and an analyst's, as the agents are (SPEC-026 §Operational §1).

const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `silentapi-001-group-${PREFIX}`;
const OTHER = `silentapi-001-group-other-${PREFIX}`;

let config: Config;
let pool: pg.Pool;
let apph: Awaited<ReturnType<typeof buildTestApp>>;
let admin: Principal;
let analyst: Principal;
let viewer: Principal;

const read = (who: Principal, incidentId: string) =>
  request(apph.app, who, "GET", `/v1/incidents/${incidentId}/silences`);

/** An incident raised for `hosts`, the first of them its own agent; their ids. */
async function group(orgId: string, hosts: (string | null)[]): Promise<[Raised, string[]]> {
  const ids: string[] = [];
  for (const hostname of hosts) {
    ids.push(await seedAgent(pool, { orgId, hostname, lastSeen: "2026-12-24T08:00:00.000Z" }));
  }
  const raised = await seedRaised(pool, {
    orgId,
    agentId: ids[0] as string,
    title: `${ids.length} agents stopped reporting at once`,
  });
  return [raised, ids];
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = suitePool(config);
  apph = await buildTestApp(config);
  admin = await signedIn(config, ORG, "admin");
  analyst = await signedIn(config, ORG, "analyst");
  viewer = await signedIn(config, ORG, "viewer");
});
afterAll(async () => {
  await apph?.close();
  await pool?.end();
});

describe("silentapi_ac_001 — the agents of a silence's incident", () => {
  test("every agent, those still away first, with its name, its silence and how it ended", async () => {
    const [raised, ids] = await group(ORG, ["SRV-1", "WS-2", null]);
    const [first, second, third] = ids as [string, string, string];
    const of = { orgId: ORG, raised };
    await seedSilence(pool, {
      ...of,
      agentId: first,
      since: "2026-12-24T08:00:00.000Z",
      until: "2026-12-24T09:00:00.000Z",
      ended: "reached_again",
    });
    await seedSilence(pool, {
      ...of,
      agentId: second,
      since: "2026-12-24T08:00:10.000Z",
      until: "2026-12-24T09:01:00.000Z",
      ended: "windows_started",
      afterAlert: true,
    });
    await seedSilence(pool, { ...of, agentId: third, since: "2026-12-24T08:00:20.000Z" });
    // Another silence of an agent of the group's, with no part in the incident.
    await seedSilence(pool, { orgId: ORG, agentId: first, since: "2026-12-25T08:00:00.000Z" });

    const both = {
      leaving: null,
      alert_id: raised.alertId,
      incident_id: raised.incidentId,
    };
    for (const who of [admin, analyst]) {
      const res = await read(who, raised.incidentId);
      expect(res.statusCode, res.body).toBe(200);
      expect(res.headers["cache-control"]).toBe("no-store");
      expect(res.json()).toEqual({
        incident_id: raised.incidentId,
        total: 3,
        away: 1,
        silences: [
          {
            ...both,
            agent_id: third,
            hostname: null,
            silent_since: "2026-12-24T08:00:20.000Z",
            resumed_at: null,
            ended: null,
            after_alert: false,
          },
          {
            ...both,
            agent_id: first,
            hostname: "SRV-1",
            silent_since: "2026-12-24T08:00:00.000Z",
            resumed_at: "2026-12-24T09:00:00.000Z",
            ended: "reached_again",
            after_alert: false,
          },
          {
            ...both,
            agent_id: second,
            hostname: "WS-2",
            silent_since: "2026-12-24T08:00:10.000Z",
            resumed_at: "2026-12-24T09:01:00.000Z",
            ended: "windows_started",
            after_alert: true,
          },
        ],
      });
    }
  });

  test("a group of 201 answers 200 of them, and counts them all", async () => {
    const org = `${ORG}-big`;
    const who = await signedIn(config, org);
    const [raised, [agentId]] = await group(org, ["SRV-BIG"]);
    await pool.query(
      `INSERT INTO ingest.agents (agent_id, org_id, pubkey, cert_pem, expires_at)
       SELECT gen_random_uuid(), $1, '\\x00', 'c', now() + interval '1 day'
         FROM generate_series(1, 200)`,
      [org],
    );
    await pool.query(
      `INSERT INTO ingest.agent_silences (agent_id, silent_since, org_id, alert_id, incident_id)
       SELECT agent_id, timestamptz '2026-12-24T08:00:00Z'
                          - (agent_id = $4)::int * interval '1 minute', org_id, $2, $3
         FROM ingest.agents WHERE org_id = $1`,
      [org, raised.alertId, raised.incidentId, agentId],
    );
    const res = await read(who, raised.incidentId);
    const body = res.json() as { total: number; away: number; silences: { agent_id: string }[] };
    expect([body.total, body.away, body.silences.length]).toEqual([201, 201, 200]);
    expect(body.silences[0]?.agent_id).toBe(agentId);
  });

  test("an incident of a rule file has none", async () => {
    const agentId = await seedAgent(pool, { orgId: ORG });
    const id = await seedIncident(pool, { orgId: ORG, agentId, createdAt: "now()" });
    const res = await read(analyst, id);
    expect(res.statusCode, res.body).toBe(200);
    expect(res.json()).toEqual({ incident_id: id, total: 0, away: 0, silences: [] });
  });

  test("another org's incident, one that is not there and an id that is no UUID answer 404", async () => {
    const [raised, [agentId]] = await group(OTHER, ["SRV-OTHER"]);
    await seedSilence(pool, {
      orgId: OTHER,
      agentId: agentId as string,
      since: "2026-12-24T08:00:00.000Z",
      raised,
    });
    for (const id of [raised.incidentId, globalThis.crypto.randomUUID(), "not-a-uuid"]) {
      const res = await read(analyst, id);
      expect(res.statusCode, res.body).toBe(404);
      expect(res.json()).toEqual({ error: "not_found" });
    }
  });

  // Second Amendment 2026-12-25, point 10: a viewer reads how many they are, and not which.
  test("a viewer reads the group's number in the incident's title, and no agent but the incident's", async () => {
    const [raised, ids] = await group(ORG, ["SRV-9", "WS-10", "WS-11"]);
    for (const agentId of ids) {
      await seedSilence(pool, {
        orgId: ORG,
        agentId,
        since: "2026-12-24T08:00:00.000Z",
        raised,
      });
    }
    const res = await read(viewer, raised.incidentId);
    expect(res.statusCode, res.body).toBe(403);
    expect(res.json()).toEqual({ error: "forbidden" });

    const title = "3 agents stopped reporting at once";
    const detail = await request(apph.app, viewer, "GET", `/v1/incidents/${raised.incidentId}`);
    expect(detail.statusCode, detail.body).toBe(200);
    expect(detail.json()).toMatchObject({ title, alerts: [{ title }] });
    const list = await request(apph.app, viewer, "GET", "/v1/incidents?limit=200");
    const items = (list.json() as { items: { incident_id: string; title: string }[] }).items;
    expect(items.find((i) => i.incident_id === raised.incidentId)?.title).toBe(title);
    for (const body of [detail.body, list.body]) {
      for (const hidden of ["SRV-9", "WS-10", "WS-11", ...ids.slice(1)]) {
        expect(body).not.toContain(hidden);
      }
    }
  });

  test("a request without a session answers 401", async () => {
    const [raised] = await group(ORG, ["SRV-12"]);
    const none = await apph.app.inject({
      method: "GET",
      url: `/v1/incidents/${raised.incidentId}/silences`,
    });
    expect(none.statusCode).toBe(401);
  });
});
