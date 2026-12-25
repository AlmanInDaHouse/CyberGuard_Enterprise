// @vitest-environment node
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import { getAgent, getAgents } from "../src/lib/api/agents";
import type { ApiClient } from "../src/lib/api/client";
import { getIncidentSilences } from "../src/lib/api/incidents";
import { getOverview } from "../src/lib/api/overview";
import { agentsAtOnce, builtInTitle } from "../src/lib/api/silence";
import type { AuthApi } from "../src/lib/auth/api";
import { MUTATIONS, handleMutation } from "../src/lib/auth/mutations";

// silentdash_ac_001, against the real api in-process (as dash_ac_001 and responsedash_ac_004 run
// it): the mark's handler takes true, false and null and nothing else, and the pages' reads hold
// the shapes the components show. The built-in rules' titles are held to ingest's own.

const ORIGIN = "https://soc.example";
const ORG = "silentdash-001";
const loadApi = (specifier: string) => import(specifier);

let stop: (() => Promise<void>) | undefined;
let close: (() => Promise<void>) | undefined;
let api: AuthApi;
let client: ApiClient;
let sent = 0;
const ids = { server: "", laptop: "", other: "", incident: "", alert: "" };
const tokens: Record<string, string> = {};

beforeAll(async () => {
  const { startBackends } = await loadApi("@cyberguard/api/test/helpers/backends.js");
  const { buildServices } = await loadApi("@cyberguard/api/src/services.js");
  const { buildApp } = await loadApi("@cyberguard/api/src/app.js");
  const response = await loadApi("@cyberguard/api/test/helpers/response.js");
  const silence = await loadApi("@cyberguard/api/test/helpers/silence.js");

  const backends = await startBackends();
  stop = backends.stop;
  const services = await buildServices(backends.config);
  const app = buildApp(services);
  await app.ready();
  close = async () => {
    await app.close();
    await services.close();
  };

  const hour = "now() - interval '1 hour'";
  ids.server = await silence.seedAgent(services.pg, {
    orgId: ORG,
    hostname: "SRV-1",
    hostKind: "server",
    lastSeen: hour,
  });
  ids.laptop = await silence.seedAgent(services.pg, {
    orgId: ORG,
    hostname: "WS-2",
    hostKind: "workstation",
    lastSeen: hour,
    leaving: "suspend",
  });
  ids.other = await silence.seedAgent(services.pg, { orgId: `${ORG}-other` });
  const raised = await silence.seedRaised(services.pg, { orgId: ORG, agentId: ids.server });
  ids.incident = raised.incidentId;
  ids.alert = raised.alertId;
  await silence.seedSilence(services.pg, {
    orgId: ORG,
    agentId: ids.server,
    since: "2026-12-24T08:00:00.000Z",
    until: "2026-12-24T09:00:00.000Z",
    ended: "reached_again",
    raised,
  });
  for (const role of ["admin", "analyst", "viewer"]) {
    tokens[role] = (await response.signedIn(backends.config, ORG, role)).token;
  }

  api = {
    async post(path, headers, body) {
      sent += 1;
      const res = await app.inject({ method: "POST", url: path, headers, payload: body });
      return { status: res.statusCode, setCookie: [], body: res.body ? res.json() : undefined };
    },
  };
  client = {
    async get(path, cookieHeader) {
      const res = await app.inject({
        method: "GET",
        url: path,
        headers: cookieHeader ? { cookie: cookieHeader } : {},
      });
      return { status: res.statusCode, body: res.json() };
    },
  };
});
afterAll(async () => {
  await close?.();
  await stop?.();
});

const session = (role: string) => `cgsess=${tokens[role]}`;

/** The mark's handler as `role`'s browser calls it. */
const mark = (body: unknown, agentId = ids.server, role = "admin") =>
  handleMutation(
    new Request(`${ORIGIN}/api/agents/${agentId}/always-on`, {
      method: "POST",
      headers: {
        origin: ORIGIN,
        host: "soc.example",
        "sec-fetch-site": "same-origin",
        "content-type": "application/json",
        cookie: `__Host-cgsess=${tokens[role]}; __Host-cgcsrf=csrf-${tokens[role]}`,
      },
      body: JSON.stringify(body),
    }),
    api,
    MUTATIONS.agentAlwaysOn,
    agentId,
  );

describe("silentdash_ac_001 — the mark through the handler", () => {
  test("true, false and null reach the agent, whose page reads them back", async () => {
    for (const always_on of [true, false, null]) {
      const res = await mark({ always_on });
      expect(res.status).toBe(204);
      expect(res.headers.get("cache-control")).toBe("no-store");
      const agent = await getAgent(client, session("analyst"), ids.server);
      expect(agent.ok && agent.data.always_on).toBe(always_on);
    }
  });

  test("anything else is 400 and does not reach the api", async () => {
    const before = sent;
    for (const body of [
      {},
      { always_on: "true" },
      { always_on: 1 },
      { always_on: [true] },
      { always_on: true, reason: "a till" },
    ]) {
      const res = await mark(body);
      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({ error: "bad_request" });
    }
    expect(sent).toBe(before);
  });

  test("an analyst's is the api's 403, another org's agent its 404", async () => {
    expect((await mark({ always_on: true }, ids.server, "analyst")).status).toBe(403);
    expect((await mark({ always_on: true }, ids.other)).status).toBe(404);
  });
});

describe("silentdash_ac_001 — what the pages read", () => {
  test("a built-in rule's title, and the number a group's starts with, as ingest writes them", async () => {
    const { AGENT_SILENT, AGENT_STOPPED } = await loadApi(
      new URL("../../services/ingest/src/silence/rules.ts", import.meta.url).href,
    );
    for (const rule of [AGENT_SILENT, AGENT_STOPPED]) {
      expect(builtInTitle(rule.id)).toBe(rule.title);
      expect(agentsAtOnce(rule.title)).toBe(1);
      for (const n of [5, 150]) expect(agentsAtOnce(rule.titleOf(n))).toBe(n);
    }
  });

  test("the list and an agent's page: presence, kind, and the silences on the page alone", async () => {
    const list = await getAgents(client, session("analyst"), {});
    const items = list.ok ? list.data.items : [];
    expect(Object.fromEntries(items.map((a) => [a.hostname, [a.presence, a.host_kind]]))).toEqual({
      "SRV-1": ["silent", "server"],
      "WS-2": ["asleep", "workstation"],
    });
    const agent = await getAgent(client, session("analyst"), ids.server);
    expect(agent.ok && agent.data.silences).toEqual([
      {
        silent_since: "2026-12-24T08:00:00.000Z",
        resumed_at: "2026-12-24T09:00:00.000Z",
        ended: "reached_again",
        leaving: null,
        after_alert: false,
        alert_id: ids.alert,
        incident_id: ids.incident,
      },
    ]);
  });

  test("an incident's agents; a viewer's read is a part the page does without", async () => {
    const read = await getIncidentSilences(client, session("analyst"), ids.incident);
    expect(read).toEqual({
      ok: true,
      data: {
        incident_id: ids.incident,
        total: 1,
        away: 0,
        silences: [
          expect.objectContaining({
            agent_id: ids.server,
            hostname: "SRV-1",
            ended: "reached_again",
          }),
        ],
      },
    });
    expect(await getIncidentSilences(client, session("viewer"), ids.incident)).toEqual({
      ok: false,
      reason: "unavailable",
    });
  });

  test("the overview counts the silent agents, and those that had announced it", async () => {
    const overview = await getOverview(client, session("viewer"), {});
    expect(overview.ok && overview.data.agents).toMatchObject({ silent: 2, silent_announced: 1 });
  });
});
