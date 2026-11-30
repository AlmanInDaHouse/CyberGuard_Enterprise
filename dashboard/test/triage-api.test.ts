// @vitest-environment node
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import { getAlerts } from "../src/lib/api/alerts";
import type { ApiClient } from "../src/lib/api/client";
import { DOWNLOADS, type DownloadApi, handleDownload } from "../src/lib/api/downloads";
import {
  getIncidentDetail,
  getIncidentEvents,
  getIncidentPlaybookExecutions,
  getIncidents,
} from "../src/lib/api/incidents";
import { getAssignableUsers } from "../src/lib/api/users";
import type { AuthApi } from "../src/lib/auth/api";
import { MUTATIONS, handleMutation } from "../src/lib/auth/mutations";

// SPEC-026 §Operational §9, phase 2, against the real api in-process (services/api's buildApp
// and app.inject over testcontainers, as dash_ac_001 and dash_ac_009 run it): the reads the
// triage pages make, the triage handlers (SC-F3-005's close, an assignee, an alert's status, a
// stale revision's 409), and the downloads, which stream the api's export and report.

const ORIGIN = "https://soc.example";
const SAME_ORIGIN = { origin: ORIGIN, host: "soc.example", "sec-fetch-site": "same-origin" };
// The login reads the single org of the MVP, `default` (SPEC-008 Amendment 2026-10-15, item 5):
// the users, and the incident they triage, are of it.
const ORG = "default";

const loadApi = (specifier: string) => import(specifier);

let stop: (() => Promise<void>) | undefined;
let close: (() => Promise<void>) | undefined;
let api: AuthApi;
let client: ApiClient;
let downloads: DownloadApi;
/** The actions of the audit rows written with outcome ok, in their order. */
let auditActions: () => Promise<string[]>;
const ids = { incident: "", alert: "", event: "", admin: "", analyst: "", viewer: "" };
/** Each role's browser cookies, and the session cookie a page's read sends. */
const browser: Record<string, { cookies: string; session: string }> = {};

beforeAll(async () => {
  const { startBackends } = await loadApi("@cyberguard/api/test/helpers/backends.js");
  const { buildServices } = await loadApi("@cyberguard/api/src/services.js");
  const { buildApp } = await loadApi("@cyberguard/api/src/app.js");
  const db = await loadApi("@cyberguard/api/test/helpers/db.js");
  const schema = await loadApi("@cyberguard/api/test/helpers/read-schema.js");
  const events = await loadApi("@cyberguard/api/test/helpers/events-schema.js");

  const backends = await startBackends();
  stop = backends.stop;
  const config = backends.config;

  const agentId = globalThis.crypto.randomUUID();
  ids.alert = globalThis.crypto.randomUUID();
  ids.incident = globalThis.crypto.randomUUID();
  ids.event = globalThis.crypto.randomUUID();
  await schema.ensureAgent(config, agentId, ORG);
  await schema.insertAlertRow(config, {
    alertId: ids.alert,
    agentId,
    orgId: ORG,
    sourceEvents: [ids.event],
  });
  await schema.insertIncidentRow(config, {
    incidentId: ids.incident,
    agentId,
    orgId: ORG,
    alertIds: [ids.alert],
  });
  await events.insertCgesEvent(config, {
    agentId,
    eventId: ids.event,
    orgId: ORG,
    time: "2026-06-05 10:00:00.000000000",
    processName: "powershell.exe",
  });

  for (const role of ["admin", "analyst", "viewer"] as const) {
    ids[role] = await db.insertUserDirect(config, {
      email: `${role}@dash-triage.test`,
      role,
      orgId: ORG,
    });
  }

  const services = await buildServices(config);
  const app = buildApp(services);
  await app.ready();
  close = async () => {
    await app.close();
    await services.close();
  };

  api = {
    async post(path, headers, body) {
      const res = await app.inject({ method: "POST", url: path, headers, payload: body });
      const sc = res.headers["set-cookie"];
      let parsed: unknown;
      try {
        parsed = res.json();
      } catch {
        parsed = undefined;
      }
      return {
        status: res.statusCode,
        setCookie: sc === undefined ? [] : Array.isArray(sc) ? sc : [String(sc)],
        body: parsed,
      };
    },
  };
  client = {
    async get(path, cookieHeader) {
      const res = await app.inject({
        method: "GET",
        url: path,
        headers: cookieHeader ? { cookie: cookieHeader } : {},
      });
      return { status: res.statusCode, body: res.statusCode === 200 ? res.json() : undefined };
    },
  };
  downloads = {
    async get(path, headers) {
      const res = await app.inject({ method: "GET", url: path, headers });
      const type = res.headers["content-type"];
      return new Response(res.rawPayload, {
        status: res.statusCode,
        headers: type === undefined ? {} : { "content-type": String(type) },
      });
    },
  };

  for (const role of ["admin", "analyst", "viewer"]) {
    const res = await api.post(
      "/v1/auth/login",
      { "content-type": "application/json" },
      JSON.stringify({
        email: `${role}@dash-triage.test`,
        password: db.DEFAULT_PASSWORD,
        totp_code: db.currentTotp(),
      }),
    );
    expect(res.status).toBe(200);
    const token = (res.setCookie[0] ?? "").split(";")[0]?.split("=")[1];
    const csrf = (res.body as { csrf_token: string }).csrf_token;
    browser[role] = {
      cookies: `__Host-cgsess=${token}; __Host-cgcsrf=${csrf}`,
      session: `cgsess=${token}`,
    };
  }

  auditActions = async () =>
    (await db.getAuditRows(config))
      .filter((row: { outcome: string }) => row.outcome === "ok")
      .map((row: { action: string }) => row.action);
});

afterAll(async () => {
  await close?.();
  await stop?.();
});

const post = (path: string, body: unknown, cookie: string) =>
  new Request(`${ORIGIN}${path}`, {
    method: "POST",
    headers: { ...SAME_ORIGIN, "content-type": "application/json", cookie },
    body: JSON.stringify(body),
  });

const revisionOf = async () => {
  const detail = await getIncidentDetail(client, browser.analyst?.session, ids.incident);
  if (!detail.ok) throw new Error("the incident is not readable");
  return detail.data;
};

describe("the triage pages' reads", () => {
  test("the incidents list by status, and the alerts list by status", async () => {
    const open = await getIncidents(client, browser.viewer?.session, { status: "open" });
    expect(open.ok && open.data.items.map((i) => i.incident_id)).toContain(ids.incident);
    const item = open.ok ? open.data.items.find((i) => i.incident_id === ids.incident) : undefined;
    expect(item?.revision).toMatch(/^[0-9]+$/);
    const resolved = await getIncidents(client, browser.viewer?.session, { status: "resolved" });
    expect(resolved.ok && resolved.data.items.map((i) => i.incident_id)).not.toContain(
      ids.incident,
    );
    const alerts = await getAlerts(client, browser.viewer?.session, { status: "new" });
    expect(alerts.ok && alerts.data.items.map((a) => a.alert_id)).toContain(ids.alert);
    const forged = await getAlerts(client, browser.viewer?.session, { cursor: "forged" });
    expect(forged).toEqual({ ok: false, reason: "bad_request" });
  });

  test("an incident's events and playbook records", async () => {
    const timeline = await getIncidentEvents(client, browser.viewer?.session, ids.incident);
    expect(timeline.ok && timeline.data.events.map((e) => e.event_id)).toEqual([ids.event]);
    const executions = await getIncidentPlaybookExecutions(
      client,
      browser.viewer?.session,
      ids.incident,
    );
    expect(executions).toEqual({
      ok: true,
      data: { incident_id: ids.incident, executions: [] },
    });
    const absent = globalThis.crypto.randomUUID();
    expect(await getIncidentEvents(client, browser.viewer?.session, absent)).toEqual({
      ok: false,
      reason: "not_found",
    });
  });

  test("the assignable users: the admin and the analyst, not the viewer", async () => {
    const users = await getAssignableUsers(client, browser.analyst?.session);
    expect(users.ok).toBe(true);
    if (!users.ok) return;
    expect(users.data.complete).toBe(true);
    expect(users.data.items.map((u) => u.email).sort()).toEqual([
      "admin@dash-triage.test",
      "analyst@dash-triage.test",
    ]);
    expect(await getAssignableUsers(client, browser.viewer?.session)).toEqual({
      ok: false,
      reason: "forbidden",
    });
  });
});

describe("the triage handlers against the api", () => {
  test("an analyst acknowledges, assigns and unassigns the incident, and a stale view is refused", async () => {
    const analyst = browser.analyst?.cookies ?? "";
    const before = await revisionOf();

    const acknowledged = await handleMutation(
      post(
        `/api/incidents/${ids.incident}/status`,
        { status: "acknowledged", revision: before.revision },
        analyst,
      ),
      api,
      MUTATIONS.incidentStatus,
      ids.incident,
    );
    expect(acknowledged.status).toBe(200);
    expect(((await acknowledged.json()) as { status: string }).status).toBe("acknowledged");

    // The page still holds the first revision: the api answers that the incident changed.
    const stale = await handleMutation(
      post(
        `/api/incidents/${ids.incident}/status`,
        { status: "contained", revision: before.revision },
        analyst,
      ),
      api,
      MUTATIONS.incidentStatus,
      ids.incident,
    );
    expect(stale.status).toBe(409);
    expect(await stale.json()).toEqual({ error: "incident_changed" });

    const assigned = await handleMutation(
      post(
        `/api/incidents/${ids.incident}/assignee`,
        { user_id: ids.admin, revision: (await revisionOf()).revision },
        analyst,
      ),
      api,
      MUTATIONS.incidentAssignee,
      ids.incident,
    );
    expect(assigned.status).toBe(200);
    expect(((await assigned.json()) as { assignee_email: string }).assignee_email).toBe(
      "admin@dash-triage.test",
    );

    const viewerAsAssignee = await handleMutation(
      post(
        `/api/incidents/${ids.incident}/assignee`,
        { user_id: ids.viewer, revision: (await revisionOf()).revision },
        analyst,
      ),
      api,
      MUTATIONS.incidentAssignee,
      ids.incident,
    );
    expect(viewerAsAssignee.status).toBe(400);
    expect(await viewerAsAssignee.json()).toEqual({ error: "invalid_assignee" });

    const unassigned = await handleMutation(
      post(
        `/api/incidents/${ids.incident}/assignee`,
        { user_id: null, revision: (await revisionOf()).revision },
        analyst,
      ),
      api,
      MUTATIONS.incidentAssignee,
      ids.incident,
    );
    expect(unassigned.status).toBe(200);
    expect(((await unassigned.json()) as { assigned_to: unknown }).assigned_to).toBeNull();

    const triage = (await auditActions()).filter((a) => a.startsWith("incident."));
    expect(triage).toEqual(["incident.status.change", "incident.assign", "incident.assign"]);
  });

  test("an analyst acknowledges the alert; a viewer's change is the api's 403", async () => {
    const detail = await revisionOf();
    const alert = detail.alerts.find((a) => a.alert_id === ids.alert);
    const res = await handleMutation(
      post(
        `/api/alerts/${ids.alert}/status`,
        { status: "acknowledged", revision: alert?.revision },
        browser.analyst?.cookies ?? "",
      ),
      api,
      MUTATIONS.alertStatus,
      ids.alert,
    );
    expect(res.status).toBe(200);
    expect(((await res.json()) as { status: string }).status).toBe("acknowledged");

    const refused = await handleMutation(
      post(
        `/api/incidents/${ids.incident}/status`,
        { status: "resolved", revision: (await revisionOf()).revision },
        browser.viewer?.cookies ?? "",
      ),
      api,
      MUTATIONS.incidentStatus,
      ids.incident,
    );
    expect(refused.status).toBe(403);
    expect(await refused.json()).toEqual({ error: "forbidden" });
  });
});

describe("the downloads against the api", () => {
  const get = (path: string, cookie: string) =>
    new Request(`${ORIGIN}${path}`, {
      method: "GET",
      headers: { cookie, "x-forwarded-for": "203.0.113.9" },
    });

  test("an analyst downloads the export and the report, each recorded", async () => {
    const analyst = browser.analyst?.cookies ?? "";
    const exported = await handleDownload(
      get(`/api/incidents/${ids.incident}/forensic-export`, analyst),
      downloads,
      DOWNLOADS.forensicExport,
      ids.incident,
    );
    expect(exported.status).toBe(200);
    expect(exported.headers.get("content-disposition")).toBe(
      `attachment; filename="incident-${ids.incident}-forensic-export.json"`,
    );
    const doc = (await exported.json()) as { chain_root: string; events: unknown[] };
    expect(doc.chain_root).toMatch(/^[0-9a-f]{64}$/);
    expect(doc.events).toHaveLength(1);

    const report = await handleDownload(
      get(`/api/incidents/${ids.incident}/report`, analyst),
      downloads,
      DOWNLOADS.report,
      ids.incident,
    );
    expect(report.status).toBe(200);
    expect(report.headers.get("content-type")).toBe("application/pdf");
    const pdf = new Uint8Array(await report.arrayBuffer());
    expect(new TextDecoder().decode(pdf.slice(0, 5))).toBe("%PDF-");

    const actions = await auditActions();
    expect(actions).toContain("forensic.export");
    expect(actions).toContain("forensic.report");
  });

  test("a viewer's download is the api's 403", async () => {
    const res = await handleDownload(
      get(`/api/incidents/${ids.incident}/report`, browser.viewer?.cookies ?? ""),
      downloads,
      DOWNLOADS.report,
      ids.incident,
    );
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ error: "forbidden" });
  });
});
