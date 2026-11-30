// @vitest-environment node
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import { getAuditLog, getTriageHistory } from "../src/lib/api/audit";
import type { ApiClient } from "../src/lib/api/client";

// SPEC-026 §Operational §9, phase 4, against the real api in-process (services/api's buildApp
// and app.inject over testcontainers, as dash_ac_001 runs it): the audit view's reads (SC-F3-006,
// who closed it), by the users of the org `default`, signed in through the api's login. Each
// read is recorded; the client passes the headers the page gives it.

const ORG = "default";
const loadApi = (specifier: string) => import(specifier);

let stop: (() => Promise<void>) | undefined;
let close: (() => Promise<void>) | undefined;
let client: ApiClient;
/** The headers each read sent, in their order. */
const sent: Record<string, string>[] = [];
const sessions: Record<string, string> = {};
const ids = { admin: "" };

beforeAll(async () => {
  const { startBackends } = await loadApi("@cyberguard/api/test/helpers/backends.js");
  const { buildServices } = await loadApi("@cyberguard/api/src/services.js");
  const { buildApp } = await loadApi("@cyberguard/api/src/app.js");
  const db = await loadApi("@cyberguard/api/test/helpers/db.js");

  const backends = await startBackends();
  stop = backends.stop;
  const config = backends.config;
  for (const role of ["admin", "analyst"] as const) {
    const id = await db.insertUserDirect(config, {
      email: `${role}@dash-audit.test`,
      role,
      orgId: ORG,
    });
    if (role === "admin") ids.admin = id;
  }

  const services = await buildServices(config);
  const app = buildApp(services);
  await app.ready();
  close = async () => {
    await app.close();
    await services.close();
  };
  client = {
    async get(path, cookieHeader, forwarded = {}) {
      const headers = { ...forwarded, ...(cookieHeader ? { cookie: cookieHeader } : {}) };
      sent.push(headers);
      const res = await app.inject({ method: "GET", url: path, headers });
      return { status: res.statusCode, body: res.statusCode === 200 ? res.json() : undefined };
    },
  };

  for (const role of ["admin", "analyst"]) {
    const res = await app.inject({
      method: "POST",
      url: "/v1/auth/login",
      headers: { "content-type": "application/json" },
      payload: {
        email: `${role}@dash-audit.test`,
        password: db.DEFAULT_PASSWORD,
        totp_code: db.currentTotp(),
      },
    });
    expect(res.statusCode).toBe(200);
    const sc = res.headers["set-cookie"];
    const first = Array.isArray(sc) ? sc[0] : String(sc);
    sessions[role] = `cgsess=${(first ?? "").split(";")[0]?.split("=")[1]}`;
  }
});

afterAll(async () => {
  await close?.();
  await stop?.();
});

describe("the audit view's reads against the api", () => {
  test("an admin reads the audit log: the logins, and the read's own row first", async () => {
    const read = await getAuditLog(client, sessions.admin, {}, {});
    expect(read.ok).toBe(true);
    const items = read.ok ? read.data.items : [];
    expect(items[0]).toMatchObject({
      action: "audit.read",
      user_id: ids.admin,
      user_email: "admin@dash-audit.test",
      detail: { view: "audit_log" },
    });
    expect(items.map((i) => i.action)).toContain("auth.login.ok");
  });

  test("the filters reach the api; a cursor it did not issue is a 400", async () => {
    const read = await getAuditLog(client, sessions.admin, {}, { action: "auth.login.ok" });
    expect(read.ok && read.data.items.every((i) => i.action === "auth.login.ok")).toBe(true);
    expect(read.ok ? read.data.items.length : 0).toBeGreaterThanOrEqual(2);
    expect(await getAuditLog(client, sessions.admin, {}, { cursor: "forged" })).toEqual({
      ok: false,
      reason: "bad_request",
    });
  });

  test("an admin reads the triage history; an analyst's reads are forbidden", async () => {
    const history = await getTriageHistory(client, sessions.admin, {}, { object_kind: "incident" });
    expect(history).toEqual({ ok: true, data: { items: [], next_cursor: null } });
    expect(await getAuditLog(client, sessions.analyst, {}, {})).toEqual({
      ok: false,
      reason: "forbidden",
    });
    expect(await getTriageHistory(client, sessions.analyst, {}, {})).toEqual({
      ok: false,
      reason: "forbidden",
    });
  });

  test("the client sends the session cookie and the forwarded address it is given", async () => {
    sent.length = 0;
    await getAuditLog(client, sessions.admin, { "x-forwarded-for": "198.51.100.4" }, {});
    expect(sent).toEqual([{ "x-forwarded-for": "198.51.100.4", cookie: sessions.admin }]);
  });
});
