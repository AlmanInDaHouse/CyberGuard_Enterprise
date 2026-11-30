// @vitest-environment node
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import { getAgents } from "../src/lib/api/agents";
import type { ApiClient } from "../src/lib/api/client";
import type { AuthApi } from "../src/lib/auth/api";
import { MUTATIONS, handleMutation } from "../src/lib/auth/mutations";

// SPEC-026 §Operational §9, phase 3, against the real api in-process (services/api's buildApp
// and app.inject over testcontainers, as dash_ac_001 and dash_ac_009 run it): the reads the
// agents' page makes and its revocation handler (SC-F3-004, a stolen laptop), by the users of
// the org `default`, signed in through the api's login.

const ORIGIN = "https://soc.example";
const SAME_ORIGIN = { origin: ORIGIN, host: "soc.example", "sec-fetch-site": "same-origin" };
// The login reads the single org of the MVP, `default` (SPEC-008 Amendment 2026-10-15, item 5):
// the users, and the agents they read, are of it.
const ORG = "default";

const loadApi = (specifier: string) => import(specifier);

let stop: (() => Promise<void>) | undefined;
let close: (() => Promise<void>) | undefined;
let api: AuthApi;
let client: ApiClient;
/** The audit rows written with outcome ok: their action and user. */
let auditRows: () => Promise<{ action: string; user_id: string | null }[]>;
const ids = { agent: "", other: "", admin: "", analyst: "", viewer: "" };
/** Each role's browser cookies, and the session cookie a page's read sends. */
const browser: Record<string, { cookies: string; session: string }> = {};

beforeAll(async () => {
  const { startBackends } = await loadApi("@cyberguard/api/test/helpers/backends.js");
  const { buildServices } = await loadApi("@cyberguard/api/src/services.js");
  const { buildApp } = await loadApi("@cyberguard/api/src/app.js");
  const db = await loadApi("@cyberguard/api/test/helpers/db.js");
  const schema = await loadApi("@cyberguard/api/test/helpers/read-schema.js");

  const backends = await startBackends();
  stop = backends.stop;
  const config = backends.config;

  ids.agent = globalThis.crypto.randomUUID();
  ids.other = globalThis.crypto.randomUUID();
  await schema.ensureAgent(config, ids.agent, ORG);
  await schema.ensureAgent(config, ids.other, "dash-fleet-other");

  for (const role of ["admin", "analyst", "viewer"] as const) {
    ids[role] = await db.insertUserDirect(config, {
      email: `${role}@dash-fleet.test`,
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

  for (const role of ["admin", "analyst", "viewer"]) {
    const res = await api.post(
      "/v1/auth/login",
      { "content-type": "application/json" },
      JSON.stringify({
        email: `${role}@dash-fleet.test`,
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

  auditRows = async () =>
    (await db.getAuditRows(config))
      .filter((row: { outcome: string }) => row.outcome === "ok")
      .map((row: { action: string; user_id: string | null }) => ({
        action: row.action,
        user_id: row.user_id,
      }));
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

const revoke = (role: string, agentId: string, reason: string) =>
  handleMutation(
    post(`/api/agents/${agentId}/revoke`, { reason }, browser[role]?.cookies ?? ""),
    api,
    MUTATIONS.agentRevoke,
    agentId,
  );

describe("the agents' page against the api", () => {
  test("an admin and an analyst read the org's agents; a viewer's read is forbidden", async () => {
    for (const role of ["admin", "analyst"]) {
      const read = await getAgents(client, browser[role]?.session, {});
      expect(read.ok && read.data.items.map((a) => a.agent_id)).toEqual([ids.agent]);
    }
    expect(await getAgents(client, browser.viewer?.session, {})).toEqual({
      ok: false,
      reason: "forbidden",
    });
    expect(await getAgents(client, browser.analyst?.session, { cursor: "forged" })).toEqual({
      ok: false,
      reason: "bad_request",
    });
  });

  test("an analyst's revocation is the api's 403, and the agent stays active", async () => {
    const res = await revoke("analyst", ids.agent, "not an analyst's");
    expect(res.status).toBe(403);
    const active = await getAgents(client, browser.admin?.session, { state: "active" });
    expect(active.ok && active.data.items.map((a) => a.agent_id)).toEqual([ids.agent]);
  });

  test("an admin revokes through the handler, once; the list shows it revoked", async () => {
    const res = await revoke("admin", ids.agent, "SC-F3-004, a stolen laptop");
    expect(res.status).toBe(204);
    expect(res.headers.get("cache-control")).toBe("no-store");
    const again = await revoke("admin", ids.agent, "SC-F3-004, a stolen laptop");
    expect(again.status).toBe(409);
    expect(await again.json()).toEqual({ error: "already_revoked" });

    const revoked = await getAgents(client, browser.analyst?.session, { state: "revoked" });
    const [agent] = revoked.ok ? revoked.data.items : [];
    expect(agent?.agent_id).toBe(ids.agent);
    expect(agent?.revocation_reason).toBe("SC-F3-004, a stolen laptop");
    expect(agent?.revoked_at).toMatch(/^[0-9]{4}-/);
    expect(await auditRows()).toContainEqual({ action: "agent.revoke", user_id: ids.admin });
  });

  test("another org's agent is not found", async () => {
    const res = await revoke("admin", ids.other, "not ours");
    expect(res.status).toBe(404);
  });
});
