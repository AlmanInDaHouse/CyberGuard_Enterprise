import type pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { buildTestApp } from "./helpers/db.js";
import { suitePool } from "./helpers/overview.js";
import { type Principal, request, signedIn } from "./helpers/response.js";
import { markOf, seedAgent } from "./helpers/silence.js";
import { allowAudit, auditFor, refuseAudit } from "./helpers/triage.js";

// silentapi_ac_001, the mark — SPEC-036 Amendment 2026-12-25 §5: `POST /v1/agents/:id/always-on`,
// an admin's alone, with the CSRF token and no code of the authenticator. `true`, `false` and
// `null` answer 204 and are what both reads then say; `agent.always_on` is written with `from` and
// `to` in the same transaction; a revoked agent answers 409 `agent_revoked`, and another org's 404.
// A refusal changes nothing.

const PREFIX = globalThis.crypto.randomUUID().slice(0, 8);
const ORG = `silentapi-001-mark-${PREFIX}`;
const OTHER = `silentapi-001-mark-other-${PREFIX}`;

let config: Config;
let pool: pg.Pool;
let apph: Awaited<ReturnType<typeof buildTestApp>>;
let admin: Principal;
let analyst: Principal;
let viewer: Principal;

const mark = (agentId: string, body: unknown, who: Principal = admin) =>
  request(
    apph.app,
    who,
    "POST",
    `/v1/agents/${agentId}/always-on`,
    body as Record<string, unknown>,
  );

/** `agent.always_on`'s rows for the agent. */
const rowsOf = async (agentId: string) =>
  (await auditFor(pool, agentId)).map(({ occurred_at: _t, ...row }) => row);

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

describe("silentapi_ac_001 — an admin's mark", () => {
  test("true, false and null answer 204 with no body; both reads say what was set", async () => {
    const id = await seedAgent(pool, { orgId: ORG, hostKind: "workstation" });
    for (const always_on of [true, false, null]) {
      const res = await mark(id, { always_on });
      expect(res.statusCode, res.body).toBe(204);
      expect(res.body).toBe("");
      expect(res.headers["cache-control"]).toBe("no-store");
      expect(await markOf(pool, id)).toBe(always_on);
      const one = await request(apph.app, analyst, "GET", `/v1/agents/${id}`);
      expect(one.json()).toMatchObject({ host_kind: "workstation", always_on });
      const list = await request(apph.app, analyst, "GET", "/v1/agents?limit=200");
      expect(
        (list.json() as { items: { agent_id: string }[] }).items.find((a) => a.agent_id === id),
      ).toMatchObject({ host_kind: "workstation", always_on });
    }
  });

  test("each act is one agent.always_on row, from and to in it, none as an empty text", async () => {
    const id = await seedAgent(pool, { orgId: ORG, hostKind: "server" });
    for (const always_on of [false, true, null]) {
      expect((await mark(id, { always_on })).statusCode).toBe(204);
    }
    const row = (from: string, to: string) => ({
      action: "agent.always_on",
      user_id: admin.userId,
      outcome: "ok",
      detail: { from, to },
    });
    expect(await rowsOf(id)).toEqual([row("", "false"), row("false", "true"), row("true", "")]);
  });

  // Second Amendment 2026-12-25, point 12.
  test.each([
    [true, "true"],
    [false, "false"],
    [null, ""],
  ])("%j set again on a computer that has it answers 204 and leaves its row", async (set, word) => {
    const id = await seedAgent(pool, { orgId: ORG, alwaysOn: set });
    const res = await mark(id, { always_on: set });
    expect(res.statusCode, res.body).toBe(204);
    expect(await markOf(pool, id)).toBe(set);
    expect(await rowsOf(id)).toEqual([
      {
        action: "agent.always_on",
        user_id: admin.userId,
        outcome: "ok",
        detail: { from: word, to: word },
      },
    ]);
  });

  test("an audit row that cannot be written answers 503 and leaves the mark as it was", async () => {
    const id = await seedAgent(pool, { orgId: ORG, alwaysOn: true });
    await refuseAudit(pool, { targetId: id });
    try {
      const res = await mark(id, { always_on: false });
      expect(res.statusCode, res.body).toBe(503);
      expect(res.json()).toEqual({ error: "unavailable" });
    } finally {
      await allowAudit(pool, { targetId: id });
    }
    expect(await markOf(pool, id)).toBe(true);
  });
});

describe("silentapi_ac_001 — the mark's refusals", () => {
  test("an analyst and a viewer answer 403, with the denied row, and nothing changes", async () => {
    const id = await seedAgent(pool, { orgId: ORG });
    for (const who of [analyst, viewer]) {
      const res = await mark(id, { always_on: true }, who);
      expect(res.statusCode, res.body).toBe(403);
      expect(res.json()).toEqual({ error: "forbidden" });
      expect(res.headers["cache-control"]).toBe("no-store");
      const denied = await pool.query<{ detail: Record<string, string> }>(
        "SELECT detail FROM audit_log WHERE user_id = $1 AND action = 'access.denied'",
        [who.userId],
      );
      expect(denied.rows).toEqual([
        { detail: { reason: "role", route: "POST /v1/agents/:id/always-on" } },
      ]);
    }
    expect(await markOf(pool, id)).toBeNull();
    expect(await rowsOf(id)).toEqual([]);
  });

  test("no session answers 401, and an admin without the CSRF token 403", async () => {
    const id = await seedAgent(pool, { orgId: ORG });
    const url = `/v1/agents/${id}/always-on`;
    const payload = { always_on: true };
    const none = await apph.app.inject({ method: "POST", url, payload });
    expect(none.statusCode).toBe(401);
    const bare = await apph.app.inject({
      method: "POST",
      url,
      payload,
      cookies: { cgsess: admin.token },
    });
    expect(bare.statusCode).toBe(403);
    expect(await markOf(pool, id)).toBeNull();
  });

  test("a revoked agent answers 409 agent_revoked and keeps its mark", async () => {
    const id = await seedAgent(pool, { orgId: ORG, alwaysOn: true, revoked: true });
    const res = await mark(id, { always_on: false });
    expect(res.statusCode, res.body).toBe(409);
    expect(res.json()).toEqual({ error: "agent_revoked" });
    expect(await markOf(pool, id)).toBe(true);
    expect(await rowsOf(id)).toEqual([]);
  });

  test("another org's agent, one that is not there and an id that is no UUID answer 404", async () => {
    const other = await seedAgent(pool, { orgId: OTHER });
    for (const id of [other, globalThis.crypto.randomUUID(), "not-a-uuid"]) {
      const res = await mark(id, { always_on: true });
      expect(res.statusCode, res.body).toBe(404);
      expect(res.json()).toEqual({ error: "not_found" });
    }
    expect(await markOf(pool, other)).toBeNull();
    expect(await rowsOf(other)).toEqual([]);
  });

  test.each([
    [{}],
    [{ always_on: "true" }],
    [{ always_on: 1 }],
    [{ always_on: true, host_kind: "server" }],
    [{ always_on: true, reason: "a till" }],
    [[true]],
  ])("%j answers 400 and changes nothing", async (body) => {
    const id = await seedAgent(pool, { orgId: ORG });
    const res = await mark(id, body);
    expect(res.statusCode, res.body).toBe(400);
    expect(res.json()).toEqual({ error: "bad_request" });
    expect(await markOf(pool, id)).toBeNull();
    expect(await rowsOf(id)).toEqual([]);
  });
});
