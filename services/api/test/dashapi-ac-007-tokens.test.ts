import { createHash } from "node:crypto";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { buildTestApp, insertUserDirect, seedSession } from "./helpers/db.js";
import { type IngestHarness, startIngestHarness } from "./helpers/ingest-harness.js";
import { allowAudit, auditFor, refuseAudit } from "./helpers/triage.js";

// dashapi_ac_007 (SPEC-026 §Data contracts §3, *Enrollment tokens*; §Operational §5) — tokens.
// A token for one use expires 15 minutes after its issue by the database's clock, and one for 3
// uses and 24 hours, 24 hours after; `uses` 1001, `hours` 169, and `hours` with `uses` 1 answer
// 400. The answer's token hashes to the row's `token_sha256`, and the list shows no token and no
// hash. A withdrawal answers 204, a second 409 already_withdrawn; `token.issue` and
// `token.withdraw` are written. A token the api issued enrolls an agent through ingest (SPEC-025
// §Operational §1), which the list by `token_id` then shows.
//
// With them: the list's states and pages, another org's token, and an issue or a withdrawal
// whose audit row cannot be written (503, nothing changed; ADR-0022 Amendment 2026-11-20).

const ORG = "dashapi-007";
const ADMIN = "tok-dashapi007-admin";
/** Ingest enrolls the org `default` alone (SPEC-025 §Operational §1). */
const DEFAULT_ADMIN = "tok-dashapi007-default-admin";
const REFUSED = "tok-dashapi007-refused";

let apph: Awaited<ReturnType<typeof buildTestApp>>;
let config: Config;
let pool: pg.Pool;
let admin = "";
let refusedAdmin = "";

const KEYS = ["expires_at", "issued_at", "max_uses", "state", "token_id", "uses", "withdrawn_at"];

function as(token: string) {
  return { cookies: { cgsess: token }, headers: { "x-csrf-token": `csrf-${token}` } };
}

function issue(body: unknown, token = ADMIN) {
  return apph.app.inject({
    method: "POST",
    url: "/v1/enrollment-tokens",
    payload: body as Record<string, unknown>,
    ...as(token),
  });
}

function withdraw(id: string, token = ADMIN) {
  return apph.app.inject({
    method: "POST",
    url: `/v1/enrollment-tokens/${id}/withdraw`,
    payload: {},
    ...as(token),
  });
}

interface TokenItem {
  token_id: string;
  max_uses: number;
  uses: number;
  issued_at: string;
  expires_at: string;
  withdrawn_at: string | null;
  state: string;
}

/** Every token of the session's org, page after page of `limit`. */
async function listAll(token = ADMIN, limit = 200): Promise<TokenItem[]> {
  const items: TokenItem[] = [];
  let cursor: string | null = null;
  for (;;) {
    const res = await apph.app.inject({
      method: "GET",
      url: `/v1/enrollment-tokens?limit=${limit}${cursor ? `&cursor=${cursor}` : ""}`,
      cookies: { cgsess: token },
    });
    expect(res.statusCode, res.body).toBe(200);
    expect(res.headers["cache-control"]).toBe("no-store");
    const page = res.json() as { items: TokenItem[]; next_cursor: string | null };
    items.push(...page.items);
    if (!page.next_cursor) return items;
    cursor = page.next_cursor;
  }
}

async function row(tokenId: string) {
  const r = await pool.query<{
    org_id: string;
    scope: string;
    max_uses: number;
    uses: number;
    lifetime: string;
    token_sha256: Buffer;
    issued_at: Date;
    expires_at: Date;
    withdrawn_at: Date | null;
  }>(
    `SELECT org_id, scope, max_uses, uses,
            extract(epoch FROM expires_at - issued_at)::text AS lifetime,
            token_sha256, issued_at, expires_at, withdrawn_at
       FROM ingest.enrollment_tokens WHERE token_id = $1`,
    [tokenId],
  );
  return r.rows[0];
}

async function tokenCount(org: string): Promise<number> {
  const r = await pool.query<{ n: number }>(
    "SELECT count(*)::int AS n FROM ingest.enrollment_tokens WHERE org_id = $1",
    [org],
  );
  return r.rows[0]?.n ?? 0;
}

/** The count of `audit_log` rows a user acted in. */
async function auditCountBy(userId: string): Promise<number> {
  const r = await pool.query<{ n: number }>(
    "SELECT count(*)::int AS n FROM audit_log WHERE user_id = $1",
    [userId],
  );
  return r.rows[0]?.n ?? 0;
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = new pg.Pool({ connectionString: config.API_PG_URL });
  apph = await buildTestApp(config);
  admin = await insertUserDirect(config, {
    email: "admin@dashapi007.test",
    role: "admin",
    orgId: ORG,
  });
  await seedSession(config, { token: ADMIN, userId: admin, role: "admin", orgId: ORG });
  refusedAdmin = await insertUserDirect(config, {
    email: "refused@dashapi007.test",
    role: "admin",
    orgId: ORG,
  });
  await seedSession(config, { token: REFUSED, userId: refusedAdmin, role: "admin", orgId: ORG });
});
afterAll(async () => {
  await apph?.close();
  await pool?.end();
});

describe("an issue", () => {
  test("a token for one use expires 15 minutes after its issue, by the database's clock", async () => {
    const res = await issue({ uses: 1 });
    expect(res.statusCode, res.body).toBe(201);
    expect(res.headers["cache-control"]).toBe("no-store");
    const body = res.json() as {
      token_id: string;
      token: string;
      max_uses: number;
      expires_at: string;
    };
    expect(Object.keys(body).sort()).toEqual(["expires_at", "max_uses", "token", "token_id"]);
    expect(body.max_uses).toBe(1);
    expect(body.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const stored = await row(body.token_id);
    expect(stored).toMatchObject({ org_id: ORG, scope: "enroll", max_uses: 1, uses: 0 });
    expect(Number(stored?.lifetime)).toBe(900);
    expect(stored?.expires_at.toISOString()).toBe(body.expires_at);
  });

  test("one for 3 uses and 24 hours expires 24 hours after its issue", async () => {
    const res = await issue({ uses: 3, hours: 24 });
    expect(res.statusCode, res.body).toBe(201);
    const body = res.json() as { token_id: string; max_uses: number; expires_at: string };
    expect(body.max_uses).toBe(3);
    const stored = await row(body.token_id);
    expect(stored?.max_uses).toBe(3);
    expect(Number(stored?.lifetime)).toBe(86_400);
    expect(stored?.expires_at.toISOString()).toBe(body.expires_at);
  });

  test("the bounds: 1000 uses for 168 hours is the largest token", async () => {
    const res = await issue({ uses: 1000, hours: 168 });
    expect(res.statusCode, res.body).toBe(201);
    const stored = await row((res.json() as { token_id: string }).token_id);
    expect(stored?.max_uses).toBe(1000);
    expect(Number(stored?.lifetime)).toBe(168 * 3600);
  });

  test.each([
    [{ uses: 1001, hours: 24 }],
    [{ uses: 3, hours: 169 }],
    [{ uses: 1, hours: 1 }],
    [{ uses: 0 }],
    [{ uses: 2 }],
    [{ uses: 3, hours: 0 }],
    [{ uses: 2.5, hours: 1 }],
    [{ uses: "3", hours: 1 }],
    [{ uses: 3, hours: 1, org_id: "default" }],
    [{}],
  ])("%j answers 400 and writes nothing", async (body) => {
    const before = await tokenCount(ORG);
    const mark = await auditCountBy(admin);
    const res = await issue(body);
    expect(res.statusCode, res.body).toBe(400);
    expect(res.headers["cache-control"]).toBe("no-store");
    expect(await tokenCount(ORG)).toBe(before);
    expect(await auditCountBy(admin)).toBe(mark);
  });

  test("the answer's token hashes to the row's token_sha256, and the list shows neither", async () => {
    const res = await issue({ uses: 3, hours: 2 });
    const { token, token_id } = res.json() as { token: string; token_id: string };
    const stored = await row(token_id);
    const hash = createHash("sha256").update(token, "ascii").digest();
    expect(stored?.token_sha256.equals(hash)).toBe(true);

    const list = await listAll();
    const item = list.find((t) => t.token_id === token_id);
    expect(item).toBeDefined();
    expect(Object.keys(item as TokenItem).sort()).toEqual(KEYS);
    const text = JSON.stringify(list);
    expect(text).not.toContain(token);
    expect(text).not.toContain(hash.toString("hex"));
    expect(text).not.toContain(hash.toString("base64"));
    expect(text).not.toContain(hash.toString("base64url"));
  });

  test("token.issue is written with the token's id, its cap and its end, and no token", async () => {
    const res = await issue({ uses: 3, hours: 24 });
    const { token, token_id, expires_at } = res.json() as {
      token: string;
      token_id: string;
      expires_at: string;
    };
    const audit = await auditFor(pool, token_id);
    expect(audit.map(({ occurred_at: _t, ...r }) => r)).toEqual([
      {
        action: "token.issue",
        user_id: admin,
        outcome: "ok",
        detail: { max_uses: "3", expires_at },
      },
    ]);
    expect(JSON.stringify(audit)).not.toContain(token);
  });

  test("an issue whose audit row cannot be written answers 503 and leaves no token", async () => {
    const before = await tokenCount(ORG);
    await refuseAudit(pool, { userId: refusedAdmin });
    try {
      const res = await issue({ uses: 1 }, REFUSED);
      expect(res.statusCode, res.body).toBe(503);
      expect(res.body).not.toMatch(/token/);
    } finally {
      await allowAudit(pool, { userId: refusedAdmin });
    }
    expect(await tokenCount(ORG)).toBe(before);
  });
});

describe("a withdrawal", () => {
  test("answers 204, a second 409 already_withdrawn; token.withdraw is written", async () => {
    const { token_id } = (await issue({ uses: 5, hours: 1 })).json() as { token_id: string };
    const first = await withdraw(token_id);
    expect(first.statusCode, first.body).toBe(204);
    expect(first.headers["cache-control"]).toBe("no-store");
    const stored = await row(token_id);
    expect(stored?.withdrawn_at).not.toBeNull();
    const second = await withdraw(token_id);
    expect(second.statusCode, second.body).toBe(409);
    expect(second.json()).toEqual({ error: "already_withdrawn" });
    expect((await row(token_id))?.withdrawn_at?.getTime()).toBe(stored?.withdrawn_at?.getTime());
    const audit = await auditFor(pool, token_id);
    expect(audit.map(({ occurred_at: _t, ...r }) => r)).toEqual([
      expect.objectContaining({ action: "token.issue", user_id: admin, outcome: "ok" }),
      { action: "token.withdraw", user_id: admin, outcome: "ok", detail: null },
    ]);
    expect((await listAll()).find((t) => t.token_id === token_id)?.state).toBe("withdrawn");
  });

  test("the withdrawal's time is the database's, in the transaction of its audit row", async () => {
    const { token_id } = (await issue({ uses: 2, hours: 1 })).json() as { token_id: string };
    expect((await withdraw(token_id)).statusCode).toBe(204);
    const r = await pool.query<{ same: boolean }>(
      `SELECT t.withdrawn_at = a.occurred_at AS same
         FROM ingest.enrollment_tokens t
         JOIN audit_log a ON a.target_id = t.token_id::text AND a.action = 'token.withdraw'
        WHERE t.token_id = $1`,
      [token_id],
    );
    expect(r.rows).toEqual([{ same: true }]);
  });

  test("a withdrawal whose audit row cannot be written answers 503 and leaves the token", async () => {
    const { token_id } = (await issue({ uses: 2, hours: 1 })).json() as { token_id: string };
    await refuseAudit(pool, { targetId: token_id });
    try {
      const res = await withdraw(token_id);
      expect(res.statusCode, res.body).toBe(503);
    } finally {
      await allowAudit(pool, { targetId: token_id });
    }
    expect((await row(token_id))?.withdrawn_at).toBeNull();
    expect((await auditFor(pool, token_id)).map((a) => a.action)).toEqual(["token.issue"]);
  });

  test("another org's token, or no token, is not found, and nothing changes", async () => {
    const other = globalThis.crypto.randomUUID();
    await pool.query(
      `INSERT INTO ingest.enrollment_tokens (token_id, token_sha256, org_id, scope, max_uses, expires_at)
       VALUES ($1, $2, 'dashapi-007-other', 'enroll', 2, now() + interval '1 hour')`,
      [other, createHash("sha256").update(other).digest()],
    );
    const res = await withdraw(other);
    expect(res.statusCode, res.body).toBe(404);
    expect((await row(other))?.withdrawn_at).toBeNull();
    expect(await auditFor(pool, other)).toEqual([]);
    expect((await withdraw(globalThis.crypto.randomUUID())).statusCode).toBe(404);
  });

  test("a withdrawal takes an empty body alone", async () => {
    const { token_id } = (await issue({ uses: 2, hours: 1 })).json() as { token_id: string };
    const res = await apph.app.inject({
      method: "POST",
      url: `/v1/enrollment-tokens/${token_id}/withdraw`,
      payload: { reason: "x" },
      ...as(ADMIN),
    });
    expect(res.statusCode, res.body).toBe(400);
    expect((await row(token_id))?.withdrawn_at).toBeNull();
  });
});

describe("the list", () => {
  test("states: active, used up, expired, withdrawn; withdrawn first, then used up, then expired", async () => {
    const org = "dashapi-007-states";
    const token = "tok-dashapi007-states";
    const user = await insertUserDirect(config, {
      email: "states@dashapi007.test",
      role: "admin",
      orgId: org,
    });
    await seedSession(config, { token, userId: user, role: "admin", orgId: org });
    const insert = async (expires: string) => {
      const id = globalThis.crypto.randomUUID();
      await pool.query(
        `INSERT INTO ingest.enrollment_tokens (token_id, token_sha256, org_id, scope, max_uses, expires_at)
         VALUES ($1, $2, $3, 'enroll', 2, ${expires})`,
        [id, createHash("sha256").update(id).digest(), org],
      );
      return id;
    };
    const active = await insert("now() + interval '1 hour'");
    const usedUp = await insert("now() + interval '1 hour'");
    await pool.query("UPDATE ingest.enrollment_tokens SET uses = 2 WHERE token_id = $1", [usedUp]);
    const expired = await insert("now() - interval '1 second'");
    const usedUpExpired = await insert("now() - interval '1 second'");
    await pool.query("UPDATE ingest.enrollment_tokens SET uses = 2 WHERE token_id = $1", [
      usedUpExpired,
    ]);
    const withdrawnUsedUp = await insert("now() - interval '1 second'");
    await pool.query(
      "UPDATE ingest.enrollment_tokens SET uses = 2, withdrawn_at = now() WHERE token_id = $1",
      [withdrawnUsedUp],
    );
    const states = Object.fromEntries((await listAll(token)).map((t) => [t.token_id, t.state]));
    expect(states).toEqual({
      [active]: "active",
      [usedUp]: "used_up",
      [expired]: "expired",
      [usedUpExpired]: "used_up",
      [withdrawnUsedUp]: "withdrawn",
    });
  });

  test("pages of the org's tokens, by (issued_at, token_id) descending; another org's absent", async () => {
    const org = "dashapi-007-pages";
    const token = "tok-dashapi007-pages";
    const user = await insertUserDirect(config, {
      email: "pages@dashapi007.test",
      role: "admin",
      orgId: org,
    });
    await seedSession(config, { token, userId: user, role: "admin", orgId: org });
    const ids: string[] = [];
    for (let i = 0; i < 5; i++) {
      const res = await issue({ uses: 2, hours: 1 }, token);
      ids.push((res.json() as { token_id: string }).token_id);
    }
    const expected = await pool.query<{ token_id: string }>(
      `SELECT token_id FROM ingest.enrollment_tokens WHERE org_id = $1
        ORDER BY issued_at DESC, token_id DESC`,
      [org],
    );
    const paged = await listAll(token, 2);
    expect(paged.map((t) => t.token_id)).toEqual(expected.rows.map((r) => r.token_id));
    expect(new Set(paged.map((t) => t.token_id))).toEqual(new Set(ids));
  });

  test.each(["not-base64-%%%", Buffer.from('{"t":"x","id":"y"}').toString("base64url")])(
    "a cursor the api did not issue answers 400",
    async (cursor) => {
      const res = await apph.app.inject({
        method: "GET",
        url: `/v1/enrollment-tokens?cursor=${encodeURIComponent(cursor)}`,
        cookies: { cgsess: ADMIN },
      });
      expect(res.statusCode, res.body).toBe(400);
    },
  );
});

describe("through ingest", () => {
  let ingest: IngestHarness;
  let defaultAdmin = "";

  beforeAll(async () => {
    ingest = await startIngestHarness(config);
    defaultAdmin = await insertUserDirect(config, {
      email: "admin@dashapi007-default.test",
      role: "admin",
      orgId: "default",
    });
    await seedSession(config, {
      token: DEFAULT_ADMIN,
      userId: defaultAdmin,
      role: "admin",
      orgId: "default",
    });
  });
  afterAll(async () => {
    await ingest?.close();
  });

  test("a token the api issued enrolls an agent through ingest, which the list by token_id shows", async () => {
    const res = await issue({ uses: 2, hours: 1 }, DEFAULT_ADMIN);
    expect(res.statusCode, res.body).toBe(201);
    const { token, token_id } = res.json() as { token: string; token_id: string };
    const identity = await ingest.enroll(token, { hostname: "dashapi-007-host" });

    const agents = await apph.app.inject({
      method: "GET",
      url: `/v1/agents?token_id=${token_id}`,
      cookies: { cgsess: DEFAULT_ADMIN },
    });
    expect(agents.statusCode, agents.body).toBe(200);
    const items = (agents.json() as { items: Record<string, unknown>[] }).items;
    expect(items.map((a) => [a.agent_id, a.enrolled_by_token_id, a.hostname])).toEqual([
      [identity.agentId, token_id, "dashapi-007-host"],
    ]);
    const listed = (await listAll(DEFAULT_ADMIN)).find((t) => t.token_id === token_id);
    expect(listed).toMatchObject({ uses: 1, max_uses: 2, state: "active" });
  });

  test("a withdrawn token enrolls no agent", async () => {
    const { token, token_id } = (await issue({ uses: 2, hours: 1 }, DEFAULT_ADMIN)).json() as {
      token: string;
      token_id: string;
    };
    expect((await withdraw(token_id, DEFAULT_ADMIN)).statusCode).toBe(204);
    await expect(ingest.enroll(token)).rejects.toThrow();
    const agents = await apph.app.inject({
      method: "GET",
      url: `/v1/agents?token_id=${token_id}`,
      cookies: { cgsess: DEFAULT_ADMIN },
    });
    expect((agents.json() as { items: unknown[] }).items).toEqual([]);
  });
});
