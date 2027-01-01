import pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { buildTestApp, insertUserDirect, seedSession } from "./helpers/db.js";
import { type IngestHarness, startIngestHarness } from "./helpers/ingest-harness.js";
import { allowAudit, auditFor, refuseAudit } from "./helpers/triage.js";

// dashapi_ac_008 (SPEC-026 §Data contracts §3, *Agents*; §Operational §5) — agents. The list and
// the detail show §1's columns and no key or certificate; the filters by state and token hold.
// A revocation with a reason answers 204, stores the database's time, and a second answers 409
// already_revoked; `agent.revoke` is written; the agent's next heartbeat answers 403
// agent_revoked (SPEC-025).
//
// With them: the reason's bounds in code points, the list's pages, another org's agent, and a
// revocation whose audit row cannot be written (503, the agent left as it was; ADR-0022
// Amendment 2026-11-20).

const ORG = "dashapi-008";
const ADMIN = "tok-dashapi008-admin";
const ANALYST = "tok-dashapi008-analyst";
/** Ingest enrolls the org `default` alone (SPEC-025 §Operational §1). */
const DEFAULT_ADMIN = "tok-dashapi008-default-admin";

/** §1's `SELECT` grant on `agents`, `org_id` aside; `response`, what the agent says of the
 *  response channel (SPEC-037 §Data contracts §7; responseapi_ac_006); the presence, the kind
 *  of computer and the admin's mark (SPEC-036 Amendment 2026-12-25 §5; silentapi_ac_001); and the
 *  platform of its enrollment (SPEC-042 §Data contracts §7). */
const COLUMNS = [
  "agent_id",
  "agent_version",
  "always_on",
  "duplicate_signal",
  "duplicate_signal_at",
  "enrolled_at",
  "enrolled_by_token_id",
  "enrolled_platform",
  "expires_at",
  "host_kind",
  "hostname",
  "last_seen",
  "platform",
  "presence",
  "response",
  "revocation_reason",
  "revoked_at",
];

const PUBKEY = Buffer.alloc(32, 7);
const CERT = "-----BEGIN CERTIFICATE-----\nZGFzaGFwaS0wMDgtY2VydA==\n-----END CERTIFICATE-----\n";
const PENDING =
  "-----BEGIN CERTIFICATE-----\nZGFzaGFwaS0wMDgtcGVuZGluZw==\n-----END CERTIFICATE-----\n";

let apph: Awaited<ReturnType<typeof buildTestApp>>;
let config: Config;
let pool: pg.Pool;
let admin = "";

function as(token: string) {
  return { cookies: { cgsess: token }, headers: { "x-csrf-token": `csrf-${token}` } };
}

function revoke(id: string, body: unknown, token = ADMIN) {
  return apph.app.inject({
    method: "POST",
    url: `/v1/agents/${id}/revoke`,
    payload: body as Record<string, unknown>,
    ...as(token),
  });
}

async function list(query: string, token = ANALYST) {
  const res = await apph.app.inject({
    method: "GET",
    url: `/v1/agents${query}`,
    cookies: { cgsess: token },
  });
  return res;
}

/** A token of `org`, inserted as the owner would; its id. */
async function seedToken(org: string): Promise<string> {
  const id = globalThis.crypto.randomUUID();
  await pool.query(
    `INSERT INTO ingest.enrollment_tokens (token_id, token_sha256, org_id, scope, max_uses, expires_at)
     VALUES ($1::uuid, digest($1::text, 'sha256'), $2, 'enroll', 10, now() + interval '1 hour')`,
    [id, org],
  );
  return id;
}

/** An agent of `org`, with every column the table holds; its id. */
async function seedAgent(
  org: string,
  opts: { token?: string | null; enrolledAt?: string; hostname?: string } = {},
): Promise<string> {
  const id = globalThis.crypto.randomUUID();
  await pool.query(
    `INSERT INTO ingest.agents
            (agent_id, org_id, pubkey, cert_pem, pending_cert_pem, enrolled_at, expires_at,
             last_seen, enrolled_by_token_id, hostname, platform, agent_version,
             process_started_at, previous_process_started_at)
     VALUES ($1, $2, $3, $4, $5, $6::timestamptz, $6::timestamptz + interval '90 days',
             now(), $7, $8, 'windows', '1.2.3', now(), now() - interval '1 hour')`,
    [
      id,
      org,
      PUBKEY,
      CERT,
      PENDING,
      opts.enrolledAt ?? new Date().toISOString(),
      opts.token ?? null,
      opts.hostname ?? `host-${id.slice(0, 8)}`,
    ],
  );
  return id;
}

async function stored(id: string) {
  const r = await pool.query<{ revoked_at: Date | null; revocation_reason: string | null }>(
    "SELECT revoked_at, revocation_reason FROM ingest.agents WHERE agent_id = $1",
    [id],
  );
  return r.rows[0];
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = new pg.Pool({ connectionString: config.API_PG_URL });
  apph = await buildTestApp(config);
  admin = await insertUserDirect(config, {
    email: "admin@dashapi008.test",
    role: "admin",
    orgId: ORG,
  });
  await seedSession(config, { token: ADMIN, userId: admin, role: "admin", orgId: ORG });
  const analyst = await insertUserDirect(config, {
    email: "analyst@dashapi008.test",
    role: "analyst",
    orgId: ORG,
  });
  await seedSession(config, { token: ANALYST, userId: analyst, role: "analyst", orgId: ORG });
});
afterAll(async () => {
  await apph?.close();
  await pool?.end();
});

describe("the inventory", () => {
  test("the list and the detail show §1's columns and no key or certificate", async () => {
    const token = await seedToken(ORG);
    const id = await seedAgent(ORG, { token, hostname: "dashapi-008-inventory" });
    const res = await list(`?token_id=${token}`);
    expect(res.statusCode, res.body).toBe(200);
    expect(res.headers["cache-control"]).toBe("no-store");
    const [item] = (res.json() as { items: Record<string, unknown>[] }).items;
    expect(Object.keys(item ?? {}).sort()).toEqual(COLUMNS);
    expect(item).toMatchObject({
      agent_id: id,
      enrolled_by_token_id: token,
      hostname: "dashapi-008-inventory",
      platform: "windows",
      agent_version: "1.2.3",
      revoked_at: null,
      revocation_reason: null,
      duplicate_signal: null,
    });

    const detail = await apph.app.inject({
      method: "GET",
      url: `/v1/agents/${id}`,
      cookies: { cgsess: ANALYST },
    });
    expect(detail.statusCode, detail.body).toBe(200);
    expect(detail.headers["cache-control"]).toBe("no-store");
    // The detail alone holds the agent's silences (SPEC-036 Amendment 2026-12-25 §5).
    expect(detail.json()).toEqual({ ...item, silences: [] });

    for (const text of [res.body, detail.body]) {
      expect(text).not.toContain("CERTIFICATE");
      expect(text).not.toContain(PUBKEY.toString("base64"));
      expect(text).not.toContain(PUBKEY.toString("hex"));
      expect(text).not.toContain("org_id");
      expect(text).not.toContain("process_started_at");
    }
  });

  // SPEC-042 §Data contracts §7: what the agent enrolled as, beside the last text it sent.
  test("platform_ac_005: the list and the detail show the platform of the enrollment beside the one the agent says", async () => {
    const token = await seedToken(ORG);
    const seeded = new Map<string, string[]>();
    for (const [enrolled, says] of [
      ["windows", "windows"],
      ["windows", "linux"],
      ["linux", "windows"],
      ["other", "macos"],
    ] as const) {
      const id = await seedAgent(ORG, { token });
      await pool.query(
        "UPDATE ingest.agents SET enrolled_platform = $2, platform = $3 WHERE agent_id = $1",
        [id, enrolled, says],
      );
      seeded.set(id, [enrolled, says]);
    }
    const res = await list(`?token_id=${token}`);
    expect(res.statusCode, res.body).toBe(200);
    const { items } = res.json() as { items: Record<string, unknown>[] };
    expect(new Map(items.map((a) => [a.agent_id, [a.enrolled_platform, a.platform]]))).toEqual(
      seeded,
    );
    for (const [id, [enrolled]] of seeded) {
      const detail = await apph.app.inject({
        method: "GET",
        url: `/v1/agents/${id}`,
        cookies: { cgsess: ANALYST },
      });
      expect(detail.statusCode, detail.body).toBe(200);
      expect(detail.json()).toMatchObject({ enrolled_platform: enrolled });
    }
  });

  test("the filters by state and token hold", async () => {
    const org = "dashapi-008-filters";
    const token = "tok-dashapi008-filters";
    const user = await insertUserDirect(config, {
      email: "filters@dashapi008.test",
      role: "analyst",
      orgId: org,
    });
    await seedSession(config, { token, userId: user, role: "analyst", orgId: org });
    const a = await seedToken(org);
    const b = await seedToken(org);
    const activeA = await seedAgent(org, { token: a });
    const revokedA = await seedAgent(org, { token: a });
    const activeB = await seedAgent(org, { token: b });
    const noToken = await seedAgent(org, { token: null });
    await pool.query(
      "UPDATE ingest.agents SET revoked_at = now(), revocation_reason = 'filters' WHERE agent_id = $1",
      [revokedA],
    );
    const ids = async (query: string) => {
      const res = await list(query, token);
      expect(res.statusCode, res.body).toBe(200);
      return new Set(
        (res.json() as { items: { agent_id: string }[] }).items.map((x) => x.agent_id),
      );
    };
    expect(await ids("")).toEqual(new Set([activeA, revokedA, activeB, noToken]));
    expect(await ids("?state=active")).toEqual(new Set([activeA, activeB, noToken]));
    expect(await ids("?state=revoked")).toEqual(new Set([revokedA]));
    expect(await ids(`?token_id=${a}`)).toEqual(new Set([activeA, revokedA]));
    expect(await ids(`?token_id=${a.toUpperCase()}`)).toEqual(new Set([activeA, revokedA]));
    expect(await ids(`?token_id=${a}&state=active`)).toEqual(new Set([activeA]));
    expect(await ids(`?token_id=${b}&state=revoked`)).toEqual(new Set());
  });

  test.each(["?state=expired", "?state=", "?token_id=not-a-uuid", "?state=active&state=revoked"])(
    "%s answers 400",
    async (query) => {
      const res = await list(query);
      expect(res.statusCode, res.body).toBe(400);
      expect(res.headers["cache-control"]).toBe("no-store");
    },
  );

  test("pages by (enrolled_at, agent_id) descending", async () => {
    const org = "dashapi-008-pages";
    const token = "tok-dashapi008-pages";
    const user = await insertUserDirect(config, {
      email: "pages@dashapi008.test",
      role: "analyst",
      orgId: org,
    });
    await seedSession(config, { token, userId: user, role: "analyst", orgId: org });
    const same = "2026-06-01T00:00:00.000Z";
    const seeded = [
      await seedAgent(org, { enrolledAt: "2026-05-01T00:00:00.000Z" }),
      await seedAgent(org, { enrolledAt: same }),
      await seedAgent(org, { enrolledAt: same }),
      await seedAgent(org, { enrolledAt: same }),
      await seedAgent(org, { enrolledAt: "2026-07-01T00:00:00.000Z" }),
    ];
    const expected = await pool.query<{ agent_id: string }>(
      "SELECT agent_id FROM ingest.agents WHERE org_id = $1 ORDER BY enrolled_at DESC, agent_id DESC",
      [org],
    );
    const got: string[] = [];
    let cursor: string | null = null;
    for (;;) {
      const res = await list(`?limit=2${cursor ? `&cursor=${cursor}` : ""}`, token);
      expect(res.statusCode, res.body).toBe(200);
      const page = res.json() as { items: { agent_id: string }[]; next_cursor: string | null };
      expect(page.items.length).toBeLessThanOrEqual(2);
      got.push(...page.items.map((x) => x.agent_id));
      if (!page.next_cursor) break;
      cursor = page.next_cursor;
    }
    expect(got).toEqual(expected.rows.map((r) => r.agent_id));
    expect(new Set(got)).toEqual(new Set(seeded));
  });

  test("another org's agent is absent from the list and not found in the detail", async () => {
    const other = await seedAgent("dashapi-008-other");
    const res = await list("");
    expect(
      (res.json() as { items: { agent_id: string }[] }).items.map((x) => x.agent_id),
    ).not.toContain(other);
    const detail = await apph.app.inject({
      method: "GET",
      url: `/v1/agents/${other}`,
      cookies: { cgsess: ANALYST },
    });
    expect(detail.statusCode, detail.body).toBe(404);
    const none = await apph.app.inject({
      method: "GET",
      url: `/v1/agents/${globalThis.crypto.randomUUID()}`,
      cookies: { cgsess: ANALYST },
    });
    expect(none.statusCode).toBe(404);
  });
});

describe("a revocation", () => {
  test("answers 204 and stores the database's time; a second answers 409 already_revoked", async () => {
    const id = await seedAgent(ORG);
    const before = (await pool.query<{ now: Date }>("SELECT now()")).rows[0]?.now as Date;
    const res = await revoke(id, { reason: "laptop stolen, ticket 4411" });
    expect(res.statusCode, res.body).toBe(204);
    expect(res.headers["cache-control"]).toBe("no-store");
    const after = (await pool.query<{ now: Date }>("SELECT now()")).rows[0]?.now as Date;
    const row = await stored(id);
    expect(row?.revocation_reason).toBe("laptop stolen, ticket 4411");
    expect(row?.revoked_at?.getTime()).toBeGreaterThanOrEqual(before.getTime());
    expect(row?.revoked_at?.getTime()).toBeLessThanOrEqual(after.getTime());

    const second = await revoke(id, { reason: "again" });
    expect(second.statusCode, second.body).toBe(409);
    expect(second.json()).toEqual({ error: "already_revoked" });
    const again = await stored(id);
    expect(again?.revocation_reason).toBe("laptop stolen, ticket 4411");
    expect(again?.revoked_at?.getTime()).toBe(row?.revoked_at?.getTime());

    const detail = await apph.app.inject({
      method: "GET",
      url: `/v1/agents/${id}`,
      cookies: { cgsess: ANALYST },
    });
    expect(detail.json()).toMatchObject({
      revoked_at: row?.revoked_at?.toISOString(),
      revocation_reason: "laptop stolen, ticket 4411",
    });
  });

  test("agent.revoke is written in the revocation's transaction, without the reason", async () => {
    const id = await seedAgent(ORG);
    expect((await revoke(id, { reason: "a reason no audit row holds" })).statusCode).toBe(204);
    const audit = await auditFor(pool, id);
    expect(audit.map(({ occurred_at: _t, ...r }) => r)).toEqual([
      { action: "agent.revoke", user_id: admin, outcome: "ok", detail: null },
    ]);
    expect(JSON.stringify(audit)).not.toContain("a reason no audit row holds");
    const same = await pool.query<{ same: boolean }>(
      `SELECT a.revoked_at = l.occurred_at AS same FROM ingest.agents a
         JOIN audit_log l ON l.target_id = a.agent_id::text AND l.action = 'agent.revoke'
        WHERE a.agent_id = $1`,
      [id],
    );
    expect(same.rows).toEqual([{ same: true }]);
  });

  test("a reason of 1 and of 500 code points is taken, astral ones counted once", async () => {
    const one = await seedAgent(ORG);
    expect((await revoke(one, { reason: "x" })).statusCode).toBe(204);
    const astral = await seedAgent(ORG);
    const reason = "\u{1F512}".repeat(500);
    expect(reason.length).toBe(1000);
    const res = await revoke(astral, { reason });
    expect(res.statusCode, res.body).toBe(204);
    expect((await stored(astral))?.revocation_reason).toBe(reason);
  });

  test.each([
    [{ reason: "" }],
    [{ reason: "x".repeat(501) }],
    [{ reason: "\u{1F512}".repeat(501) }],
    [{ reason: "nul\u0000byte" }],
    [{ reason: 5 }],
    [{}],
    [{ reason: "x", revoked_at: "2020-01-01T00:00:00Z" }],
  ])("%j answers 400 and leaves the agent as it was", async (body) => {
    const id = await seedAgent(ORG);
    const res = await revoke(id, body);
    expect(res.statusCode, res.body).toBe(400);
    expect(await stored(id)).toEqual({ revoked_at: null, revocation_reason: null });
    expect(await auditFor(pool, id)).toEqual([]);
  });

  test("a revocation whose audit row cannot be written answers 503 and leaves the agent", async () => {
    const id = await seedAgent(ORG);
    await refuseAudit(pool, { targetId: id });
    try {
      const res = await revoke(id, { reason: "audit refused" });
      expect(res.statusCode, res.body).toBe(503);
    } finally {
      await allowAudit(pool, { targetId: id });
    }
    expect(await stored(id)).toEqual({ revoked_at: null, revocation_reason: null });
  });

  test("another org's agent, or none, is not found, and nothing changes", async () => {
    const other = await seedAgent("dashapi-008-other");
    const res = await revoke(other, { reason: "not ours" });
    expect(res.statusCode, res.body).toBe(404);
    expect(await stored(other)).toEqual({ revoked_at: null, revocation_reason: null });
    expect(await auditFor(pool, other)).toEqual([]);
    expect((await revoke(globalThis.crypto.randomUUID(), { reason: "none" })).statusCode).toBe(404);
  });
});

describe("through ingest", () => {
  let ingest: IngestHarness;

  beforeAll(async () => {
    ingest = await startIngestHarness(config);
    const user = await insertUserDirect(config, {
      email: "admin@dashapi008-default.test",
      role: "admin",
      orgId: "default",
    });
    await seedSession(config, {
      token: DEFAULT_ADMIN,
      userId: user,
      role: "admin",
      orgId: "default",
    });
  });
  afterAll(async () => {
    await ingest?.close();
  });

  test("the revoked agent's next heartbeat answers 403 agent_revoked", async () => {
    const issued = await apph.app.inject({
      method: "POST",
      url: "/v1/enrollment-tokens",
      payload: { uses: 1 },
      ...as(DEFAULT_ADMIN),
    });
    expect(issued.statusCode, issued.body).toBe(201);
    const identity = await ingest.enroll((issued.json() as { token: string }).token);
    const before = await ingest.heartbeat(identity);
    expect(before.body).not.toContain("agent_revoked");

    const res = await revoke(
      identity.agentId,
      { reason: "SC-F3-004, a stolen laptop" },
      DEFAULT_ADMIN,
    );
    expect(res.statusCode, res.body).toBe(204);
    const after = await ingest.heartbeat(identity);
    expect(after.status, after.body).toBe(403);
    expect(JSON.parse(after.body)).toEqual({ error: "agent_revoked" });
  });
});
