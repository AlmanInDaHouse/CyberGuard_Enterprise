import pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { buildTestApp, insertUserDirect, seedSession } from "./helpers/db.js";

// dashapi_ac_008 (SPEC-026 §Data contracts §3, *Agents*) — agents, the inventory: the list and the
// detail show §1's columns and no key or certificate; the filters by state and token hold. With
// them, the list's pages and another org's agent. The revocation's half of the criterion lands with
// its route.

const ORG = "dashapi-008";
const ADMIN = "tok-dashapi008-admin";
const ANALYST = "tok-dashapi008-analyst";

/** §1's `SELECT` grant on `agents`, `org_id` aside. */
const COLUMNS = [
  "agent_id",
  "agent_version",
  "duplicate_signal",
  "duplicate_signal_at",
  "enrolled_at",
  "enrolled_by_token_id",
  "expires_at",
  "hostname",
  "last_seen",
  "platform",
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
    expect(detail.json()).toEqual(item);

    for (const text of [res.body, detail.body]) {
      expect(text).not.toContain("CERTIFICATE");
      expect(text).not.toContain(PUBKEY.toString("base64"));
      expect(text).not.toContain(PUBKEY.toString("hex"));
      expect(text).not.toContain("org_id");
      expect(text).not.toContain("process_started_at");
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
