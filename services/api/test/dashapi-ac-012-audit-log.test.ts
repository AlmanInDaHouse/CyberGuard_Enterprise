import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { buildTestApp, insertUserDirect, seedSession } from "./helpers/db.js";
import { allowAudit, refuseAudit } from "./helpers/triage.js";

// dashapi_ac_012 (SPEC-026 §Data contracts §3, *The audit view*; §Operational §8), its audit
// log's half: `GET /v1/audit-log` filters by action, user, outcome and time; 205 rows page as
// 200 and 5 and more; each request writes `audit.read` with its filters before it answers, and
// a page can include its own row; when that row cannot be written the answer is 503 with no
// rows. With them: `user_email` read from `users` when the page is built, another org's rows
// not read, and a filter its schema refuses a 400 that writes no row.

const ORG = "dashapi-012-log";
const OTHER = "dashapi-012-log-other";
const ADMIN = "tok-dashapi012-log-admin";

let apph: Awaited<ReturnType<typeof buildTestApp>>;
let config: Config;
let pool: pg.Pool;
let admin = "";
let analyst = "";

interface Item {
  id: string;
  occurred_at: string;
  user_id: string | null;
  user_email: string | null;
  action: string;
  target_id: string | null;
  outcome: string;
  source_ip: string | null;
  correlation_id: string | null;
  detail: Record<string, string> | null;
}

const COLUMNS = [
  "action",
  "correlation_id",
  "detail",
  "id",
  "occurred_at",
  "outcome",
  "source_ip",
  "target_id",
  "user_email",
  "user_id",
];

function read(query: string) {
  return apph.app.inject({
    method: "GET",
    url: `/v1/audit-log${query}`,
    cookies: { cgsess: ADMIN },
  });
}

async function page(query: string) {
  const res = await read(query);
  expect(res.statusCode, res.body).toBe(200);
  expect(res.headers["cache-control"]).toBe("no-store");
  return res.json() as { items: Item[]; next_cursor: string | null };
}

/** Insert audit rows directly, as the api's code appends them. */
async function rows(
  n: number,
  r: {
    org?: string;
    action: string;
    user?: string | null;
    outcome?: string;
    target?: string | null;
    at?: string;
    ip?: string | null;
    detail?: Record<string, string> | null;
  },
): Promise<void> {
  await pool.query(
    `INSERT INTO audit_log
       (org_id, action, user_id, outcome, target_id, occurred_at, source_ip, correlation_id, detail)
     SELECT $1, $2, $3, $4, $5, coalesce($6::timestamptz, now()), $7::inet, gen_random_uuid(), $8
       FROM generate_series(1, $9)`,
    [
      r.org ?? ORG,
      r.action,
      r.user ?? null,
      r.outcome ?? "ok",
      r.target ?? null,
      r.at ?? null,
      r.ip ?? null,
      r.detail ? JSON.stringify(r.detail) : null,
      n,
    ],
  );
}

async function auditReads(): Promise<{ outcome: string; detail: Record<string, string> }[]> {
  const r = await pool.query(
    "SELECT outcome, detail FROM audit_log WHERE action = 'audit.read' AND user_id = $1 ORDER BY id",
    [admin],
  );
  return r.rows;
}

beforeAll(async () => {
  config = inject("apiConfig");
  pool = new pg.Pool({ connectionString: config.API_PG_URL });
  apph = await buildTestApp(config);
  admin = await insertUserDirect(config, {
    email: "admin@dashapi012-log.test",
    role: "admin",
    orgId: ORG,
  });
  analyst = await insertUserDirect(config, {
    email: "analyst@dashapi012-log.test",
    role: "analyst",
    orgId: ORG,
  });
  await seedSession(config, { token: ADMIN, userId: admin, role: "admin", orgId: ORG });
});
afterAll(async () => {
  await apph?.close();
  await pool?.end();
});

test("205 rows of one action page as 200 and 5, newest first, and more without the filter", async () => {
  await rows(205, { action: "test.page", user: analyst });
  const first = await page("?action=test.page&limit=200");
  expect(first.items).toHaveLength(200);
  expect(first.next_cursor).not.toBeNull();
  const ids = first.items.map((i) => BigInt(i.id));
  expect([...ids].sort((a, b) => (a > b ? -1 : a < b ? 1 : 0))).toEqual(ids);
  const second = await page(
    `?action=test.page&limit=200&cursor=${encodeURIComponent(first.next_cursor ?? "")}`,
  );
  expect(second.items).toHaveLength(5);
  expect(second.next_cursor).toBeNull();
  const seen = new Set([...first.items, ...second.items].map((i) => i.id));
  expect(seen.size).toBe(205);

  // Unfiltered, the org's rows are the 205 and more: the reads' own rows among them.
  let total = 0;
  let cursor: string | null = null;
  do {
    const p: { items: Item[]; next_cursor: string | null } = await page(
      `?limit=200${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`,
    );
    total += p.items.length;
    cursor = p.next_cursor;
  } while (cursor !== null);
  expect(total).toBeGreaterThan(205);
});

test("each row's columns, user_email read from users when the page is built", async () => {
  const target = globalThis.crypto.randomUUID();
  await rows(1, {
    action: "test.columns",
    user: analyst,
    outcome: "denied",
    target,
    ip: "203.0.113.9",
    detail: { reason: "role", route: "/v1/users" },
  });
  const [item] = (await page("?action=test.columns")).items;
  expect(Object.keys(item ?? {}).sort()).toEqual(COLUMNS);
  expect(item).toMatchObject({
    user_id: analyst,
    user_email: "analyst@dashapi012-log.test",
    action: "test.columns",
    target_id: target,
    outcome: "denied",
    source_ip: "203.0.113.9",
    detail: { reason: "role", route: "/v1/users" },
  });
  expect(item?.id).toMatch(/^[0-9]+$/);
  expect(Number.isNaN(Date.parse(item?.occurred_at ?? ""))).toBe(false);

  await pool.query("UPDATE users SET email = $2 WHERE user_id = $1", [
    analyst,
    "renamed@dashapi012-log.test",
  ]);
  try {
    const [again] = (await page("?action=test.columns")).items;
    expect(again?.user_email).toBe("renamed@dashapi012-log.test");
  } finally {
    await pool.query("UPDATE users SET email = $2 WHERE user_id = $1", [
      analyst,
      "analyst@dashapi012-log.test",
    ]);
  }
});

test("the filters by action, user, outcome and time hold, and another org's rows are not read", async () => {
  await rows(2, {
    action: "test.filter",
    user: analyst,
    outcome: "ok",
    at: "2026-03-01T00:00:00Z",
  });
  await rows(3, {
    action: "test.filter",
    user: admin,
    outcome: "denied",
    at: "2026-04-01T00:00:00Z",
  });
  await rows(4, {
    action: "test.filter",
    user: null,
    outcome: "error",
    at: "2026-05-01T00:00:00Z",
  });
  await rows(7, { org: OTHER, action: "test.filter", user: analyst, outcome: "ok" });

  const count = async (q: string) => (await page(`?action=test.filter${q}`)).items.length;
  expect(await count("")).toBe(9);
  expect(await count(`&user_id=${analyst}`)).toBe(2);
  expect(await count(`&user_id=${admin}`)).toBe(3);
  expect(await count("&outcome=denied")).toBe(3);
  expect(await count("&outcome=error")).toBe(4);
  expect(await count("&since=2026-04-01T00:00:00.000Z")).toBe(7);
  expect(await count("&until=2026-04-01T00:00:00.000Z")).toBe(2);
  expect(await count("&since=2026-03-15T00:00:00Z&until=2026-04-15T00:00:00%2B00:00")).toBe(3);
  for (const item of (await page("?action=test.filter")).items) {
    expect(item.action).toBe("test.filter");
  }
});

test("each request writes audit.read with its filters before it answers; a page can include its own row", async () => {
  const before = (await auditReads()).length;
  await page(
    `?action=test.page&user_id=${analyst}&outcome=ok&since=2026-01-01T00:00:00.000Z&until=2027-01-01T00:00:00.000Z&limit=10`,
  );
  const own = await page("?limit=1");
  const reads = (await auditReads()).slice(before);
  expect(reads).toEqual([
    {
      outcome: "ok",
      detail: {
        view: "audit_log",
        action: "test.page",
        user_id: analyst,
        outcome: "ok",
        since: "2026-01-01T00:00:00.000Z",
        until: "2027-01-01T00:00:00.000Z",
      },
    },
    { outcome: "ok", detail: { view: "audit_log" } },
  ]);
  // The newest row of the org is the read's own.
  expect(own.items[0]).toMatchObject({
    action: "audit.read",
    user_id: admin,
    detail: { view: "audit_log" },
  });
});

test("when the audit.read row cannot be written, 503 with no rows", async () => {
  await rows(1, { action: "test.refused", user: analyst });
  await refuseAudit(pool, { userId: admin });
  try {
    const res = await read("?action=test.refused");
    expect(res.statusCode).toBe(503);
    expect(res.json()).toEqual({ error: "unavailable" });
    expect(res.body).not.toContain("test.refused");
  } finally {
    await allowAudit(pool, { userId: admin });
  }
});

test("a filter its schema refuses is 400, and writes no row", async () => {
  const before = (await auditReads()).length;
  for (const query of [
    "?action=",
    "?action=Has%20Space",
    `?action=${"a".repeat(65)}`,
    "?user_id=not-a-uuid",
    "?outcome=maybe",
    "?since=yesterday",
    "?until=2026-02-30T00:00:00.000Z",
    "?cursor=not-a-cursor",
    `?cursor=${Buffer.from(JSON.stringify({ id: "1" })).toString("base64url")}`,
    `?cursor=${Buffer.from(JSON.stringify({ log: "9999999999999999999" })).toString("base64url")}`,
    "?action=a&action=b",
  ]) {
    const res = await read(query);
    expect(res.statusCode, query).toBe(400);
    expect(res.headers["cache-control"]).toBe("no-store");
  }
  expect((await auditReads()).length).toBe(before);
});
