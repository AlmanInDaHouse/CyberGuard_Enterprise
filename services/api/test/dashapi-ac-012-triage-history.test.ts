import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { buildTestApp, insertUserDirect, seedSession } from "./helpers/db.js";
import { allowAudit, refuseAudit } from "./helpers/triage.js";

// dashapi_ac_012 (SPEC-026 §Data contracts §3, *The audit view*; §Operational §8), its triage
// history's half: `GET /v1/triage-history` pages (205 rows as 200 and 5), filters by object and
// by time, and names the assignees' emails; each request writes `audit.read` with its filters
// before it answers, and when that row cannot be written the answer is 503 with no rows. The
// audit log's half is dashapi-ac-012-audit-log.test.ts.

const ORG = "dashapi-012";
const ADMIN = "tok-dashapi012-admin";

let apph: Awaited<ReturnType<typeof buildTestApp>>;
let config: Config;
let pool: pg.Pool;
let admin = "";

interface Item {
  history_id: string;
  object_kind: string;
  object_id: string;
  field: string;
  old_value: string | null;
  new_value: string | null;
  changed_at: string;
  changed_by_role: string;
  old_email: string | null;
  new_email: string | null;
}

function read(query: string) {
  return apph.app.inject({
    method: "GET",
    url: `/v1/triage-history${query}`,
    cookies: { cgsess: ADMIN },
  });
}

async function page(query: string) {
  const res = await read(query);
  expect(res.statusCode, res.body).toBe(200);
  expect(res.headers["cache-control"]).toBe("no-store");
  return res.json() as { items: Item[]; next_cursor: string | null };
}

/** Insert history rows directly, as the database's trigger writes them. */
async function history(
  rows: {
    org?: string;
    kind?: string;
    id: string;
    field?: string;
    old?: string | null;
    new?: string | null;
    at?: string;
  }[],
): Promise<void> {
  for (const r of rows) {
    await pool.query(
      `INSERT INTO ingest.triage_history
         (org_id, object_kind, object_id, field, old_value, new_value, changed_at, changed_by_role)
       VALUES ($1, $2, $3, $4, $5, $6, coalesce($7::timestamptz, now()), 'cg_api')`,
      [
        r.org ?? ORG,
        r.kind ?? "incident",
        r.id,
        r.field ?? "status",
        r.old ?? "open",
        r.new ?? "acknowledged",
        r.at ?? null,
      ],
    );
  }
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
    email: "admin@dashapi012.test",
    role: "admin",
    orgId: ORG,
  });
  await seedSession(config, { token: ADMIN, userId: admin, role: "admin", orgId: ORG });
});
afterAll(async () => {
  await apph?.close();
  await pool?.end();
});

test("205 rows of one object page as 200 and 5, newest first", async () => {
  const id = globalThis.crypto.randomUUID();
  await pool.query(
    `INSERT INTO ingest.triage_history
       (org_id, object_kind, object_id, field, old_value, new_value, changed_at, changed_by_role)
     SELECT $1, 'alert', $2, 'status', 'new', 'acknowledged', now(), 'cg_api'
       FROM generate_series(1, 205)`,
    [ORG, id],
  );
  const first = await page(`?object_kind=alert&object_id=${id}&limit=200`);
  expect(first.items).toHaveLength(200);
  expect(first.next_cursor).not.toBeNull();
  const second = await page(
    `?object_kind=alert&object_id=${id}&limit=200&cursor=${first.next_cursor}`,
  );
  expect(second.items).toHaveLength(5);
  expect(second.next_cursor).toBeNull();
  const ids = [...first.items, ...second.items].map((i) => BigInt(i.history_id));
  expect(new Set(ids).size).toBe(205);
  expect(ids).toEqual([...ids].sort((a, b) => (a > b ? -1 : a < b ? 1 : 0)));
  expect(Object.keys(first.items[0] ?? {}).sort()).toEqual(
    [
      "changed_at",
      "changed_by_role",
      "field",
      "history_id",
      "new_email",
      "new_value",
      "object_id",
      "object_kind",
      "old_email",
      "old_value",
    ].sort(),
  );
  expect(first.items[0]?.changed_by_role).toBe("cg_api");
});

test("the filters by object and by time hold, and another org's rows are not read", async () => {
  const a = globalThis.crypto.randomUUID();
  const b = globalThis.crypto.randomUUID();
  await history([
    { id: a, at: "2026-01-01T00:00:00.000Z" },
    { id: a, at: "2026-01-02T00:00:00.000Z" },
    { id: a, at: "2026-01-03T00:00:00.000Z" },
    { id: b, at: "2026-01-02T00:00:00.000Z" },
    { id: a, kind: "alert", at: "2026-01-02T00:00:00.000Z" },
    { id: a, org: "dashapi-012-other", at: "2026-01-02T00:00:00.000Z" },
  ]);
  const byObject = await page(`?object_kind=incident&object_id=${a}`);
  expect(byObject.items.map((i) => i.changed_at)).toEqual([
    "2026-01-03T00:00:00.000Z",
    "2026-01-02T00:00:00.000Z",
    "2026-01-01T00:00:00.000Z",
  ]);
  expect(byObject.items.every((i) => i.object_id === a && i.object_kind === "incident")).toBe(true);
  // `since` holds its own time, `until` does not.
  const window = await page(
    `?object_id=${a}&since=2026-01-02T00:00:00.000Z&until=2026-01-03T00:00:00.000Z`,
  );
  expect(window.items.map((i) => [i.object_kind, i.changed_at])).toEqual([
    ["alert", "2026-01-02T00:00:00.000Z"],
    ["incident", "2026-01-02T00:00:00.000Z"],
  ]);
  const all = await page("?since=2026-01-01T00:00:00.000Z&until=2026-01-04T00:00:00.000Z");
  expect(all.items.some((i) => i.object_id === b)).toBe(true);
  expect(all.items).toHaveLength(5);
});

test("it names the assignees' emails, read from users when the page is built", async () => {
  const analyst = await insertUserDirect(config, {
    email: "analyst@dashapi012.test",
    role: "analyst",
    orgId: ORG,
  });
  const elsewhere = await insertUserDirect(config, {
    email: "elsewhere@dashapi012-other.test",
    role: "analyst",
    orgId: "dashapi-012-other",
  });
  const id = globalThis.crypto.randomUUID();
  await history([
    { id, field: "assigned_to", old: null, new: analyst, at: "2026-02-01T00:00:00.000Z" },
    { id, field: "assigned_to", old: analyst, new: elsewhere, at: "2026-02-02T00:00:00.000Z" },
    { id, field: "status", old: "open", new: analyst, at: "2026-02-03T00:00:00.000Z" },
  ]);
  const { items } = await page(`?object_kind=incident&object_id=${id}`);
  expect(items.map((i) => [i.field, i.old_email, i.new_email])).toEqual([
    ["status", null, null],
    ["assigned_to", "analyst@dashapi012.test", null],
    ["assigned_to", null, "analyst@dashapi012.test"],
  ]);
  await pool.query("UPDATE users SET email = $2 WHERE user_id = $1", [
    analyst,
    "renamed@dashapi012.test",
  ]);
  const again = await page(`?object_kind=incident&object_id=${id}`);
  expect(again.items[2]?.new_email).toBe("renamed@dashapi012.test");
});

test("each request writes audit.read with its filters before it answers", async () => {
  const id = globalThis.crypto.randomUUID();
  await history([{ id }]);
  const before = (await auditReads()).length;
  await page(`?object_kind=incident&object_id=${id}&since=2026-01-01T00:00:00.000Z&limit=10`);
  await page("");
  const rows = (await auditReads()).slice(before);
  expect(rows).toEqual([
    {
      outcome: "ok",
      detail: {
        view: "triage_history",
        object_kind: "incident",
        object_id: id,
        since: "2026-01-01T00:00:00.000Z",
      },
    },
    { outcome: "ok", detail: { view: "triage_history" } },
  ]);
});

test("when the audit.read row cannot be written, 503 with no rows", async () => {
  const id = globalThis.crypto.randomUUID();
  await history([{ id }]);
  await refuseAudit(pool, { userId: admin });
  try {
    const res = await read(`?object_id=${id}`);
    expect(res.statusCode).toBe(503);
    expect(res.json()).toEqual({ error: "unavailable" });
    expect(res.body).not.toContain(id);
  } finally {
    await allowAudit(pool, { userId: admin });
  }
});

test("a filter its schema refuses is 400, and writes no row", async () => {
  const before = (await auditReads()).length;
  for (const query of [
    "?object_kind=user",
    "?object_id=not-a-uuid",
    "?since=yesterday",
    "?until=2026-13-01T00:00:00.000Z",
    "?cursor=not-a-cursor",
    // A day the month does not have, the year 0000, and an id past bigint's range: Postgres
    // would refuse each after the row was written.
    "?since=2026-02-30T00:00:00.000Z",
    "?until=0000-01-01T00:00:00.000Z",
    `?cursor=${Buffer.from(JSON.stringify({ id: "9999999999999999999" })).toString("base64url")}`,
    `?object_id=${globalThis.crypto.randomUUID()}&object_id=${globalThis.crypto.randomUUID()}`,
  ]) {
    const res = await read(query);
    expect(res.statusCode, query).toBe(400);
    expect(res.headers["cache-control"]).toBe("no-store");
  }
  expect((await auditReads()).length).toBe(before);
});
