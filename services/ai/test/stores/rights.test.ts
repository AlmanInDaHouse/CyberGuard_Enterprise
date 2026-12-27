import { randomUUID } from "node:crypto";
import type pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import { type ChLogin, type Database, clickHouse, freshDatabase } from "./helpers/backends.js";
import { insertMark, insertSwitch, insertText } from "./helpers/rows.js";

// triage_ac_004, the part inside the schema `ai` (SPEC-039 §Data contracts §3): every right that is
// written there and no other, read from PostgreSQL's catalogs and tried as each role. The bundle's
// own is `deploy_ac_004`.

let db: Database;
let ai: pg.Pool;
let api: pg.Pool;
let ingest: pg.Pool;

beforeAll(async () => {
  db = await freshDatabase(inject("stores"));
  ai = db.as("cg_ai");
  api = db.as("cg_api");
  ingest = db.as("cg_ingest");
  await insertText(ai, { org: "a", rating: "high" });
  await insertMark(ai, { org: "a" });
});
afterAll(async () => {
  await db?.drop();
});

/** §2's table: who writes each, and who reads it. `texts` and `cursors` are by columns for `cg_api`. */
const TABLES: Record<string, { writes: string[]; inserts?: string[]; reads: string[] }> = {
  functions: { writes: ["cg_ai"], reads: ["cg_ai", "cg_api"] },
  switches: { writes: [], inserts: ["cg_api"], reads: ["cg_ai", "cg_api"] },
  prices: { writes: [], inserts: ["cg_api"], reads: ["cg_ai", "cg_api"] },
  cursors: { writes: ["cg_ai"], reads: ["cg_ai"] },
  texts: { writes: ["cg_ai"], reads: ["cg_ai"] },
  maps: { writes: ["cg_ai"], reads: ["cg_ai"] },
  event_marks: { writes: ["cg_ai"], reads: ["cg_ai", "cg_api"] },
  acts: { writes: ["cg_ai"], reads: ["cg_ai"] },
  usage: { writes: ["cg_ai"], reads: ["cg_ai", "cg_api"] },
  notices: { writes: ["cg_ai"], reads: ["cg_ai", "cg_api", "cg_ingest"] },
  copy_requests: { writes: [], inserts: ["cg_api"], reads: ["cg_ai", "cg_api"] },
  copies: { writes: ["cg_ai"], reads: ["cg_ai", "cg_api"] },
  daily_checks: { writes: ["cg_ai"], reads: ["cg_ai", "cg_api"] },
  installation: { writes: [], reads: ["cg_ai", "cg_api"] },
};

/** Every right that a role other than the owner has on something of the schema, its columns and
 *  its functions included, as `role RIGHT name`. */
async function rightsInAi(): Promise<string[]> {
  const r = await db.as("postgres").query<{ right_: string }>(`
    SELECT coalesce(g.rolname, 'PUBLIC') || ' ' || a.privilege_type || ' ' || o.name AS right_
      FROM (SELECT 'schema' AS name, nspowner AS owner, nspacl AS acl FROM pg_namespace
             WHERE nspname = 'ai'
            UNION ALL
            SELECT relname, relowner, relacl FROM pg_class WHERE relnamespace = 'ai'::regnamespace
            UNION ALL
            SELECT c.relname || '.' || t.attname, c.relowner, t.attacl
              FROM pg_attribute t JOIN pg_class c ON c.oid = t.attrelid
             WHERE c.relnamespace = 'ai'::regnamespace AND t.attacl IS NOT NULL
            UNION ALL
            SELECT proname, proowner, coalesce(proacl, acldefault('f', proowner)) FROM pg_proc
             WHERE pronamespace = 'ai'::regnamespace) o
      CROSS JOIN LATERAL aclexplode(o.acl) a
      LEFT JOIN pg_roles g ON g.oid = a.grantee
     WHERE a.grantee <> o.owner
     ORDER BY 1`);
  return r.rows.map((row) => row.right_);
}

/** Refused for want of a right, and for nothing else. */
async function refused(pool: pg.Pool, statement: string): Promise<void> {
  const err = await pool.query(statement).then(
    () => null,
    (e: { code?: string }) => e,
  );
  expect([statement, err?.code]).toEqual([statement, "42501"]);
}

describe("triage_ac_004: PostgreSQL", () => {
  test("triage_ac_004 (the whole of it): each right of §3 in the schema ai is there and no other", async () => {
    const columns = await db.as("postgres").query<{ attname: string }>(
      `SELECT attname FROM pg_attribute
        WHERE attrelid = 'ai.texts'::regclass AND attnum > 0 AND NOT attisdropped`,
    );
    const shown = columns.rows.map((c) => c.attname).filter((c) => c !== "text" && c !== "act");
    expect(shown.length).toBe(columns.rows.length - 2);
    const expected = [
      "cg_ai USAGE schema",
      "cg_api USAGE schema",
      "cg_ingest USAGE schema",
      "cg_ingest EXECUTE delete_expired",
      ...shown.map((c) => `cg_api SELECT texts.${c}`),
      // Which of an org's switches a change has ended (ADR-0024 §3), and not what was read.
      "cg_api SELECT cursors.org_id",
      "cg_api SELECT cursors.ended_switch",
      ...Object.entries(TABLES).flatMap(([table, who]) => [
        ...who.reads.map((role) => `${role} SELECT ${table}`),
        ...who.writes.flatMap((role) => [`${role} INSERT ${table}`, `${role} UPDATE ${table}`]),
        ...(who.inserts ?? []).map((role) => `${role} INSERT ${table}`),
      ]),
    ];
    expect((await rightsInAi()).sort()).toEqual(expected.sort());
  });

  test("triage_ac_004 (as cg_ai): it reads every table, and changes no switch, price, request nor the installation's row; it deletes nothing", async () => {
    for (const t of Object.keys(TABLES)) {
      await ai.query(`SELECT * FROM ${t}`);
      await refused(ai, `DELETE FROM ${t}`);
      await refused(ai, `TRUNCATE ${t}`);
    }
    for (const t of ["switches", "prices", "copy_requests", "installation"]) {
      await refused(ai, `INSERT INTO ${t} DEFAULT VALUES`);
    }
    await refused(ai, "UPDATE switches SET turned_on = true");
    await refused(ai, "UPDATE prices SET currency = 'EUR'");
    await refused(ai, "UPDATE installation SET key_removed_at = now()");
    await refused(ai, "SELECT * FROM delete_expired()");
    await refused(ai, "CREATE TABLE mine (x integer)");
    await refused(ai, "SELECT * FROM ai_kysely_migration");
  });

  test("triage_ac_004 (as cg_ai, elsewhere): of ingest the agents' id and host name, and of the api nothing", async () => {
    await ai.query("SELECT agent_id, hostname FROM ingest.agents");
    for (const what of [
      "SELECT org_id FROM ingest.agents",
      "SELECT * FROM ingest.agents",
      "SELECT 1 FROM ingest.alerts",
      "SELECT 1 FROM ingest.incidents",
      "SELECT 1 FROM ingest.ca",
      "UPDATE ingest.agents SET hostname = 'x'",
      "SELECT 1 FROM api.users",
      "SELECT 1 FROM api.audit_log",
    ]) {
      await refused(ai, what);
    }
  });

  test("triage_ac_004 (as cg_api): what a page shows, but no map, no act, no filtered text, no act's key and nothing of what was read; three tables take a row, and none a change", async () => {
    for (const [t, who] of Object.entries(TABLES)) {
      if (who.reads.includes("cg_api")) await api.query(`SELECT * FROM ai.${t}`);
      else await refused(api, `SELECT * FROM ai.${t}`);
      await refused(api, `DELETE FROM ai.${t}`);
    }
    await api.query("SELECT text_id, rating, state, reason, kept_until FROM ai.texts");
    await refused(api, "SELECT text FROM ai.texts");
    await refused(api, "SELECT act FROM ai.texts");
    await refused(api, "SELECT 1 FROM ai.texts WHERE text = 'x'");
    await api.query("SELECT org_id, ended_switch FROM ai.cursors");
    for (const column of ["switch_id", "active", "arrived_at", "event_id", "updated_at"]) {
      await refused(api, `SELECT ${column} FROM ai.cursors`);
    }
    await refused(api, "UPDATE ai.cursors SET ended_switch = NULL");
    await insertSwitch(api, { org: "a" });
    await refused(api, "UPDATE ai.switches SET turned_on = false");
    await refused(api, "UPDATE ai.prices SET currency = 'EUR'");
    await refused(api, "UPDATE ai.copy_requests SET org_id = 'b'");
    await refused(api, "UPDATE ai.texts SET rating = 'low'");
    await refused(api, "INSERT INTO ai.event_marks DEFAULT VALUES");
    await refused(api, "INSERT INTO ai.notices DEFAULT VALUES");
    await refused(api, "SELECT * FROM ai.delete_expired()");
  });

  test("triage_ac_004 (as cg_ingest): the function that deletes runs; it reads the notices, and nothing else of the schema, and writes nothing", async () => {
    await ingest.query("SELECT * FROM ai.delete_expired()");
    for (const t of Object.keys(TABLES)) {
      if (t === "notices") await ingest.query("SELECT * FROM ai.notices");
      else await refused(ingest, `SELECT 1 FROM ai.${t}`);
      await refused(ingest, `INSERT INTO ai.${t} DEFAULT VALUES`);
      await refused(ingest, `DELETE FROM ai.${t}`);
    }
    await refused(ingest, "UPDATE ai.notices SET withdrawn_at = now()");
    await refused(ingest, "UPDATE ai.installation SET key_removed_at = NULL");
  });

  test("triage_ac_004 (the function that deletes): its owner's rights, a fixed search path and no argument", async () => {
    const r = await db.as("postgres").query(
      `SELECT pg_get_userbyid(proowner) AS owner, prosecdef, pronargs, proconfig
         FROM pg_proc WHERE pronamespace = 'ai'::regnamespace AND proname = 'delete_expired'`,
    );
    expect(r.rows).toEqual([
      {
        owner: "cg_ai_owner",
        prosecdef: true,
        pronargs: 0,
        proconfig: ["search_path=ai, pg_temp", "lock_timeout=2s"],
      },
    ]);
  });
});

/** One row a query gives, or ClickHouse's word for the refusal. */
async function askClickHouse(user: ChLogin, query: string): Promise<unknown> {
  const client = clickHouse(inject("stores"), user);
  try {
    const r = await client.query({ query, format: "JSONEachRow" });
    return await r.json();
  } catch (err) {
    return (err as { type?: string }).type;
  } finally {
    await client.close();
  }
}

describe("triage_ac_004: ClickHouse", () => {
  test("triage_ac_004 (as cg_ai): it reads the view, command lines included, and is refused the table, an insert and 61 seconds", async () => {
    const org = `rights-${randomUUID()}`;
    const admin = clickHouse(inject("stores"), "cg_admin");
    try {
      await admin.insert({
        table: "cges_events",
        values: [1007, 4001, 3002, 1001].map((class_uid) => ({
          org_id: org,
          agent_id: randomUUID(),
          event_id: randomUUID(),
          class_uid,
          activity_id: 1,
          time: "2026-12-01 10:00:00.000000000",
          process_command_line: "a line of a test",
        })),
        format: "JSONEachRow",
      });
    } finally {
      await admin.close();
    }
    expect(
      await askClickHouse(
        "cg_ai",
        `SELECT class_uid, process_command_line AS line FROM cges_events
          WHERE org_id = '${org}' ORDER BY class_uid`,
      ),
    ).toEqual([1007, 3002, 4001].map((class_uid) => ({ class_uid, line: "a line of a test" })));
    expect(await askClickHouse("cg_ai", "SELECT 1 FROM cyberguard.cges_events")).toBe(
      "ACCESS_DENIED",
    );
    expect(
      await askClickHouse("cg_ai", "SELECT 1 FROM cges_events SETTINGS max_execution_time = 61"),
    ).toBe("SETTING_CONSTRAINT_VIOLATION");
    const reader = clickHouse(inject("stores"), "cg_ai");
    try {
      await expect(
        reader.insert({ table: "cges_events", values: [{ org_id: org }], format: "JSONEachRow" }),
      ).rejects.toMatchObject({ type: "ACCESS_DENIED" });
    } finally {
      await reader.close();
    }
  });
});
