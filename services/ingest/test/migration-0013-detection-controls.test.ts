import { Kysely, PostgresDialect } from "kysely";
import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import * as migration0013 from "../src/db/migrations/0013_detection_controls.js";

// suppress_ac_007 — SPEC-031 §Data contracts §1: migration 0013_detection_controls, its structure.
// A suppression's expiry is at most 90 days after its creation and its reason is required,
// whatever the writer; its times and a rule state's are the database's; a suppression changes its
// expiry and its revocation alone, once revoked or expired never; a rule state's update changes
// `enabled` and never its key; each change writes a row of the owner's history, which refuses any
// change. The grants, which act only where the bundle's roles exist, are the api's deploy_ac_004
// test.
//
// Every assertion runs inside a BEGIN/ROLLBACK, so nothing persists in the Postgres the suite
// shares; within one transaction `now()` is the transaction's time.

const RULE = "rule.migration_0013";
const ORG = "migration-0013";

let client: pg.Client;
let config: Config;

beforeAll(async () => {
  config = inject("ingestConfig");
  client = new pg.Client({ connectionString: config.INGEST_PG_URL });
  await client.connect();
});
afterAll(async () => {
  await client?.end();
});

/** Runs `body` in a transaction that is always rolled back. */
async function rolledBack(body: () => Promise<void>): Promise<void> {
  await client.query("BEGIN");
  try {
    await body();
  } finally {
    await client.query("ROLLBACK");
  }
}

/** Runs `text` under a savepoint and returns the SQLSTATE it failed with, or null. */
async function failure(text: string, params: unknown[] = []): Promise<string | null> {
  await client.query("SAVEPOINT s");
  const code = await client.query(text, params).then(
    () => null,
    (e: unknown) => (e as { code?: string }).code ?? "unknown",
  );
  await client.query(code === null ? "RELEASE SAVEPOINT s" : "ROLLBACK TO SAVEPOINT s");
  return code;
}

async function catalogRule(): Promise<void> {
  await client.query(
    `INSERT INTO detection_rules (rule_id, title, level, category, severity_id, class_uid, cg_mitre, loaded)
     VALUES ($1, 't', 'high', 'process_creation', 4, 1007, '{"tactics":[],"techniques":[]}', true)
     ON CONFLICT (rule_id) DO NOTHING`,
    [RULE],
  );
}

/** An active suppression, its expiry `days` after the database's present. */
async function suppression(days = 30): Promise<string> {
  const id = globalThis.crypto.randomUUID();
  await client.query(
    `INSERT INTO alert_suppressions
       (suppression_id, org_id, rule_id, image, reason, created_by, expires_at)
     VALUES ($1, $2, $3, 'C:/x.exe', 'noisy tool', gen_random_uuid(), now() + make_interval(days => $4))`,
    [id, ORG, RULE, days],
  );
  return id;
}

/** A suppression created in the past, written with the session's triggers off. */
async function pastSuppression(createdAgo: string, expiresIn: string): Promise<string> {
  const id = globalThis.crypto.randomUUID();
  await client.query("SET LOCAL session_replication_role = replica");
  await client.query(
    `INSERT INTO alert_suppressions
       (suppression_id, org_id, rule_id, reason, created_at, created_by, expires_at)
     VALUES ($1, $2, $3, 'old', now() - $4::interval, gen_random_uuid(), now() + $5::interval)`,
    [id, ORG, RULE, createdAgo, expiresIn],
  );
  await client.query("SET LOCAL session_replication_role = origin");
  return id;
}

interface HistoryRow {
  object_kind: string;
  object_id: string;
  field: string;
  old_value: string | null;
  new_value: string | null;
  reason: string | null;
  at_now: boolean;
  changed_by_role: string;
}

async function history(objectId: string): Promise<HistoryRow[]> {
  const r = await client.query<HistoryRow>(
    `SELECT object_kind, object_id, field, old_value, new_value, reason,
            changed_at = now() AS at_now, changed_by_role
       FROM detection_control_history WHERE org_id = $1 AND object_id = $2 ORDER BY history_id`,
    [ORG, objectId],
  );
  return r.rows;
}

async function sessionUser(): Promise<string> {
  const r = await client.query<{ u: string }>("SELECT session_user::text AS u");
  return r.rows[0]?.u ?? "";
}

/** A time as the history writes it: ISO 8601 in UTC, to the microsecond. */
async function iso(expression: string, params: unknown[] = []): Promise<string> {
  const r = await client.query<{ t: string }>(
    `SELECT to_char((${expression}) AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS t`,
    params,
  );
  return r.rows[0]?.t ?? "";
}

test("suppress_ac_007: an expiry past 90 days after the creation, at the insert or an update, and a missing reason are refused", async () => {
  await rolledBack(async () => {
    await catalogRule();
    const id = globalThis.crypto.randomUUID();
    expect(
      await failure(
        `INSERT INTO alert_suppressions
           (suppression_id, org_id, rule_id, reason, created_by, expires_at)
         VALUES ($1, $2, $3, 'r', gen_random_uuid(), now() + interval '90 days 1 second')`,
        [id, ORG, RULE],
      ),
    ).toBe("23514");
    for (const reason of [null, ""]) {
      expect(
        await failure(
          `INSERT INTO alert_suppressions
             (suppression_id, org_id, rule_id, reason, created_by, expires_at)
           VALUES ($1, $2, $3, $4, gen_random_uuid(), now() + interval '1 day')`,
          [id, ORG, RULE, reason],
        ),
      ).toBe(reason === null ? "23502" : "23514");
    }
    expect(
      await failure(
        `INSERT INTO alert_suppressions
           (suppression_id, org_id, rule_id, reason, created_by, expires_at)
         VALUES ($1, $2, $3, $4, gen_random_uuid(), now() + interval '1 day')`,
        [id, ORG, RULE, "x".repeat(501)],
      ),
    ).toBe("23514");
    // Exactly 90 days passes; at an update, a day more is refused.
    const s = await suppression(90);
    expect(
      await failure(
        "UPDATE alert_suppressions SET expires_at = expires_at + interval '1 day' WHERE suppression_id = $1",
        [s],
      ),
    ).toBe("23514");
  });
});

test("suppress_ac_007: the times are the database's, whatever an insert or an update sends", async () => {
  await rolledBack(async () => {
    await catalogRule();
    const id = globalThis.crypto.randomUUID();
    await client.query(
      `INSERT INTO alert_suppressions
         (suppression_id, org_id, rule_id, reason, created_at, created_by, expires_at,
          revoked_at, revoked_by)
       VALUES ($1, $2, $3, 'r', now() - interval '100 days', gen_random_uuid(),
               now() + interval '30 days', now() - interval '1 day', gen_random_uuid())`,
      [id, ORG, RULE],
    );
    const r = await client.query<{ at_now: boolean; revoked: boolean }>(
      `SELECT created_at = now() AS at_now, revoked_at IS NOT NULL OR revoked_by IS NOT NULL AS revoked
         FROM alert_suppressions WHERE suppression_id = $1`,
      [id],
    );
    expect(r.rows).toEqual([{ at_now: true, revoked: false }]);
    // A revocation's time is the database's too.
    await client.query(
      `UPDATE alert_suppressions SET revoked_at = now() - interval '5 days', revoked_by = gen_random_uuid()
        WHERE suppression_id = $1`,
      [id],
    );
    const revoked = await client.query<{ at_now: boolean }>(
      "SELECT revoked_at = now() AS at_now FROM alert_suppressions WHERE suppression_id = $1",
      [id],
    );
    expect(revoked.rows).toEqual([{ at_now: true }]);
    // And a rule state's change.
    await client.query(
      `INSERT INTO rule_states (org_id, rule_id, enabled, reason, changed_at, changed_by)
       VALUES ($1, $2, false, 'not for us', now() - interval '3 days', gen_random_uuid())`,
      [ORG, RULE],
    );
    const state = await client.query<{ at_now: boolean }>(
      "SELECT changed_at = now() AS at_now FROM rule_states WHERE org_id = $1 AND rule_id = $2",
      [ORG, RULE],
    );
    expect(state.rows).toEqual([{ at_now: true }]);
  });
});

test("suppress_ac_007: a revocation is set once, and one that leaves the expiry passes on an active suppression", async () => {
  await rolledBack(async () => {
    await catalogRule();
    const s = await suppression();
    expect(
      await failure(
        "UPDATE alert_suppressions SET revoked_at = now(), revoked_by = gen_random_uuid() WHERE suppression_id = $1",
        [s],
      ),
    ).toBeNull();
    expect(
      await failure(
        "UPDATE alert_suppressions SET revoked_at = NULL, revoked_by = NULL WHERE suppression_id = $1",
        [s],
      ),
    ).toBe("P0001");
    expect(
      await failure(
        "UPDATE alert_suppressions SET revoked_by = gen_random_uuid() WHERE suppression_id = $1",
        [s],
      ),
    ).toBe("P0001");
    // A revocation without its author, or an author without the revocation, is refused.
    const t = await suppression();
    expect(
      await failure("UPDATE alert_suppressions SET revoked_at = now() WHERE suppression_id = $1", [
        t,
      ]),
    ).toBe("23514");
  });
});

test("suppress_ac_007: an expired or revoked suppression never changes; nor does an expiry that has passed, a condition, the reason or the rule", async () => {
  await rolledBack(async () => {
    await catalogRule();
    const expired = await pastSuppression("10 days", "-1 day");
    for (const set of [
      "expires_at = now() + interval '1 day'",
      "revoked_at = now(), revoked_by = gen_random_uuid()",
    ]) {
      expect(
        await failure(`UPDATE alert_suppressions SET ${set} WHERE suppression_id = $1`, [expired]),
        set,
      ).toBe("P0001");
    }
    const revoked = await suppression();
    await client.query(
      "UPDATE alert_suppressions SET revoked_at = now(), revoked_by = gen_random_uuid() WHERE suppression_id = $1",
      [revoked],
    );
    expect(
      await failure(
        "UPDATE alert_suppressions SET expires_at = now() + interval '2 days' WHERE suppression_id = $1",
        [revoked],
      ),
    ).toBe("P0001");

    const active = await suppression();
    expect(
      await failure(
        "UPDATE alert_suppressions SET expires_at = now() - interval '1 second' WHERE suppression_id = $1",
        [active],
      ),
    ).toBe("P0001");
    for (const set of [
      "image = 'C:/y.exe'",
      "agent_id = gen_random_uuid()",
      "src_ip = '10.0.0.0/8'",
      "user_name = 'bob'",
      "reason = 'another reason'",
      `rule_id = '${RULE}_other'`,
      "org_id = 'another-org'",
      "created_by = gen_random_uuid()",
      "created_at = now() - interval '1 day'",
    ]) {
      expect(
        await failure(`UPDATE alert_suppressions SET ${set} WHERE suppression_id = $1`, [active]),
        set,
      ).toBe("P0001");
    }
    // The expiry changes, shorter or longer within its 90 days.
    expect(
      await failure(
        "UPDATE alert_suppressions SET expires_at = now() + interval '5 days' WHERE suppression_id = $1",
        [active],
      ),
    ).toBeNull();
    expect(
      await failure(
        "UPDATE alert_suppressions SET expires_at = now() + interval '60 days' WHERE suppression_id = $1",
        [active],
      ),
    ).toBeNull();
  });
});

test("suppress_ac_007: a rule state's update that leaves enabled, or changes its org or rule, is refused", async () => {
  await rolledBack(async () => {
    await catalogRule();
    await client.query(
      `INSERT INTO rule_states (org_id, rule_id, enabled, reason, changed_by)
       VALUES ($1, $2, false, 'not for us', gen_random_uuid())`,
      [ORG, RULE],
    );
    const where = `WHERE org_id = '${ORG}' AND rule_id = '${RULE}'`;
    expect(await failure(`UPDATE rule_states SET reason = 'still off' ${where}`)).toBe("P0001");
    expect(
      await failure(`UPDATE rule_states SET enabled = false, reason = 'still off' ${where}`),
    ).toBe("P0001");
    expect(
      await failure(`UPDATE rule_states SET enabled = true, org_id = 'another-org' ${where}`),
    ).toBe("P0001");
    expect(
      await failure(`UPDATE rule_states SET enabled = true, rule_id = '${RULE}_x' ${where}`),
    ).toBe("P0001");
    expect(
      await failure(`UPDATE rule_states SET enabled = true, reason = 'back on' ${where}`),
    ).toBeNull();
    // A reason is required, of at most 500 code points.
    expect(
      await failure(
        `INSERT INTO rule_states (org_id, rule_id, enabled, reason, changed_by)
         VALUES ('another-org', $1, false, '', gen_random_uuid())`,
        [RULE],
      ),
    ).toBe("23514");
  });
});

test("suppress_ac_007: each change writes its history row, which refuses an update, a delete and a truncate", async () => {
  await rolledBack(async () => {
    await catalogRule();
    const role = await sessionUser();
    const s = await suppression(30);
    const created = await iso("now() + interval '30 days'");
    await client.query(
      "UPDATE alert_suppressions SET expires_at = now() + interval '10 days' WHERE suppression_id = $1",
      [s],
    );
    const shortened = await iso("now() + interval '10 days'");
    await client.query(
      "UPDATE alert_suppressions SET revoked_at = now(), revoked_by = gen_random_uuid() WHERE suppression_id = $1",
      [s],
    );
    const at = await iso("now()");
    const base = { object_kind: "suppression", object_id: s, at_now: true, changed_by_role: role };
    expect(await history(s)).toEqual([
      { ...base, field: "created", old_value: null, new_value: created, reason: null },
      { ...base, field: "expires_at", old_value: created, new_value: shortened, reason: null },
      { ...base, field: "revoked_at", old_value: null, new_value: at, reason: null },
    ]);

    await client.query(
      `INSERT INTO rule_states (org_id, rule_id, enabled, reason, changed_by)
       VALUES ($1, $2, false, 'not for us', gen_random_uuid())`,
      [ORG, RULE],
    );
    await client.query(
      "UPDATE rule_states SET enabled = true, reason = 'back on' WHERE org_id = $1 AND rule_id = $2",
      [ORG, RULE],
    );
    const rule = { object_kind: "rule", object_id: RULE, at_now: true, changed_by_role: role };
    expect(await history(RULE)).toEqual([
      { ...rule, field: "enabled", old_value: null, new_value: "false", reason: "not for us" },
      { ...rule, field: "enabled", old_value: "false", new_value: "true", reason: "back on" },
    ]);

    expect(
      await failure("UPDATE detection_control_history SET new_value = 'x' WHERE object_id = $1", [
        s,
      ]),
    ).toBe("P0001");
    expect(await failure("DELETE FROM detection_control_history WHERE object_id = $1", [s])).toBe(
      "P0001",
    );
    expect(await failure("TRUNCATE detection_control_history")).toBe("P0001");
    expect(await history(s)).toHaveLength(3);
  });
});

test("suppress_ac_007: the history's writer runs as its owner and resolves names in ingest first; the guards resolve nothing through the search path", async () => {
  const r = await client.query<{ proname: string; prosecdef: boolean; proconfig: string[] }>(
    `SELECT p.proname, p.prosecdef, p.proconfig FROM pg_proc p
       JOIN pg_namespace n ON n.oid = p.pronamespace
      WHERE n.nspname = 'ingest'
        AND p.proname IN ('detection_control_history_record', 'alert_suppressions_guard',
                          'rule_states_guard')
      ORDER BY p.proname`,
  );
  expect(r.rows).toEqual([
    {
      proname: "alert_suppressions_guard",
      prosecdef: false,
      proconfig: ["search_path=pg_catalog, pg_temp"],
    },
    {
      proname: "detection_control_history_record",
      prosecdef: true,
      proconfig: ["search_path=ingest, pg_temp"],
    },
    {
      proname: "rule_states_guard",
      prosecdef: false,
      proconfig: ["search_path=pg_catalog, pg_temp"],
    },
  ]);
});

/** What the migration made: its tables' columns and constraints, its triggers, its indexes and
 *  its functions, as the catalogs describe them. */
async function structure(): Promise<unknown> {
  const tables = [
    "detection_rules",
    "rule_states",
    "alert_suppressions",
    "detection_control_history",
    "alerts",
  ];
  const q = async (text: string, params: unknown[] = [tables]) =>
    (await client.query(text, params)).rows;
  return {
    columns: await q(
      `SELECT table_name, column_name, data_type, is_nullable, column_default
         FROM information_schema.columns
        WHERE table_schema = 'ingest' AND table_name = ANY($1) ORDER BY 1, 2`,
    ),
    constraints: await q(
      `SELECT c.conrelid::regclass::text AS t, c.conname, pg_get_constraintdef(c.oid) AS def
         FROM pg_constraint c JOIN pg_class r ON r.oid = c.conrelid
         JOIN pg_namespace n ON n.oid = r.relnamespace
        WHERE n.nspname = 'ingest' AND r.relname = ANY($1) ORDER BY 1, 2`,
    ),
    triggers: await q(
      `SELECT r.relname, t.tgname, pg_get_triggerdef(t.oid) AS def
         FROM pg_trigger t JOIN pg_class r ON r.oid = t.tgrelid
         JOIN pg_namespace n ON n.oid = r.relnamespace
        WHERE n.nspname = 'ingest' AND r.relname = ANY($1) AND NOT t.tgisinternal ORDER BY 1, 2`,
    ),
    indexes: await q(
      `SELECT tablename, indexname, indexdef FROM pg_indexes
        WHERE schemaname = 'ingest' AND tablename = ANY($1) ORDER BY 1, 2`,
    ),
    functions: await q(
      `SELECT p.proname, p.prosecdef, p.proconfig, md5(p.prosrc) AS src FROM pg_proc p
         JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'ingest'
          AND p.proname IN ('alert_suppressions_guard', 'rule_states_guard',
                            'detection_control_history_record', 'detection_control_history_write_once')
        ORDER BY 1`,
      [],
    ),
  };
}

test("suppress_ac_007: the migration run twice changes nothing", async () => {
  const before = await structure();
  expect((before as { triggers: unknown[] }).triggers.length).toBeGreaterThanOrEqual(6);
  const pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
  const db = new Kysely<unknown>({ dialect: new PostgresDialect({ pool }) });
  try {
    await db.transaction().execute(async (trx) => {
      await migration0013.up(trx);
    });
  } finally {
    await db.destroy();
  }
  expect(await structure()).toEqual(before);
});
