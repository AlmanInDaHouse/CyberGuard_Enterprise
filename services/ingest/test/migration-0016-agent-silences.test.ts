import { Kysely, type Migration, PostgresDialect } from "kysely";
import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";

// SPEC-036 Amendment 2026-12-25 §3 and §4 — migration 0016_agent_silences, its structure: the
// agents' columns, `agent_silences`, `silence_summaries`, and the two functions ingest's runtime
// role may call, each of which checks the whole of its condition itself. The `alerts` constraint
// is silent_ac_007's, the grants the api's deploy_ac_004 test's, and the functions as the
// runtime role silent_ac_013's and 015's.
//
// Every assertion runs inside a BEGIN/ROLLBACK, so nothing persists in the Postgres the suite
// shares; within one transaction `now()` is the transaction's time.

const MIGRATION = "../src/db/migrations/0016_agent_silences.js";
const ORG = "migration-0016";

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

async function agent(): Promise<string> {
  const id = globalThis.crypto.randomUUID();
  await client.query(
    `INSERT INTO agents (agent_id, org_id, pubkey, cert_pem, expires_at, last_seen)
     VALUES ($1, $2, '\\x00', 'c', now() + interval '1 day', now())`,
    [id, ORG],
  );
  return id;
}

interface SilenceFixture {
  agentId: string;
  /** An expression of SQL. */
  since?: string;
  resumed?: string;
  ended?: string | null;
  afterAlert?: boolean;
  alertId?: string | null;
  incidentId?: string | null;
}

function silence(s: SilenceFixture): { text: string; values: unknown[] } {
  return {
    text: `INSERT INTO agent_silences
             (agent_id, silent_since, org_id, after_alert, alert_id, incident_id, resumed_at, ended)
           VALUES ($1, ${s.since ?? "now() - interval '1 hour'"}, $2, $3, $4, $5,
                   ${s.resumed ?? "NULL"}, $6)`,
    values: [
      s.agentId,
      ORG,
      s.afterAlert ?? false,
      s.alertId ?? null,
      s.incidentId ?? null,
      s.ended ?? null,
    ],
  };
}

async function insertSilence(s: SilenceFixture): Promise<void> {
  const { text, values } = silence(s);
  await client.query(text, values);
}

const silenceFailure = (s: SilenceFixture) => {
  const { text, values } = silence(s);
  return failure(text, values);
};

/** An alert of a built-in rule and its incident, as the scan writes them, an hour ago. */
async function raised(
  agentId: string,
  ruleId = "cg.agent_silent",
): Promise<{ alertId: string; incidentId: string }> {
  const alertId = globalThis.crypto.randomUUID();
  const incidentId = globalThis.crypto.randomUUID();
  await client.query(
    `INSERT INTO alerts (alert_id, org_id, agent_id, title, severity_id, cg_detection_source,
       rule_id, source_events, heuristic_score, final_score, dedup_key, event_time)
     VALUES ($1, $2, $3, 't', 3, 'rule', $4, '{}', 0.6, 0.6, gen_random_uuid()::text,
             now() - interval '1 hour')`,
    [alertId, ORG, agentId, ruleId],
  );
  await client.query(
    `INSERT INTO incidents (incident_id, org_id, agent_id, title, alert_ids, severity_id,
       grouping_key, window_start)
     SELECT $1, $2, $3::uuid, 't', ARRAY[$4::uuid], 3,
            $2::text || '::' || $3::uuid || '::silence/'
              || floor(extract(epoch FROM now() - interval '1 hour') * 1000)::bigint || '::1',
            now()`,
    [incidentId, ORG, agentId, alertId],
  );
  return { alertId, incidentId };
}

async function statuses(ids: { alertId: string; incidentId: string }): Promise<string[]> {
  const r = await client.query<{ status: string }>(
    `SELECT status FROM incidents WHERE incident_id = $1
     UNION ALL SELECT status FROM alerts WHERE alert_id = $2`,
    [ids.incidentId, ids.alertId],
  );
  return r.rows.map((row) => row.status);
}

async function resolve(incidentId: string): Promise<boolean | undefined> {
  const r = await client.query<{ done: boolean }>("SELECT agent_silences_resolve($1) AS done", [
    incidentId,
  ]);
  return r.rows[0]?.done;
}

test("an agent's columns are empty until it reports, and hold §1's and §3's words alone", async () => {
  await rolledBack(async () => {
    const id = await agent();
    const columns = await client.query(
      `SELECT host_kind, leaving, always_on, last_silence_since, last_silence_until,
              last_silence_leaving, last_silence_ended, last_silence_taken, summary_silent_since,
              summary_announced_since, summary_unheard_since
         FROM agents WHERE agent_id = $1`,
      [id],
    );
    expect(columns.fields).toHaveLength(11);
    expect(new Set(Object.values(columns.rows[0] as object))).toEqual(new Set([null]));
    const set = (text: string) => failure(`UPDATE agents SET ${text} WHERE agent_id = $1`, [id]);
    for (const kind of ["server", "workstation"]) {
      expect(await set(`host_kind = '${kind}'`), kind).toBeNull();
    }
    expect(await set("host_kind = 'laptop'")).toBe("23514");
    for (const leaving of ["stop", "shutdown", "suspend"]) {
      expect(await set(`leaving = '${leaving}'`), leaving).toBeNull();
    }
    expect(await set("leaving = 'crash'")).toBe("23514");
    // The last reading is whole or absent, in §3's words.
    const reading = (ended: string) =>
      set(
        `last_silence_since = now() - interval '1 hour', last_silence_until = now(),
         last_silence_ended = '${ended}', last_silence_taken = false`,
      );
    for (const ended of ["windows_started", "agent_started", "reached_again", "unknown"]) {
      expect(await reading(ended), ended).toBeNull();
    }
    expect(await reading("asleep")).toBe("23514");
    expect(await set("last_silence_taken = NULL")).toBe("23514");
    expect(await set("last_silence_ended = NULL")).toBe("23514");
    expect(await set("last_silence_leaving = 'crash'")).toBe("23514");
  });
});

test("a silence's row: once per start, ended as it resumed, its alert and its incident together", async () => {
  await rolledBack(async () => {
    const agentId = await agent();
    const ids = await raised(agentId);
    await insertSilence({ agentId });
    expect(await silenceFailure({ agentId })).toBe("23505");
    const later = { agentId, since: "now() - interval '30 minutes'" };
    // Its end is after its start, and has its reading.
    expect(await silenceFailure({ ...later, resumed: later.since, ended: "reached_again" })).toBe(
      "23514",
    );
    expect(await silenceFailure({ ...later, resumed: "now()" })).toBe("23514");
    expect(await silenceFailure({ ...later, ended: "unknown" })).toBe("23514");
    expect(await silenceFailure({ ...later, resumed: "now()", ended: "asleep" })).toBe("23514");
    // An alert without its incident, or the reverse, and ids of neither.
    expect(await silenceFailure({ ...later, alertId: ids.alertId })).toBe("23514");
    expect(await silenceFailure({ ...later, incidentId: ids.incidentId })).toBe("23514");
    const stranger = globalThis.crypto.randomUUID();
    expect(await silenceFailure({ ...later, alertId: stranger, incidentId: stranger })).toBe(
      "23503",
    );
    expect(await silenceFailure({ agentId: stranger })).toBe("23503");
    expect(await silenceFailure({ ...later, ...ids })).toBeNull();
    const row = await client.query(
      `SELECT detected_at = now() AS detected_now, leaving, after_alert, resumed_at, ended
         FROM agent_silences WHERE agent_id = $1 ORDER BY silent_since LIMIT 1`,
      [agentId],
    );
    expect(row.rows).toEqual([
      { detected_now: true, leaving: null, after_alert: false, resumed_at: null, ended: null },
    ]);
  });
});

test("a summary's row: one per org and day, its outcome with its time", async () => {
  await rolledBack(async () => {
    const claim = "INSERT INTO silence_summaries (org_id, day) VALUES ($1, '2026-12-26')";
    await client.query(claim, [ORG]);
    expect(await failure(claim, [ORG])).toBe("23505");
    expect(await failure(claim, [`${ORG}-b`])).toBeNull();
    const row = await client.query(
      `SELECT claimed_at = now() AS claimed_now, outcome, outcome_at
         FROM silence_summaries WHERE org_id = $1`,
      [ORG],
    );
    expect(row.rows).toEqual([{ claimed_now: true, outcome: null, outcome_at: null }]);
    const set = (text: string) =>
      failure(`UPDATE silence_summaries SET ${text} WHERE org_id = $1`, [ORG]);
    for (const outcome of ["sent", "failed", "nothing"]) {
      expect(await set(`outcome = '${outcome}', outcome_at = now()`), outcome).toBeNull();
    }
    expect(await set("outcome = 'lost', outcome_at = now()")).toBe("23514");
    expect(await set("outcome_at = NULL")).toBe("23514");
  });
});

/** When an agent came back, for its incident to close: 15 minutes ago. */
const BACK = "now() - interval '15 minutes'";

/** An alert of a rule file on the agent. */
async function ruleAlert(agentId: string, at: string, severity = 3): Promise<void> {
  await client.query(
    `INSERT INTO alerts (alert_id, org_id, agent_id, title, severity_id, cg_detection_source,
       rule_id, source_events, heuristic_score, final_score, dedup_key, event_time)
     VALUES (gen_random_uuid(), $1, $2, 't', $3, 'rule', 'rule.x', ARRAY[gen_random_uuid()], 0.6,
             0.6, gen_random_uuid()::text, ${at})`,
    [ORG, agentId, severity],
  );
}

test("agent_silences_resolve closes an incident of cg.agent_silent that a network explains, and its alert", async () => {
  await rolledBack(async () => {
    const agentId = await agent();
    const other = await agent();
    const ids = await raised(agentId);
    await insertSilence({ agentId, ...ids, resumed: BACK, ended: "reached_again" });
    await insertSilence({ agentId: other, ...ids, resumed: BACK, ended: "reached_again" });
    // What came after its return, or is below Medium, keeps nothing open.
    await ruleAlert(agentId, "now() - interval '14 minutes'");
    await ruleAlert(agentId, "now() - interval '30 minutes'", 2);
    expect(await resolve(ids.incidentId)).toBe(true);
    expect(await statuses(ids)).toEqual(["resolved", "resolved"]);
    const history = await client.query(
      `SELECT object_kind, field, old_value, new_value, changed_by_role = session_user AS by_session
         FROM triage_history WHERE org_id = $1 ORDER BY history_id`,
      [ORG],
    );
    const change = { field: "status", new_value: "resolved", by_session: true };
    expect(history.rows).toEqual([
      { object_kind: "incident", old_value: "open", ...change },
      { object_kind: "alert", old_value: "new", ...change },
    ]);
    // A second call finds it closed.
    expect(await resolve(ids.incidentId)).toBe(false);
  });
});

test("agent_silences_resolve checks the whole condition itself", async () => {
  const ended = { resumed: BACK, ended: "reached_again" };
  const cases: [string, (agentId: string) => Promise<{ alertId: string; incidentId: string }>][] = [
    [
      "an agent still away",
      async (agentId) => {
        const ids = await raised(agentId);
        await insertSilence({ agentId, ...ids, ...ended });
        await insertSilence({ agentId: await agent(), ...ids });
        return ids;
      },
    ],
    ...["windows_started", "agent_started", "unknown"].map((reading): (typeof cases)[number] => [
      `one that ended ${reading}`,
      async (agentId) => {
        const ids = await raised(agentId);
        await insertSilence({ agentId, ...ids, ...ended });
        await insertSilence({
          agentId: await agent(),
          ...ids,
          resumed: BACK,
          ended: reading,
        });
        return ids;
      },
    ]),
    [
      "one that followed an alert",
      async (agentId) => {
        const ids = await raised(agentId);
        await insertSilence({ agentId, ...ids, ...ended, afterAlert: true });
        return ids;
      },
    ],
    [
      "one of a group back for less than 15 minutes",
      async (agentId) => {
        const ids = await raised(agentId);
        await insertSilence({ agentId, ...ids, ...ended });
        await insertSilence({
          agentId: await agent(),
          ...ids,
          ...ended,
          resumed: "now() - interval '14 minutes 59 seconds'",
        });
        return ids;
      },
    ],
    [
      "something detected on the computer while it was away",
      async (agentId) => {
        const ids = await raised(agentId);
        await insertSilence({ agentId, ...ids, ...ended });
        await ruleAlert(agentId, "now() - interval '15 minutes'");
        return ids;
      },
    ],
    [
      "one whose alert before it came late",
      async (agentId) => {
        const ids = await raised(agentId);
        await insertSilence({ agentId, ...ids, ...ended });
        await ruleAlert(agentId, "now() - interval '90 minutes'");
        return ids;
      },
    ],
    [
      "an incident of cg.agent_stopped",
      async (agentId) => {
        const ids = await raised(agentId, "cg.agent_stopped");
        await insertSilence({ agentId, ...ids, ...ended });
        return ids;
      },
    ],
    ["no silence of its own", async (agentId) => raised(agentId)],
    [
      "an assignee",
      async (agentId) => {
        const ids = await raised(agentId);
        await insertSilence({ agentId, ...ids, ...ended });
        await client.query("UPDATE incidents SET assigned_to = 'u' WHERE incident_id = $1", [
          ids.incidentId,
        ]);
        return ids;
      },
    ],
    [
      "a rule file's incident that a silence's row names",
      async (agentId) => {
        const ids = await raised(agentId);
        await client.query("UPDATE incidents SET grouping_key = $2 WHERE incident_id = $1", [
          ids.incidentId,
          `${ORG}::${agentId}::defense-evasion::1`,
        ]);
        await insertSilence({ agentId, ...ids, ...ended });
        return ids;
      },
    ],
  ];
  for (const [name, seed] of cases) {
    await rolledBack(async () => {
      const ids = await seed(await agent());
      expect(await resolve(ids.incidentId), name).toBe(false);
      expect(await statuses(ids), name).toEqual(["open", "new"]);
    });
  }
  for (const status of ["acknowledged", "investigating", "contained", "false_positive"]) {
    await rolledBack(async () => {
      const agentId = await agent();
      const ids = await raised(agentId);
      await insertSilence({ agentId, ...ids, ...ended });
      await client.query("UPDATE incidents SET status = $2 WHERE incident_id = $1", [
        ids.incidentId,
        status,
      ]);
      expect(await resolve(ids.incidentId), status).toBe(false);
      expect(await statuses(ids)).toEqual([status, "new"]);
    });
  }
  await rolledBack(async () => {
    expect(await resolve(globalThis.crypto.randomUUID())).toBe(false);
  });
});

test("agent_silences_resolve leaves an alert that someone triaged as it is", async () => {
  await rolledBack(async () => {
    const agentId = await agent();
    const ids = await raised(agentId);
    await insertSilence({ agentId, ...ids, resumed: BACK, ended: "reached_again" });
    await client.query("UPDATE alerts SET status = 'acknowledged' WHERE alert_id = $1", [
      ids.alertId,
    ]);
    expect(await resolve(ids.incidentId)).toBe(true);
    expect(await statuses(ids)).toEqual(["resolved", "acknowledged"]);
  });
});

test("a silence's alert and incident, once written, are not changed; its end and its reading are", async () => {
  await rolledBack(async () => {
    const agentId = await agent();
    const ids = await raised(agentId);
    const others = await raised(await agent());
    await insertSilence({ agentId });
    const set = (text: string, values: unknown[] = []) =>
      failure(`UPDATE agent_silences SET ${text} WHERE org_id = $1`, [ORG, ...values]);
    const link = "alert_id = $2, incident_id = $3";
    expect(await set(link, [ids.alertId, ids.incidentId])).toBeNull();
    expect(await set(link, [ids.alertId, ids.incidentId])).toBeNull();
    expect(await set("alert_id = NULL, incident_id = NULL")).toBe("P0001");
    expect(await set(link, [others.alertId, ids.incidentId])).toBe("P0001");
    expect(await set(link, [ids.alertId, others.incidentId])).toBe("P0001");
    expect(await set("resumed_at = now(), ended = 'unknown'")).toBeNull();
  });
});

test("agent_silences_expire deletes a row without an alert 30 days after its end or the revocation, and no other", async () => {
  await rolledBack(async () => {
    const days = (n: number, seconds = 0) =>
      `now() - interval '${n} days' - interval '${seconds} seconds'`;
    const ended = await agent();
    const raisedOne = await agent();
    const open = await agent();
    const revoked = await agent();
    const lately = await agent();
    const old = { since: days(40), ended: "unknown" };
    await insertSilence({ agentId: ended, ...old, resumed: days(30) });
    await insertSilence({ agentId: ended, ...old, since: days(39), resumed: days(30, -1) });
    const ids = await raised(raisedOne);
    await insertSilence({ agentId: raisedOne, ...old, resumed: days(35), ...ids });
    await insertSilence({ agentId: open, since: days(400) });
    await insertSilence({ agentId: revoked, since: days(60) });
    await insertSilence({ agentId: lately, since: days(60) });
    // The revocation's time is the database's: its trigger is put aside to write an older one.
    await client.query("ALTER TABLE agents DISABLE TRIGGER agents_write_once");
    for (const [id, at] of [
      [revoked, days(30)],
      [lately, days(29)],
    ] as const) {
      await client.query(
        `UPDATE agents SET revoked_at = ${at}, revocation_reason = 'r' WHERE agent_id = $1`,
        [id],
      );
    }
    const left = async () =>
      (
        await client.query<{ agent_id: string }>(
          "SELECT agent_id FROM agent_silences WHERE org_id = $1",
          [ORG],
        )
      ).rows.map((r) => r.agent_id);
    expect(await left()).toHaveLength(6);
    const n = await client.query<{ n: string }>("SELECT agent_silences_expire() AS n");
    expect(Number(n.rows[0]?.n)).toBeGreaterThanOrEqual(2);
    expect((await left()).sort()).toEqual([ended, raisedOne, open, lately].sort());
  });
});

/** What the migration made, as the catalogs describe it. */
async function structure(): Promise<Record<string, Record<string, unknown>[]>> {
  const tables = ["agents", "agent_silences", "alerts", "silence_summaries"];
  const q = async (text: string, params: unknown[] = [tables]) =>
    (await client.query<Record<string, unknown>>(text, params)).rows;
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
    indexes: await q(
      `SELECT tablename, indexname, indexdef FROM pg_indexes
        WHERE schemaname = 'ingest' AND tablename = ANY($1) ORDER BY 1, 2`,
    ),
    functions: await q(
      `SELECT p.proname, p.prosecdef, p.proconfig, p.proacl::text AS acl, md5(p.prosrc) AS src
         FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'ingest' AND p.proname LIKE 'agent!_silences!_%' ESCAPE '!'
        ORDER BY 1`,
      [],
    ),
  };
}

test("the two functions run as their owner, resolve names in ingest's schema first, and are closed to PUBLIC", async () => {
  const { functions } = await structure();
  expect(functions?.filter((f) => f.prosecdef).map(({ src: _src, ...f }) => f)).toEqual(
    ["agent_silences_expire", "agent_silences_resolve"].map((proname) => ({
      proname,
      prosecdef: true,
      proconfig: ["search_path=ingest, pg_temp"],
      // The owner's own right, and none of PUBLIC's.
      acl: expect.stringMatching(/^\{[a-z_]+=X\/[a-z_]+\}$/),
    })),
  );
});

test("the migration run twice changes nothing", async () => {
  const before = await structure();
  expect(
    before.indexes
      ?.filter((i) => i.tablename === "agent_silences" || i.indexname === "alerts_agent_event")
      .map((i) => String(i.indexdef).replace(/^.* USING btree /, "")),
  ).toEqual([
    "(incident_id) WHERE (incident_id IS NOT NULL)",
    "(agent_id) WHERE (resumed_at IS NULL)",
    "(agent_id, silent_since)",
    "(agent_id, event_time) WHERE ((severity_id >= 3) AND (suppression_id IS NULL))",
  ]);
  const migration = (await import(MIGRATION)) as Migration;
  const pool = new pg.Pool({ connectionString: config.INGEST_PG_URL });
  const db = new Kysely<unknown>({ dialect: new PostgresDialect({ pool }) });
  try {
    await db.transaction().execute(async (trx) => {
      await migration.up(trx);
    });
  } finally {
    await db.destroy();
  }
  expect(await structure()).toEqual(before);
});
