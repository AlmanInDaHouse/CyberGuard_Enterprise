import { Kysely, type Migration, PostgresDialect } from "kysely";
import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import {
  type Command,
  ORDER_LIFE_MS,
  buildCommand,
  databaseNowMs,
  insertOrder,
  orderInsert,
  orderRow,
} from "./helpers/response.js";

// responseingest_ac_004 — SPEC-037 §Data contracts §4: migration 0015_response_channel, its
// structure. An order's row is what was signed: the database refuses one that differs from its
// command in its id, org, agent, sequence, action or times, whatever the session's time zone and
// date style, and one that expires more than 15 minutes after its issue. The times and the role of
// an insert are the database's; the report is written once, with the time it was recorded; no
// other column changes, and no row is deleted or truncated. The grants, which act only where the
// bundle's roles exist, are the api's deploy_ac_004 test.
//
// Every assertion runs inside a BEGIN/ROLLBACK, so nothing persists in the Postgres the suite
// shares; within one transaction `now()` is the transaction's time.

const MIGRATION = "../src/db/migrations/0015_response_channel.js";
const ORG = "migration-0015";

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

/** The SQLSTATE an insert of `command`'s row fails with, `columns` in place of its own. */
async function insertFailure(
  command: Command,
  columns: Record<string, unknown> = {},
): Promise<string | null> {
  const { text, values } = orderInsert(command, columns);
  return failure(text, values);
}

async function agent(): Promise<string> {
  const id = globalThis.crypto.randomUUID();
  await client.query(
    `INSERT INTO agents (agent_id, org_id, pubkey, cert_pem, expires_at)
     VALUES ($1, $2, '\\x00', 'c', now() + interval '1 day')`,
    [id, ORG],
  );
  return id;
}

/** A command for a new agent, its first. */
async function command(action: "isolate" | "kill" = "isolate"): Promise<Command> {
  return buildCommand(
    { agentId: await agent(), orgId: ORG, sequence: 1, action },
    await databaseNowMs(client),
  );
}

/** `iso` moved by `ms`, in the same form. */
function moved(iso: unknown, ms: number): string {
  return new Date(Date.parse(String(iso)) + ms).toISOString();
}

test("responseingest_ac_004: a row equal to its command is stored, its insert's time and role the database's", async () => {
  await rolledBack(async () => {
    const order = await command("kill");
    const { text, values } = orderInsert(order, {
      created_at: "2020-01-01T00:00:00.000Z",
      created_by_role: "somebody",
    });
    await client.query(text, values);
    const r = await client.query<Record<string, unknown>>(
      `SELECT command, issued_at, expires_at, created_at = now() AS at_now,
              created_by_role = session_user AS by_session, first_sent_at, outcome, outcome_detail,
              outcome_step, outcome_at, recorded_at
         FROM response_orders WHERE command_id = $1`,
      [order.command_id],
    );
    expect(r.rows).toEqual([
      {
        command: order,
        issued_at: new Date(String(order.issued_at)),
        expires_at: new Date(String(order.expires_at)),
        at_now: true,
        by_session: true,
        first_sent_at: null,
        outcome: null,
        outcome_detail: null,
        outcome_step: null,
        outcome_at: null,
        recorded_at: null,
      },
    ]);
  });
});

test("responseingest_ac_004: a row that differs from its command in any of the seven members is refused", async () => {
  await rolledBack(async () => {
    const order = await command();
    const another = await agent();
    const members: [string, unknown][] = [
      ["command_id", globalThis.crypto.randomUUID()],
      ["org_id", "another-org"],
      ["agent_id", another],
      ["sequence", 2],
      ["action", "release"],
      ["issued_at", moved(order.issued_at, 1)],
      ["expires_at", moved(order.expires_at, -1)],
    ];
    for (const [member, value] of members) {
      // The column against the command's member, then the member against the column.
      expect(await insertFailure(order, { [member]: value }), `the column ${member}`).toBe("P0001");
      expect(
        await insertFailure(order, { command: JSON.stringify({ ...order, [member]: value }) }),
        `the member ${member}`,
      ).toBe("P0001");
      const { [member]: _absent, ...without } = order as Record<string, unknown>;
      expect(
        await insertFailure(order, { command: JSON.stringify(without) }),
        `without ${member}`,
      ).toBe("P0001");
    }
    // The same value in another type or another text is another command.
    for (const command of [
      { ...order, sequence: "1" },
      { ...order, command_id: String(order.command_id).toUpperCase() },
      { ...order, issued_at: String(order.issued_at).replace("Z", "+00:00") },
      { ...order, expires_at: String(order.expires_at).replace("Z", "000Z") },
      [order],
      null,
    ]) {
      expect(
        await insertFailure(order, { command: JSON.stringify(command) }),
        JSON.stringify(command),
      ).toBe("P0001");
    }
    // A column's time finer than the command's millisecond is not the command's.
    expect(
      await insertFailure(order, {
        issued_at: String(order.issued_at).replace("Z", "400Z"),
      }),
    ).toBe("P0001");
    expect(await insertFailure(order)).toBeNull();
  });
});

test("responseingest_ac_004: the times are compared whatever the session's time zone and date style", async () => {
  for (const [zone, style] of [
    ["Asia/Kolkata", "SQL, DMY"],
    ["America/St_Johns", "German"],
    ["Pacific/Chatham", "Postgres, MDY"],
  ]) {
    await rolledBack(async () => {
      await client.query(`SET LOCAL TimeZone = '${zone}'`);
      await client.query(`SET LOCAL DateStyle = '${style}'`);
      const order = await command();
      for (const member of ["issued_at", "expires_at"]) {
        expect(
          await insertFailure(order, { [member]: moved(order[member], -1) }),
          `${member} in ${zone}`,
        ).toBe("P0001");
      }
      expect(await insertFailure(order), zone).toBeNull();
    });
  }
});

test("responseingest_ac_004: an expiry past 15 minutes, and an issue more than a minute from now, are refused", async () => {
  await rolledBack(async () => {
    const agentId = await agent();
    const now = await databaseNowMs(client);
    const at = (issuedInMs: number, lifeMs: number) =>
      buildCommand({ agentId, orgId: ORG, sequence: 1, issuedInMs, lifeMs }, now);
    expect(await insertFailure(at(0, ORDER_LIFE_MS + 1))).toBe("P0001");
    expect(await insertFailure(at(-61_000, ORDER_LIFE_MS))).toBe("P0001");
    expect(await insertFailure(at(61_000, ORDER_LIFE_MS))).toBe("P0001");
    expect(await insertFailure(at(59_000, ORDER_LIFE_MS))).toBeNull();
    const second = buildCommand(
      { agentId, orgId: ORG, sequence: 2, issuedInMs: -59_000, lifeMs: ORDER_LIFE_MS },
      now,
    );
    expect(await insertFailure(second)).toBeNull();
  });
});

test("responseingest_ac_004: an insert with an outcome, or already sent, is refused", async () => {
  await rolledBack(async () => {
    const order = await command();
    for (const columns of [
      { outcome: "done", outcome_at: order.issued_at },
      { outcome_detail: "no_address" },
      { outcome_step: "time" },
      { outcome_at: order.issued_at },
      { recorded_at: order.issued_at },
      { first_sent_at: order.issued_at },
    ]) {
      expect(await insertFailure(order, columns), JSON.stringify(columns)).toBe("P0001");
    }
  });
});

test("responseingest_ac_004: the columns' checks", async () => {
  await rolledBack(async () => {
    const isolate = await command();
    const kill = await command("kill");
    // `event_id` is a kill's, and a kill has one.
    expect(await insertFailure(isolate, { event_id: globalThis.crypto.randomUUID() })).toBe(
      "23514",
    );
    expect(await insertFailure(kill, { event_id: null })).toBe("23514");
    // A reason of 1 to 500 characters, of any plane.
    for (const reason of ["", "x".repeat(501)]) {
      expect(await insertFailure(isolate, { reason })).toBe("23514");
    }
    expect(await insertFailure(isolate, { reason: null })).toBe("23502");
    expect(await insertFailure(kill, { reason: "\u{1f9a4}".repeat(500) })).toBeNull();
    // One of the three acts, a sequence of §1's range, an agent that exists.
    const reboot = { ...isolate, action: "reboot" };
    expect(await insertFailure(reboot as Command)).toBe("23514");
    for (const sequence of [0, 2 ** 53]) {
      expect(await insertFailure({ ...isolate, sequence })).toBe("23514");
    }
    const stranger = { ...isolate, agent_id: globalThis.crypto.randomUUID() };
    expect(await insertFailure(stranger as Command)).toBe("23503");
    // An agent's sequence is taken once; another agent's is its own.
    expect(await insertFailure(isolate)).toBeNull();
    const again = { ...isolate, command_id: globalThis.crypto.randomUUID() };
    expect(await insertFailure(again as Command)).toBe("23505");
    expect(await insertFailure(isolate)).toBe("23505");
  });
});

test("responseingest_ac_004: the first report is recorded whole with the database's time, and never changes", async () => {
  await rolledBack(async () => {
    const order = await insertOrder(client, { agentId: await agent(), orgId: ORG, sequence: 1 });
    const id = order.command_id;
    const set = (columns: string) =>
      failure(`UPDATE response_orders SET ${columns} WHERE command_id = $1`, [id]);
    // Its columns go together: none without the outcome, nor the outcome without its time.
    for (const columns of [
      "outcome_detail = 'no_address'",
      "outcome_step = 'time'",
      "outcome_at = now()",
      "recorded_at = now()",
      "outcome = 'done'",
    ]) {
      expect(await set(columns), columns).toBe("P0001");
    }
    // In §Data contracts §2's words.
    for (const columns of [
      "outcome = 'expired', outcome_at = now()",
      "outcome = 'failed', outcome_detail = 'C:/x', outcome_at = now()",
      "outcome = 'refused', outcome_step = 'nonce', outcome_at = now()",
    ]) {
      expect(await set(columns), columns).toBe("23514");
    }
    expect((await orderRow(client, id)).outcome).toBeNull();
    expect(
      await set(
        `outcome = 'failed', outcome_detail = 'filtering_platform',
         outcome_at = '2026-12-25T10:00:01.234Z', recorded_at = '2020-01-01T00:00:00Z'`,
      ),
    ).toBeNull();
    const recorded = await client.query<{ at_now: boolean }>(
      "SELECT recorded_at = now() AS at_now FROM response_orders WHERE command_id = $1",
      [id],
    );
    expect(recorded.rows).toEqual([{ at_now: true }]);
    const first = await orderRow(client, id);
    expect(first).toMatchObject({
      outcome: "failed",
      outcome_detail: "filtering_platform",
      outcome_step: null,
      outcome_at: new Date("2026-12-25T10:00:01.234Z"),
    });
    for (const columns of [
      "outcome = 'done'",
      "outcome = 'done', outcome_detail = NULL, outcome_at = now()",
      "outcome = NULL, outcome_detail = NULL, outcome_at = NULL, recorded_at = NULL",
      "outcome_detail = NULL",
      "outcome_step = 'time'",
      "outcome_at = now()",
      "recorded_at = '2020-01-01T00:00:00Z'",
    ]) {
      expect(await set(columns), columns).toBe("P0001");
    }
    expect(await orderRow(client, id)).toEqual(first);
  });
});

test("responseingest_ac_004: each of §2's words is a report the table holds", async () => {
  await rolledBack(async () => {
    const agentId = await agent();
    let sequence = 0;
    const holds = async (outcome: string, detail: string | null, step: string | null) => {
      sequence += 1;
      const { command_id: id } = await insertOrder(client, { agentId, orgId: ORG, sequence });
      expect(
        await failure(
          `UPDATE response_orders SET outcome = $2, outcome_detail = $3, outcome_step = $4,
                  outcome_at = now() WHERE command_id = $1`,
          [id, outcome, detail, step],
        ),
        `${outcome} ${detail} ${step}`,
      ).toBeNull();
    };
    for (const outcome of ["done", "already", "not_found", "protected", "denied", "interrupted"]) {
      await holds(outcome, null, null);
    }
    for (const detail of [
      "no_address",
      "filtering_platform",
      "server_unreachable",
      "still_ending",
      "state_not_written",
      "not_installed",
      "windows_error",
    ]) {
      await holds("failed", detail, null);
    }
    for (const step of ["signature", "agent", "time", "replay", "form"]) {
      await holds("refused", null, step);
    }
  });
});

test("responseingest_ac_004: the first send is set once, by the database's time", async () => {
  await rolledBack(async () => {
    const { command_id: id } = await insertOrder(client, {
      agentId: await agent(),
      orgId: ORG,
      sequence: 1,
    });
    const set = (value: string) =>
      failure(`UPDATE response_orders SET first_sent_at = ${value} WHERE command_id = $1`, [id]);
    expect(await set("'2020-01-01T00:00:00Z'")).toBeNull();
    const sent = await client.query<{ at_now: boolean }>(
      "SELECT first_sent_at = now() AS at_now FROM response_orders WHERE command_id = $1",
      [id],
    );
    expect(sent.rows).toEqual([{ at_now: true }]);
    expect(await set("now() + interval '1 second'")).toBe("P0001");
    expect(await set("NULL")).toBe("P0001");
  });
});

test("responseingest_ac_004: a change of any other column, a deletion and a truncation are refused", async () => {
  await rolledBack(async () => {
    const other = await agent();
    const { command_id: id } = await insertOrder(client, {
      agentId: await agent(),
      orgId: ORG,
      sequence: 1,
    });
    for (const columns of [
      "command_id = gen_random_uuid()",
      "org_id = 'another-org'",
      `agent_id = '${other}'`,
      "sequence = 2",
      "action = 'release'",
      "event_id = gen_random_uuid()",
      `command = command || '{"note":"x"}'`,
      "reason = 'another reason'",
      "ordered_by = gen_random_uuid()",
      "issued_at = issued_at + interval '1 second'",
      "expires_at = expires_at - interval '1 second'",
      "created_at = created_at - interval '1 day'",
      "created_by_role = 'somebody'",
      // With a change the guard admits, too.
      "first_sent_at = now(), reason = 'another reason'",
      "outcome = 'done', outcome_at = now(), sequence = 2",
    ]) {
      expect(
        await failure(`UPDATE response_orders SET ${columns} WHERE command_id = $1`, [id]),
        columns,
      ).toBe("P0001");
    }
    expect(await failure("DELETE FROM response_orders WHERE command_id = $1", [id])).toBe("P0001");
    expect(await failure("TRUNCATE response_orders")).toBe("P0001");
    expect(await orderRow(client, id)).toMatchObject({ first_sent_at: null, outcome: null });
  });
});

test("responseingest_ac_004: an agent's six columns are empty until it reports, and hold §2's states alone", async () => {
  await rolledBack(async () => {
    const id = await agent();
    const columns = await client.query(
      `SELECT command_key_id, command_sequence, isolation, isolation_since, command_state_at,
              command_signature_refused_at
         FROM agents WHERE agent_id = $1`,
      [id],
    );
    expect(columns.rows).toEqual([
      {
        command_key_id: null,
        command_sequence: null,
        isolation: null,
        isolation_since: null,
        command_state_at: null,
        command_signature_refused_at: null,
      },
    ]);
    const set = (value: string) =>
      failure("UPDATE agents SET isolation = $2 WHERE agent_id = $1", [id, value]);
    for (const state of ["none", "isolated", "partial", "released_locally", "undone", "unknown"]) {
      expect(await set(state), state).toBeNull();
    }
    expect(await set("released")).toBe("23514");
  });
});

test("responseingest_ac_004: the triggers' functions resolve nothing through the search path", async () => {
  const r = await client.query<{ proname: string; prosecdef: boolean; proconfig: string[] }>(
    `SELECT p.proname, p.prosecdef, p.proconfig FROM pg_proc p
       JOIN pg_namespace n ON n.oid = p.pronamespace
      WHERE n.nspname = 'ingest' AND p.proname LIKE 'response!_orders!_%' ESCAPE '!'
      ORDER BY p.proname`,
  );
  expect(r.rows).toEqual([
    {
      proname: "response_orders_guard",
      prosecdef: false,
      proconfig: ["search_path=pg_catalog, pg_temp"],
    },
    {
      proname: "response_orders_kept",
      prosecdef: false,
      proconfig: ["search_path=pg_catalog, pg_temp"],
    },
  ]);
});

/** What the migration made: the columns, constraints, triggers and indexes of its table and of
 *  `agents`, and its functions, as the catalogs describe them. */
async function structure(): Promise<Record<string, Record<string, unknown>[]>> {
  const tables = ["agents", "response_orders"];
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
        WHERE n.nspname = 'ingest' AND p.proname LIKE 'response!_orders!_%' ESCAPE '!'
        ORDER BY 1`,
      [],
    ),
  };
}

test("responseingest_ac_004: the migration run twice changes nothing", async () => {
  const before = await structure();
  expect(
    before.triggers?.filter((t) => t.relname === "response_orders").map((t) => t.tgname),
  ).toEqual(["response_orders_guard", "response_orders_no_delete", "response_orders_no_truncate"]);
  expect(
    before.indexes
      ?.filter((i) => i.tablename === "response_orders")
      .map((i) => String(i.indexdef).replace(/^.* USING btree /, "")),
  ).toEqual([
    "(agent_id, sequence)",
    "(org_id, created_at, command_id)",
    "(agent_id, sequence) WHERE (outcome IS NULL)",
    "(command_id)",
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
