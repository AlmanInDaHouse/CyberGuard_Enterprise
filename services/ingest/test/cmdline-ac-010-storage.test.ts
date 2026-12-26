import { afterAll, beforeAll, describe, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { type Retention, bootstrapClickHouseTables } from "../src/db/clickhouse-bootstrap.js";
import { createChDatabase, dropChDatabase, withChClient } from "./helpers/throwaway.js";

// cmdline_ac_010 — SPEC-021 §Data contracts §4: the columns of a process's line, its user's SID
// and the three markers, with their types, their defaults and the 365 days of the first two, on a
// new table and on one created without them; a second bootstrap changes nothing. The 365 days hold
// whatever the operator keeps class 1007 for: a longer period keeps the row and its markers and
// empties the two columns, and the quarantine keeps no 1007 element longer.

const COLUMNS_DB = "cmdline_ac_010_columns";
const RETENTION_DB = "cmdline_ac_010_retention";

const TTL_365 = "toDateTime(arrived_at) + toIntervalDay(365)";
const YEARS: Retention = {
  processDays: 3650,
  networkDays: 3650,
  logonDays: 3650,
  heartbeatDays: 3650,
};

interface ColumnRow {
  name: string;
  type: string;
  default_type: string;
  default_expression: string;
  ttl_expression: string;
}

const EXPECTED: ColumnRow[] = [
  ["process_command_line", "String", "''", TTL_365],
  ["process_user_uid", "String", "''", TTL_365],
  ["process_cmd_line_redacted", "Bool", "false", ""],
  ["process_cmd_line_possibly_truncated", "Bool", "false", ""],
  ["process_kernel_record_unavailable", "Bool", "true", ""],
].map(([name, type, value, ttl]) => ({
  name: name as string,
  type: type as string,
  default_type: "DEFAULT",
  default_expression: value as string,
  ttl_expression: ttl as string,
}));
const NAMES = EXPECTED.map((c) => c.name);

let config: Config;

beforeAll(async () => {
  config = inject("ingestConfig");
  await createChDatabase(config, COLUMNS_DB);
  await createChDatabase(config, RETENTION_DB);
});

afterAll(async () => {
  await dropChDatabase(config, COLUMNS_DB);
  await dropChDatabase(config, RETENTION_DB);
});

async function read<T>(database: string, query: string, params: Record<string, unknown> = {}) {
  return withChClient(config, database, async (ch) => {
    const rs = await ch.query({ query, query_params: params, format: "JSONEachRow" });
    return rs.json<T>();
  });
}

async function command(database: string, query: string): Promise<void> {
  await withChClient(config, database, (ch) => ch.command({ query }));
}

async function insert(database: string, table: string, values: Record<string, unknown>[]) {
  await withChClient(config, database, (ch) => ch.insert({ table, format: "JSONEachRow", values }));
}

async function bootstrap(database: string, retention: Partial<Retention> = {}): Promise<void> {
  const days = { processDays: 365, networkDays: 365, logonDays: 365, heartbeatDays: 30 };
  await withChClient(config, database, (ch) =>
    bootstrapClickHouseTables(ch, { ...days, ...retention }),
  );
}

/** The five columns as ClickHouse describes them, in this file's order. */
async function columns(database: string): Promise<ColumnRow[]> {
  const all = await read<ColumnRow & Record<string, unknown>>(
    database,
    "DESCRIBE TABLE cges_events",
  );
  return NAMES.flatMap((name) => all.filter((c) => c.name === name)).map((c) => ({
    name: c.name,
    type: c.type,
    default_type: c.default_type,
    default_expression: c.default_expression,
    ttl_expression: c.ttl_expression,
  }));
}

async function showCreate(database: string, table: string): Promise<string> {
  return withChClient(config, database, async (ch) => {
    const rs = await ch.query({ query: `SHOW CREATE TABLE ${table}`, format: "TabSeparatedRaw" });
    return rs.text();
  });
}

/** The rules of a table's own time-to-live, one each, a column's left out. */
async function tableRules(database: string, table: string): Promise<string[]> {
  const line = /\nTTL (.*)\n/.exec(await showCreate(database, table))?.[1];
  expect(line, `${table} has a time-to-live`).toBeDefined();
  return (line as string).split(/, (?=toDateTime)/);
}

/** The mutations of cges_events: a time-to-live materialised over the stored parts is one. */
async function mutations(database: string): Promise<number> {
  const [row] = await read<{ n: string }>(
    database,
    "SELECT count() AS n FROM system.mutations WHERE database = {db:String} AND table = 'cges_events'",
    { db: database },
  );
  return Number(row?.n);
}

/** The `MODIFY COLUMN` statements ClickHouse has finished in `database`, from its query log. */
async function modifyColumns(database: string): Promise<number> {
  await command(database, "SYSTEM FLUSH LOGS");
  const [row] = await read<{ n: string }>(
    database,
    `SELECT count() AS n FROM system.query_log
      WHERE type = 'QueryFinish' AND query_kind = 'Alter' AND current_database = {db:String}
        AND query ILIKE '%MODIFY COLUMN%'`,
    { db: database },
  );
  return Number(row?.n);
}

/** A row of `classUid` that arrived `ageDays` days ago. */
function row(classUid: number, ageDays: number, over: Record<string, unknown> = {}) {
  const arrived = new Date(Date.now() - ageDays * 24 * 3600 * 1000);
  return {
    agent_id: "01934abc-def0-7000-89ab-000000000010",
    event_id: globalThis.crypto.randomUUID(),
    class_uid: classUid,
    arrived_at: arrived.toISOString().replace("T", " ").replace("Z", ""),
    ...over,
  };
}

const eventRow = (classUid: number, ageDays: number, over: Record<string, unknown> = {}) =>
  row(classUid, ageDays, {
    activity_id: 1,
    process_pid: 4321,
    process_uid: "",
    process_name: "probe.exe",
    time: "2026-12-01 12:00:00.000000000",
    ...over,
  });

const quarantineRow = (classUid: number, ageDays: number) =>
  row(classUid, ageDays, {
    org_id: "default",
    sequence_number: 1,
    error_code: "469",
    error_type: "VIOLATED_CONSTRAINT",
    element: "e30=",
  });

describe("cmdline_ac_010 — the columns", () => {
  test("on the shared table, bootstrapped at the suite's start, and on a new one", async () => {
    expect(await columns(config.INGEST_CH_DB)).toEqual(EXPECTED);
    await bootstrap(COLUMNS_DB);
    expect(await columns(COLUMNS_DB)).toEqual(EXPECTED);
  });

  test("on a table created without them, whose rows read the defaults, with no part rewritten", async () => {
    await bootstrap(COLUMNS_DB);
    // The table as every deployment before SPEC-021 has it, with a row written then.
    const added = NAMES.filter((name) => name !== "process_command_line");
    await command(
      COLUMNS_DB,
      `ALTER TABLE cges_events ${added.map((name) => `DROP COLUMN ${name}`).join(", ")}`,
    );
    await command(
      COLUMNS_DB,
      "ALTER TABLE cges_events MODIFY COLUMN process_command_line REMOVE TTL",
    );
    const [line, ...others] = await columns(COLUMNS_DB);
    expect(line).toEqual({ ...EXPECTED[0], ttl_expression: "" });
    expect(others).toEqual([]);
    const old = eventRow(1007, 1);
    await insert(COLUMNS_DB, "cges_events", [old]);

    const before = await mutations(COLUMNS_DB);
    await bootstrap(COLUMNS_DB);
    expect(await columns(COLUMNS_DB)).toEqual(EXPECTED);
    expect(await mutations(COLUMNS_DB)).toBe(before);
    expect(
      await read(
        COLUMNS_DB,
        `SELECT ${NAMES.join(", ")}, subject_user_sid FROM cges_events WHERE event_id = {id:UUID}`,
        { id: old.event_id },
      ),
    ).toEqual([
      {
        process_command_line: "",
        process_user_uid: "",
        process_cmd_line_redacted: false,
        process_cmd_line_possibly_truncated: false,
        process_kernel_record_unavailable: true,
        subject_user_sid: "",
      },
    ]);
  });

  test("each of the two columns gets its time-to-live where the table has it without one", async () => {
    await bootstrap(COLUMNS_DB);
    for (const name of ["process_command_line", "process_user_uid"]) {
      await command(COLUMNS_DB, `ALTER TABLE cges_events MODIFY COLUMN ${name} REMOVE TTL`);
    }
    const before = await mutations(COLUMNS_DB);
    await bootstrap(COLUMNS_DB);
    expect(await columns(COLUMNS_DB)).toEqual(EXPECTED);
    expect(await mutations(COLUMNS_DB)).toBe(before);
  });

  test("a second bootstrap leaves the create statement as it is and alters no column", async () => {
    await bootstrap(COLUMNS_DB);
    const before = await showCreate(COLUMNS_DB, "cges_events");
    const alters = await modifyColumns(COLUMNS_DB);
    // The control: the first bootstrap of the table did alter the column.
    expect(alters).toBeGreaterThan(0);
    await bootstrap(COLUMNS_DB);
    expect(await showCreate(COLUMNS_DB, "cges_events")).toBe(before);
    expect(await modifyColumns(COLUMNS_DB)).toBe(alters);
  });
});

describe("cmdline_ac_010 — the 365 days", () => {
  test("past them a 1007 row the operator keeps longer has neither line nor SID, and its markers", async () => {
    await bootstrap(RETENTION_DB, YEARS);
    const held = {
      process_command_line: "probe.exe --password <redacted>",
      process_user_uid: "S-1-5-21-1-2-3-1001",
      process_cmd_line_redacted: true,
      process_cmd_line_possibly_truncated: true,
      process_kernel_record_unavailable: false,
    };
    const old = eventRow(1007, 366, held);
    const young = eventRow(1007, 364, held);
    await insert(RETENTION_DB, "cges_events", [old, young]);
    await command(RETENTION_DB, "OPTIMIZE TABLE cges_events FINAL");
    const rowOf = (id: string) =>
      read(RETENTION_DB, `SELECT ${NAMES.join(", ")} FROM cges_events WHERE event_id = {id:UUID}`, {
        id,
      });
    expect(await rowOf(old.event_id)).toEqual([
      { ...held, process_command_line: "", process_user_uid: "" },
    ]);
    expect(await rowOf(young.event_id)).toEqual([held]);
  });

  test("past them the quarantine holds no 1007 element, and keeps another class's", async () => {
    await bootstrap(RETENTION_DB, YEARS);
    const process = quarantineRow(1007, 366);
    const young = quarantineRow(1007, 364);
    const connection = quarantineRow(4001, 366);
    await insert(RETENTION_DB, "cges_quarantine", [process, young, connection]);
    await command(RETENTION_DB, "OPTIMIZE TABLE cges_quarantine FINAL");
    const left = await read<{ id: string }>(
      RETENTION_DB,
      "SELECT toString(event_id) AS id FROM cges_quarantine WHERE event_id IN ({ids:Array(UUID)})",
      { ids: [process, young, connection].map((r) => r.event_id) },
    );
    expect(left.map((r) => r.id).sort()).toEqual([young.event_id, connection.event_id].sort());
  });

  test("the quarantine's rules are cges_events', but for a class 1007 kept longer than 365 days", async () => {
    await bootstrap(RETENTION_DB, YEARS);
    const events = await tableRules(RETENTION_DB, "cges_events");
    const quarantine = await tableRules(RETENTION_DB, "cges_quarantine");
    expect(events).toHaveLength(4);
    expect(events[0]).toBe("toDateTime(arrived_at) + toIntervalDay(3650) WHERE class_uid = 1007");
    expect(quarantine).toEqual([`${TTL_365} WHERE class_uid = 1007`, ...events.slice(1)]);

    for (const processDays of [30, 365]) {
      await bootstrap(RETENTION_DB, { ...YEARS, processDays });
      const kept = await tableRules(RETENTION_DB, "cges_quarantine");
      expect(kept).toEqual(await tableRules(RETENTION_DB, "cges_events"));
      expect(kept[0], `${processDays} days`).toContain(`toIntervalDay(${processDays})`);
    }
  });

  test("a change of the periods does not wait for the stored parts to be rewritten", async () => {
    await bootstrap(RETENTION_DB, YEARS);
    await insert(RETENTION_DB, "cges_events", [eventRow(1007, 1)]);
    const before = await mutations(RETENTION_DB);
    // No part is rewritten while they are stopped: a statement that waits for it never ends.
    await command(RETENTION_DB, "SYSTEM STOP MERGES cges_events");
    try {
      await bootstrap(RETENTION_DB, { ...YEARS, processDays: 3000 });
      expect((await tableRules(RETENTION_DB, "cges_events"))[0]).toContain("toIntervalDay(3000)");
      expect(await mutations(RETENTION_DB)).toBe(before + 1);
    } finally {
      await command(RETENTION_DB, "SYSTEM START MERGES cges_events");
    }
  }, 20_000);

  test("a bootstrap whose periods the tables already say changes neither", async () => {
    await bootstrap(RETENTION_DB, YEARS);
    const tables = ["cges_events", "cges_quarantine"];
    const before = await Promise.all(tables.map((t) => showCreate(RETENTION_DB, t)));
    const materialised = await mutations(RETENTION_DB);
    await bootstrap(RETENTION_DB, YEARS);
    expect(await Promise.all(tables.map((t) => showCreate(RETENTION_DB, t)))).toEqual(before);
    expect(await mutations(RETENTION_DB)).toBe(materialised);
  });
});
