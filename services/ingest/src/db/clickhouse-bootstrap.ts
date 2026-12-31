import type { ClickHouseClient } from "@clickhouse/client";

/** The days a row stays after its arrival (SPEC-023 §Operational §9). */
export interface Retention {
  processDays: number;
  networkDays: number;
  logonDays: number;
  heartbeatDays: number;
}

/** The bounds of each period, in days (SPEC-023 §Data contracts §3). */
export const RETENTION_MIN_DAYS = 7;
export const RETENTION_MAX_DAYS = 3650;

/** The periods an operator who sets none gets (SPEC-023 §Data contracts §3). */
export const RETENTION_DEFAULTS: Readonly<Retention> = Object.freeze({
  processDays: 365,
  networkDays: 365,
  logonDays: 365,
  heartbeatDays: 30,
});

/**
 * The days a process's command line and its user's SID stay after their arrival, whatever the
 * operator keeps class 1007 for (ADR-0020 §2 and §3; SPEC-021 §Data contracts §4).
 */
const COMMAND_LINE_DAYS = 365;

/** A time-to-live of `days` from the row's arrival, as ClickHouse prints it. */
const daysFromArrival = (days: number): string => `toDateTime(arrived_at) + toIntervalDay(${days})`;

/**
 * The ClickHouse tables ingest writes and the statements that create them, in the
 * order they run: `heartbeats` (SPEC-004), `cges_events` (SPEC-005, with the
 * ALTERs of SPEC-018, SPEC-019, SPEC-020, SPEC-037, SPEC-021, SPEC-042 and ADR-0019 §9) and
 * `cges_quarantine` (SPEC-017 Amendment 2026-12-08, the second). Idempotent. Ingest's
 * bootstrap (`migrate.ts`) runs it, and so does the api test harness, which reads
 * `cges_events` (SPEC-010) and keeps no copy of this DDL (debt #6).
 */
export async function bootstrapClickHouseTables(
  ch: ClickHouseClient,
  retention: Retention,
): Promise<void> {
  checkRetention(retention);
  await ch.command({
    query: `
      CREATE TABLE IF NOT EXISTS heartbeats (
        agent_id        UUID,
        sequence_number UInt64,
        inner_sent_at   DateTime64(3, 'UTC'),
        outer_sent_at   DateTime64(3, 'UTC'),
        status          LowCardinality(String),
        uptime_seconds  UInt64,
        nonce           String,
        arrived_at      DateTime64(3, 'UTC') DEFAULT now64(3)
      ) ENGINE = MergeTree
      PARTITION BY toYYYYMMDD(arrived_at)
      ORDER BY (agent_id, arrived_at)
    `,
  });

  // SPEC-005 cges_events table. Engine + partition + order key per
  // ADR-0009 + ADR-0003: ReplacingMergeTree(arrived_at) for retry
  // dedup; partition by (org_id, daily) for per-org daily locality;
  // order by (org_id, time, event_id) with event_id last to enable
  // dedup at merge time without affecting query locality.
  //
  // Version column note: ClickHouse rejects UUID as a ReplacingMerge
  // Tree version column (must be integer / Date / DateTime / DateTime
  // 64). event_id (UUID) stays in the ORDER BY tuple as the dedup
  // key; arrived_at (DateTime64) is the version-column tiebreaker so
  // the latest-arrived row of a duplicate (org_id, time, event_id)
  // group wins at merge time — matches retry-side duplicate
  // collapse semantics per ADR-0009 Section References.
  //
  // Nullable columns express SPEC-005 conditional emission contracts:
  // - process_created_time: NULL on AC-004 cache-miss path (Terminate
  //   without prior Launch in cache).
  // - process_exit_code: NULL on AC-005 Launch path (absent in JSON,
  //   NULL in column).
  // - process_parent_pid: NULL when ParentProcessID unresolvable per
  //   AC-007 (rare; typically populated).
  await ch.command({
    query: `
      CREATE TABLE IF NOT EXISTS cges_events (
        agent_id              UUID,
        org_id                String DEFAULT 'default',
        event_id              UUID,
        class_uid             UInt32,
        activity_id           UInt8,
        process_pid           UInt32,
        process_uid           String,
        process_name          String,
        process_created_time  Nullable(DateTime64(9, 'UTC')),
        process_exit_code     Nullable(Int32),
        process_parent_pid    Nullable(UInt32),
        process_command_line  String DEFAULT '',
        subject_user_sid      String DEFAULT '',
        image_file_name       String DEFAULT '',
        time                  DateTime64(9, 'UTC'),
        arrived_at            DateTime64(3, 'UTC') DEFAULT now64(3)
      ) ENGINE = ReplacingMergeTree(arrived_at)
      PARTITION BY (org_id, toYYYYMMDD(time))
      ORDER BY (org_id, time, event_id)
    `,
  });

  // SPEC-018 §Operational §7 — the detection read-model reads forward by
  // arrival, and this minmax skip index on arrived_at lets that read prune.
  // An ALTER after the CREATE (which stays as it is) so a table that already
  // exists gets the index too. Parts written before the index are not
  // rewritten (no MATERIALIZE INDEX): they are read unpruned until a merge
  // rewrites them. Engine, partitioning and ordering are unchanged.
  await ch.command({
    query: `
      ALTER TABLE cges_events
      ADD INDEX IF NOT EXISTS ix_arrived_at arrived_at TYPE minmax GRANULARITY 1
    `,
  });

  // SPEC-019 §Data contracts, §Operational §7 — the six Network Activity (4001)
  // columns. An ALTER after the CREATE (which stays as it is), so a table that
  // already exists gets them too; rows written before read the defaults, which
  // are also what every Process Activity (1007) row carries.
  await ch.command({
    query: `
      ALTER TABLE cges_events
        ADD COLUMN IF NOT EXISTS src_ip        String DEFAULT '',
        ADD COLUMN IF NOT EXISTS src_port      UInt16 DEFAULT 0,
        ADD COLUMN IF NOT EXISTS dst_ip        String DEFAULT '',
        ADD COLUMN IF NOT EXISTS dst_port      UInt16 DEFAULT 0,
        ADD COLUMN IF NOT EXISTS net_protocol  String DEFAULT '',
        ADD COLUMN IF NOT EXISTS net_direction String DEFAULT ''
    `,
  });

  // SPEC-020 §Data contracts, §Operational §8 — the eleven Authentication (3002)
  // columns, by the same idempotent ALTER; rows of the other classes read the
  // defaults.
  await ch.command({
    query: `
      ALTER TABLE cges_events
        ADD COLUMN IF NOT EXISTS user_uid         String DEFAULT '',
        ADD COLUMN IF NOT EXISTS user_name        String DEFAULT '',
        ADD COLUMN IF NOT EXISTS user_domain      String DEFAULT '',
        ADD COLUMN IF NOT EXISTS logon_type_id    UInt8 DEFAULT 0,
        ADD COLUMN IF NOT EXISTS status_id        UInt8 DEFAULT 0,
        ADD COLUMN IF NOT EXISTS status_code      String DEFAULT '',
        ADD COLUMN IF NOT EXISTS status_detail    String DEFAULT '',
        ADD COLUMN IF NOT EXISTS auth_protocol    String DEFAULT '',
        ADD COLUMN IF NOT EXISTS auth_protocol_id UInt8 DEFAULT 0,
        ADD COLUMN IF NOT EXISTS src_hostname     String DEFAULT '',
        ADD COLUMN IF NOT EXISTS elevated_token   Nullable(Bool) DEFAULT NULL
    `,
  });

  // SPEC-037 §Data contracts §5 — a Launch's creation time as the kernel records it, which a
  // kill is matched by; NULL for a Terminate, for the other classes and for the Launches of an
  // agent older than it. By the same idempotent ALTER.
  await ch.command({
    query: `
      ALTER TABLE cges_events
        ADD COLUMN IF NOT EXISTS process_kernel_created_time Nullable(DateTime64(9, 'UTC'))
    `,
  });

  // SPEC-021 §Data contracts §4 — the SID of a process's user and the three markers of its command
  // line, by the same idempotent ALTER. `process_kernel_record_unavailable` defaults to true: a
  // Launch stored before, or sent by an older agent, reads as one whose line and user are unknown.
  await ch.command({
    query: `
      ALTER TABLE cges_events
        ADD COLUMN IF NOT EXISTS process_user_uid String DEFAULT ''
          TTL ${daysFromArrival(COMMAND_LINE_DAYS)},
        ADD COLUMN IF NOT EXISTS process_cmd_line_redacted Bool DEFAULT false,
        ADD COLUMN IF NOT EXISTS process_cmd_line_possibly_truncated Bool DEFAULT false,
        ADD COLUMN IF NOT EXISTS process_kernel_record_unavailable Bool DEFAULT true
    `,
  });
  await expireCommandLine(ch);

  // SPEC-042 §Data contracts §2 and §4 — the platform the event's agent enrolled as, and the service,
  // the outcome and the target of a Linux logon, '' in every other row, by the same idempotent ALTER.
  // Every row stored before is of Windows, and reads so with no part of the table rewritten.
  await ch.command({
    query: `
      ALTER TABLE cges_events
        ADD COLUMN IF NOT EXISTS platform          String DEFAULT 'windows',
        ADD COLUMN IF NOT EXISTS logon_service     String DEFAULT '',
        ADD COLUMN IF NOT EXISTS logon_outcome     String DEFAULT '',
        ADD COLUMN IF NOT EXISTS logon_target_user String DEFAULT ''
    `,
  });

  // SPEC-017 Amendment 2026-12-08 (the second), item 4: the elements ClickHouse refused
  // alone, kept apart, each as its JSON text in base64; partitioned and ordered by the
  // arrival (ADR-0003 Rule 2), and kept as long as cges_events keeps its class, one of class
  // 1007 no longer than a command line (retentionTtl).
  await ch.command({
    query: `
      CREATE TABLE IF NOT EXISTS cges_quarantine (
        org_id           String,
        agent_id         UUID,
        sequence_number  UInt64,
        event_id         UUID,
        class_uid        UInt32,
        error_code       String,
        error_type       String,
        element          String,
        arrived_at       DateTime64(3, 'UTC') DEFAULT now64(3)
      ) ENGINE = MergeTree
      PARTITION BY (org_id, toYYYYMMDD(arrived_at))
      ORDER BY (org_id, arrived_at, event_id)
    `,
  });

  await applyRetention(ch, retention);
}

/** The periods go into the DDL: whatever the caller, each is a whole number of days in
 *  bounds, checked before any statement runs. */
function checkRetention(retention: Retention): void {
  for (const name of ["processDays", "networkDays", "logonDays", "heartbeatDays"] as const) {
    const days = retention[name];
    if (!Number.isInteger(days) || days < RETENTION_MIN_DAYS || days > RETENTION_MAX_DAYS) {
      throw new Error(
        `retention: ${name} must be a whole number of days from ${RETENTION_MIN_DAYS} to ${RETENTION_MAX_DAYS}`,
      );
    }
  }
}

/** The columns of a process's command line and of its user's SID. */
const COMMAND_LINE_COLUMNS = ["process_command_line", "process_user_uid"] as const;

/**
 * SPEC-021 §Data contracts §4 — the time-to-live of the command line and of the SID, given to a
 * column that has none or another: `process_command_line`, older than the lines it holds, and
 * either of a table a backup brought back without it. The parts already stored are not rewritten
 * for it (`materialize_ttl_after_modify = 0`): in a table of before SPEC-021 every value is '',
 * and a restore applies the 365 days itself (`restore.sh`).
 */
async function expireCommandLine(ch: ClickHouseClient): Promise<void> {
  const ttl = daysFromArrival(COMMAND_LINE_DAYS);
  for (const column of COMMAND_LINE_COLUMNS) {
    if ((await columnTtl(ch, "cges_events", column)) === ttl) continue;
    await ch.command({
      query: `ALTER TABLE cges_events MODIFY COLUMN ${column} String DEFAULT '' TTL ${ttl}`,
      clickhouse_settings: { materialize_ttl_after_modify: 0 },
    });
  }
}

/** A column's time-to-live as `DESCRIBE TABLE` prints it; empty when it has none. */
async function columnTtl(ch: ClickHouseClient, table: string, column: string): Promise<string> {
  const rs = await ch.query({ query: `DESCRIBE TABLE ${table}`, format: "JSONEachRow" });
  const columns = await rs.json<{ name: string; ttl_expression: string }>();
  return columns.find((c) => c.name === column)?.ttl_expression ?? "";
}

/** The time-to-live rules of each table, as `MODIFY TTL` takes them. */
function retentionTtl(r: Retention): {
  cges_events: string;
  heartbeats: string;
  cges_quarantine: string;
} {
  const longest = Math.max(r.processDays, r.networkDays, r.logonDays);
  const events = (processDays: number) =>
    [
      `${daysFromArrival(processDays)} DELETE WHERE class_uid = 1007`,
      `${daysFromArrival(r.networkDays)} DELETE WHERE class_uid = 4001`,
      `${daysFromArrival(r.logonDays)} DELETE WHERE class_uid = 3002`,
      `${daysFromArrival(longest)} DELETE WHERE class_uid NOT IN (1007, 4001, 3002)`,
    ].join(", ");
  return {
    cges_events: events(r.processDays),
    heartbeats: daysFromArrival(r.heartbeatDays),
    // An element kept apart is kept as long as its class's rows are (SPEC-017 Amendment
    // 2026-12-08, the second, item 4), and one of class 1007, which is kept whole, its line and
    // its user's SID in it, no longer than those two are (SPEC-021 §Data contracts §4).
    cges_quarantine: events(Math.min(r.processDays, COMMAND_LINE_DAYS)),
  };
}

/** The table's time-to-live as `SHOW CREATE TABLE` prints it, on a line of its own where a
 *  column's follows the column, with DELETE, its default, left out; empty when it has none. */
async function currentTtl(ch: ClickHouseClient, table: string): Promise<string> {
  const rs = await ch.query({ query: `SHOW CREATE TABLE ${table}`, format: "TabSeparatedRaw" });
  const m = /\nTTL (.*)\n/.exec(await rs.text());
  return (m?.[1] ?? "").replace(/ DELETE/g, "");
}

/**
 * SPEC-023 §Operational §9 (ADR-0019 Amendment 2026-10-19) — the retention, per class of
 * cges_events (1007, 4001, 3002; a row of another class keeps the longest of the three) and
 * on heartbeats, measured from the row's arrival. A table whose time-to-live already says
 * these days is left as it is; one that says others gets the new rules, materialised
 * (`MATERIALIZE TTL`, ClickHouse's default after `MODIFY TTL`), so that rows already stored
 * are measured against the new period too. The statement starts that rewrite of the stored
 * parts and does not wait for it (`alter_sync = 0`): on a large table it takes longer than a
 * request may. ClickHouse deletes at its merges, so a row may outlive its period by the time a
 * merge takes.
 */
async function applyRetention(ch: ClickHouseClient, retention: Retention): Promise<void> {
  const ttl = retentionTtl(retention);
  for (const table of ["cges_events", "heartbeats", "cges_quarantine"] as const) {
    if ((await currentTtl(ch, table)) === ttl[table].replace(/ DELETE/g, "")) continue;
    await ch.command({
      query: `ALTER TABLE ${table} MODIFY TTL ${ttl[table]}`,
      clickhouse_settings: { materialize_ttl_after_modify: 1, alter_sync: "0" },
    });
  }
}
