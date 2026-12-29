import { createHash, randomUUID } from "node:crypto";
import type { ClickHouseClient } from "@clickhouse/client";
import type pg from "pg";
import { expect } from "vitest";
import type { AiEvent, Facts, ReadEvent } from "../../src/filter/index.js";
import type { ReaderConfig } from "../../src/reader/config.js";
import { Hostnames } from "../../src/reader/hostnames.js";
import { type OrgRead, type ReadDeps, readOrg } from "../../src/reader/read-org.js";
import {
  type FunctionNow,
  type Look,
  type OrgOn,
  lookAtSwitches,
} from "../../src/reader/switches.js";
import { type Database, type Stores, clickHouse, freshDatabase } from "./helpers/backends.js";

// What the reader's tests share: rows as ingest stores them, an admin's switch, and a filter of the
// tests' own that says of each event what the test needs. The reader itself works as cg_ai in both
// stores, so that a right it lacks shows.

export const RECIPIENT = {
  address: "https://vendor.test/v1/decide",
  model: "test-model",
  data_version: 1,
} as const;
export const FN: FunctionNow = { sender: RECIPIENT, passed: true };

export const SECOND = 1000;
export const HOUR = 3600 * SECOND;
export const DAY = 24 * HOUR;

/** ClickHouse's DateTime64(3) text of a moment. */
export const chTime = (ms: number): string =>
  new Date(ms).toISOString().replace("T", " ").replace("Z", "");

/** A row of `cges_events` as ingest inserts it. The columns it leaves out take their defaults. */
export type EventRow = Record<string, unknown> & {
  org_id: string;
  agent_id: string;
  event_id: string;
  arrived_at: string;
};

interface Common {
  org: string;
  agent: string;
  id?: string;
  /** When it arrived and when it happened, in milliseconds. */
  arrived: number;
  time?: number;
}

const common = (e: Common) => ({
  org_id: e.org,
  agent_id: e.agent,
  event_id: e.id ?? randomUUID(),
  arrived_at: chTime(e.arrived),
  time: `${chTime(e.time ?? e.arrived)}000000`,
});

/** A process's start, or its end with `activity` 2. */
export function processRow(
  e: Common & {
    line?: string;
    image?: string;
    pid?: number;
    uid?: string;
    parentPid?: number | null;
    activity?: number;
    cut?: boolean;
    unavailable?: boolean;
  },
): EventRow {
  const image = e.image ?? "C:\\Windows\\System32\\notepad.exe";
  return {
    ...common(e),
    class_uid: 1007,
    activity_id: e.activity ?? 1,
    process_pid: e.pid ?? 4000,
    process_uid: e.uid ?? "",
    process_name: image.slice(image.lastIndexOf("\\") + 1),
    image_file_name: image,
    process_parent_pid: e.parentPid ?? null,
    process_command_line: e.line ?? "notepad.exe",
    process_user_uid: "S-1-5-21-1-2-3-1001",
    process_cmd_line_possibly_truncated: e.cut ?? false,
    process_kernel_record_unavailable: e.unavailable ?? false,
  };
}

export function connectionRow(
  e: Common & { pid?: number; uid?: string; to?: string; port?: number },
): EventRow {
  return {
    ...common(e),
    class_uid: 4001,
    activity_id: 1,
    process_pid: e.pid ?? 4000,
    process_uid: e.uid ?? "",
    src_ip: "192.0.2.10",
    src_port: 50_000,
    dst_ip: e.to ?? "198.51.100.7",
    dst_port: e.port ?? 443,
    net_protocol: "tcp",
    net_direction: "outbound",
  };
}

export function logonRow(e: Common & { user?: string }): EventRow {
  return {
    ...common(e),
    class_uid: 3002,
    activity_id: 1,
    user_uid: "S-1-5-21-1-2-3-1001",
    user_name: e.user ?? "someone",
    user_domain: "EXAMPLE",
    logon_type_id: 3,
    status_id: 1,
    auth_protocol: "NTLM",
    src_ip: "192.0.2.11",
    src_hostname: "WS-1",
  };
}

/** A text of the tests' own filter: closed enough for the schema, with its two facts to read. */
const writeText = (kind: string, facts: Facts): string =>
  `class: ${kind}\nseen: ${facts.seen}\npart_of_day: ${facts.part_of_day}\ncomputer: <host-1>`;

/**
 * The tests' own filter. An act is the class with the line, or with the address and the port, or
 * with the user. The two marks of SPEC-021 give their reasons. The map holds the line and the
 * computer's name.
 */
export function testReadEvent(orgId: string, event: AiEvent): ReadEvent {
  if (event.process_cmd_line_possibly_truncated) return { sent: false, reason: "cut" };
  if (event.process_kernel_record_unavailable) return { sent: false, reason: "unavailable" };
  const what =
    event.class_uid === 1007
      ? event.process_command_line
      : event.class_uid === 4001
        ? `${event.dst_ip} ${event.dst_port}`
        : event.user_name;
  const act = createHash("sha256")
    .update(JSON.stringify([orgId, event.class_uid, what]))
    .digest("hex");
  return {
    sent: true,
    act,
    write: (facts) => ({
      sent: true,
      text: writeText(String(event.class_uid), facts),
      map: [
        { field: "computer", placeholder: "<host-1>", original: event.computer ?? "" },
        { field: "line", placeholder: "<text>", original: String(what) },
      ],
    }),
  };
}

export interface TextRow {
  text_id: string;
  org_id: string;
  agent_id: string;
  event_id: string;
  text: string;
  state: string;
  reason: string | null;
  rating: string | null;
  in_use: boolean;
  arrived_at: Date;
  kept_until: Date;
}

export interface MarkRow {
  org_id: string;
  agent_id: string;
  event_id: string;
  class_uid: number;
  text_id: string | null;
  /** The mark as the api tells it: the text's state and reason, or the mark's own. */
  state: string;
  reason: string | null;
  rating: string | null;
  arrived_at: Date;
  kept_until: Date;
}

export interface CursorRow {
  at: string;
  event_id: string;
  active: boolean;
  /** The last switch that a change has ended, which the api reads. */
  ended_switch: string | null;
}

/** The reader of a test, on a database of its own and the suite's ClickHouse. */
export class Kit {
  readonly deps: ReadDeps;
  readonly #ingest: ClickHouseClient;
  /** The moment the reader believes it is. */
  clock = Date.now();
  readonly look = (fn: FunctionNow = FN): Promise<Look> =>
    lookAtSwitches(this.deps.pool, fn, new Date(this.clock));

  private constructor(
    readonly stores: Stores,
    readonly db: Database,
  ) {
    this.#ingest = clickHouse(stores, "cg_ingest");
    const pool = db.as("cg_ai");
    const now = () => new Date(this.clock);
    this.deps = {
      pool,
      ch: clickHouse(stores, "cg_ai"),
      hostnames: new Hostnames(pool, { now }),
      now,
      readEvent: testReadEvent,
    };
  }

  static async start(stores: Stores): Promise<Kit> {
    return new Kit(stores, await freshDatabase(stores));
  }

  async stop(): Promise<void> {
    await this.deps.ch.close();
    await this.#ingest.close();
    await this.db.drop();
  }

  /** The program's configuration, for a reader that asks the sender at `url`. */
  config(url: string): ReaderConfig {
    return {
      AI_PG_URL: this.db.url("cg_ai"),
      AI_CH_URL: this.stores.ch.url,
      AI_CH_USER: "cg_ai",
      AI_CH_PASSWORD: "stores-ch-ai",
      AI_CH_DB: "cyberguard_ai",
      AI_SENDER_URL: url,
      AI_LOG_LEVEL: "silent",
    };
  }

  get super(): pg.Pool {
    return this.db.as("postgres");
  }

  /** Rows as ingest stores them. */
  async store(rows: EventRow[]): Promise<void> {
    await this.#ingest.insert({ table: "cges_events", values: rows, format: "JSONEachRow" });
  }

  /** An admin's act, `at` that moment, as the api writes it. */
  async switch(
    org: string,
    at: number,
    options: {
      on?: boolean;
      recipient?: { address: string; model: string; data_version: number };
      timeZone?: string;
    } = {},
  ): Promise<string> {
    const on = options.on ?? true;
    const to = options.recipient ?? RECIPIENT;
    const { rows } = await this.super.query<{ switch_id: string }>(
      `INSERT INTO ai.switches (org_id, function, turned_on, address, model, data_version,
                                form_version, time_zone, user_id, created_at)
       VALUES ($1, 'triage', $2, $3, $4, $5, $6, $7, $8, $9) RETURNING switch_id::text`,
      on
        ? [org, on, to.address, to.model, to.data_version, 1, options.timeZone ?? "UTC"].concat(
            randomUUID(),
            new Date(at).toISOString(),
          )
        : [org, on, null, null, null, null, null, randomUUID(), new Date(at).toISOString()],
    );
    return rows[0]?.switch_id ?? "";
  }

  /** The org as the look finds it. */
  async on(org: string, fn: FunctionNow = FN): Promise<OrgOn> {
    const found = (await this.look(fn)).on.find((o) => o.orgId === org);
    if (found === undefined) throw new Error("the function is off for the org");
    return found;
  }

  /** Every batch there is, from the cursor on. */
  async read(org: string, deps: Partial<ReadDeps> = {}, fn: FunctionNow = FN): Promise<OrgRead[]> {
    const reads: OrgRead[] = [];
    let next: OrgOn | null = await this.on(org, fn);
    while (next !== null) {
      const read: OrgRead = await readOrg({ ...this.deps, ...deps }, next, fn);
      reads.push(read);
      next = read.next;
    }
    return reads;
  }

  async texts(org: string): Promise<TextRow[]> {
    const { rows } = await this.super.query<TextRow>(
      "SELECT * FROM ai.texts WHERE org_id = $1 ORDER BY text_id",
      [org],
    );
    return rows;
  }

  async marks(org: string): Promise<MarkRow[]> {
    const { rows } = await this.super.query<MarkRow>(
      `SELECT m.org_id, m.agent_id, m.event_id, m.class_uid, m.text_id, m.arrived_at,
              coalesce(t.state, 'not_rated') AS state, coalesce(t.reason, m.reason) AS reason,
              t.rating, coalesce(t.kept_until, m.kept_until) AS kept_until
       FROM ai.event_marks m LEFT JOIN ai.texts t USING (text_id)
       WHERE m.org_id = $1 ORDER BY m.arrived_at, m.event_id`,
      [org],
    );
    return rows;
  }

  async mark(org: string, row: { agent_id: string; event_id: string }): Promise<MarkRow> {
    const mark = (await this.marks(org)).find(
      (m) => m.agent_id === row.agent_id && m.event_id === row.event_id,
    );
    expect(mark, "the event has a mark").toBeDefined();
    return mark as MarkRow;
  }

  /** The answer to what waits in the org, as the reader's other half writes it. */
  async rate(org: string, rating = "low", at = this.clock): Promise<number> {
    const r = await this.deps.pool.query(
      `UPDATE ai.texts SET state = 'rated', rating = $2, probability = 0.1, leading_question = 'runs_hidden_code',
              answered_by = 'test-model', answers = '{"q": 0.1}', answered_at = $3, ended_at = $3
       WHERE org_id = $1 AND state = 'waiting'`,
      [org, rating, new Date(at)],
    );
    return r.rowCount ?? 0;
  }

  /** What waits ends refused, with the reason given. */
  async refuse(org: string, reason: string, at = this.clock): Promise<void> {
    await this.deps.pool.query(
      `UPDATE ai.texts SET state = 'not_rated', reason = $2, ended_at = $3
       WHERE org_id = $1 AND state = 'waiting'`,
      [org, reason, new Date(at)],
    );
  }

  /**
   * The org's texts, or the one of an event, as if they had arrived `hours` earlier. The database puts
   * a row's arrival back, so that trigger rests meanwhile; the one that writes the end does not.
   */
  async age(org: string, hours: number, event?: string): Promise<void> {
    await this.super.query("ALTER TABLE ai.texts DISABLE TRIGGER texts_keep_beginning");
    try {
      const r = await this.super.query(
        `UPDATE ai.texts SET arrived_at = arrived_at - $2 * interval '1 hour'
         WHERE org_id = $1 AND ($3::uuid IS NULL OR event_id = $3)`,
        [org, hours, event ?? null],
      );
      expect(r.rowCount, "a text to age").toBeGreaterThan(0);
    } finally {
      await this.super.query("ALTER TABLE ai.texts ENABLE TRIGGER texts_keep_beginning");
    }
  }

  async cursor(org: string): Promise<CursorRow | undefined> {
    const { rows } = await this.super.query<CursorRow>(
      `SELECT to_char(arrived_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS.MS') AS at,
              event_id::text, active, ended_switch::text FROM ai.cursors WHERE org_id = $1`,
      [org],
    );
    return rows[0];
  }
}

export const newOrg = (): string => `org-${randomUUID().slice(0, 8)}`;
