/**
 * The service over a set of events (SPEC-039 Amendment 2026-12-29, point 1): they arrive now in
 * ClickHouse, and this tree's reader marks them and asks this tree's sender, with an evaluation that
 * passed of the tool's own. The stores and what puts rows in them are the tests', as `ts-ci` starts them.
 */
import type { AddressInfo } from "node:net";
import type { EventClass } from "../src/filter/index.js";
import { EVENT_CLASSES } from "../src/filter/index.js";
import { DATA_VERSION } from "../src/message/index.js";
import { startReader } from "../src/reader/program.js";
import type { SenderSettings } from "../src/sender/config.js";
import { createSentLog } from "../src/sender/log.js";
import { type Sender, buildSender } from "../src/sender/server.js";
import type { VendorClient } from "../src/sender/vendor.js";
import type { Stores } from "../test/stores/helpers/backends.js";
import { type EventRow, Kit, chTime } from "../test/stores/reader-kit.js";
import { Refusal } from "./refusal.js";
import type { EventResult } from "./results.js";
import { digestOf } from "./results.js";
import type { Row } from "./rows.js";

/** The reader's own waits, and how often the tool looks; the tests give shorter ones. */
export interface Waits {
  lookMs: number;
  askMs: number;
  againMs: number;
  settleMs: number;
  pollMs: number;
  /** Before what failed is asked again; twice as long the next time. */
  passMs: number;
  /** With nothing marked and nothing answered in so long, something is wrong that nobody has said. The
   *  reader's longest wait is 5 minutes. */
  stillMs: number;
}
export const WAITS: Waits = {
  lookMs: 5_000,
  askMs: 1_000,
  againMs: 5_000,
  settleMs: 5_000,
  pollMs: 500,
  passMs: 30_000,
  stillMs: 20 * 60_000,
};

/** Rows that arrive together, and the texts that may wait before more do: the reader ends the oldest of
 *  more than 20,000 (§Operational §2). */
const ROWS_AT_ONCE = 2_000;
const MOST_WAITING = 10_000;

/** An evaluation that passed, for the reader of the evaluation alone (§Operational §13). */
const PASSING = { passed: true, record: null };

export interface RunningSender {
  url: string;
  recipient: { address: string; model: string; data_version: number };
  stop(): Promise<void>;
}

/** This tree's sender on the loopback, with `client` for its requests. Its limits are its own. */
export async function startSender(
  settings: SenderSettings,
  client: VendorClient,
): Promise<RunningSender> {
  const sender: Sender = buildSender({
    settings,
    client,
    log: createSentLog({ write: () => {} }),
  });
  await sender.app.listen({ host: "127.0.0.1", port: 0 });
  return {
    url: `http://127.0.0.1:${(sender.app.server.address() as AddressInfo).port}`,
    recipient: { address: settings.address, model: settings.model, data_version: DATA_VERSION },
    stop: () => sender.stop(),
  };
}

export interface Hearing {
  org: string;
  timeZone: string;
  /** The computers' names, by the agent. */
  computers: ReadonlyMap<string, string>;
  rows: readonly Row[];
}

export interface Heard extends EventResult {
  /** What tells the act from others of the same org; `null` for an event that gave no text. */
  act: string | null;
  /** The filtered text itself. */
  said: string | null;
  answeredBy: string | null;
}

export interface HearOptions {
  waits: Waits;
  /** Why the run must end, once it must. */
  stopped(): string | null;
  /** How many events there are and how many texts wait, now and then. */
  told?(marked: number, waiting: number): void;
  /** Ends when each event has its mark, with the texts still waiting: nobody is to answer them. */
  textsAlone?: boolean;
}

/** An arrival later than any given before, so that the reader finds the events in their order. */
let lastArrival = 0;
const arrivals = (rows: number): number => {
  const first = Math.max(lastArrival + 1, Date.now() - rows);
  lastArrival = first + rows - 1;
  return first;
};
const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

/** What the service says of each event, by its id. */
export async function hear(
  stores: Stores,
  sender: RunningSender,
  hearing: Hearing,
  options: HearOptions,
): Promise<Map<string, Heard>> {
  const { org } = hearing;
  const { waits } = options;
  const kit = await Kit.start(stores);
  try {
    // The function goes on after the last arrival of any set before, and before the first of this one.
    while (Date.now() <= lastArrival) await sleep(50);
    lastArrival = Date.now();
    await kit.switch(org, lastArrival, {
      recipient: sender.recipient,
      timeZone: hearing.timeZone,
    });
    await kit.super.query(
      `INSERT INTO ingest.agents (agent_id, org_id, hostname, pubkey, cert_pem, expires_at)
       SELECT n.agent, $1, n.name, '\\x00', 'none', now() + interval '1 day'
       FROM unnest($2::uuid[], $3::text[]) AS n (agent, name)`,
      [org, [...hearing.computers.keys()], [...hearing.computers.values()]],
    );
    // The day's check is no part of an evaluation: the reader finds it made.
    const { address, model } = sender.recipient;
    await kit.super.query(
      `INSERT INTO ai.daily_checks (function, address, model, day, answered_by, ratings, is_reference)
       SELECT 'triage', $1, $2, (now() AT TIME ZONE 'UTC')::date + n, 'nobody', '{}', true
       FROM generate_series(-1, 3) AS n`,
      [address, model],
    );
    const { lookMs, askMs, againMs, settleMs } = waits;
    const reader = await startReader({
      config: kit.config(sender.url),
      evaluation: PASSING,
      dailyEvents: [],
      reading: { settleMs },
      healthPort: 0,
      ...{ lookMs, askMs, againMs },
    });
    let ended: string | null = null;
    void reader.ended.then((why) => {
      // What it lacks is a right, by its name.
      ended = `the reader ended${why === null ? "" : `: ${why.message}`}`;
    });
    try {
      const watch = watching(kit, org, { ...options, stopped: () => options.stopped() ?? ended });
      const rows = [...hearing.rows].sort((a, b) =>
        a.time < b.time ? -1 : a.time > b.time ? 1 : 0,
      );
      const marks = rows.filter((r) => r.activity_id === 1).length;
      for (let i = 0; i < rows.length; i += ROWS_AT_ONCE) {
        const some = rows.slice(i, i + ROWS_AT_ONCE);
        const first = arrivals(some.length);
        await kit.store(
          some.map((row, k): EventRow => ({ ...row, org_id: org, arrived_at: chTime(first + k) })),
        );
        await watch((now) => options.textsAlone === true || now.waiting < MOST_WAITING);
      }
      await watch(
        (now) => now.marks >= marks && (options.textsAlone === true || now.waiting === 0),
      );
      return await heard(kit, org, options.textsAlone === true);
    } finally {
      await reader.stop();
    }
  } finally {
    await kit.stop();
  }
}

/** Waits until `enough`, and ends the run when it must or when nothing moves. */
function watching(kit: Kit, org: string, options: HearOptions) {
  let last = "";
  let since = Date.now();
  return async (enough: (now: { marks: number; waiting: number }) => boolean): Promise<void> => {
    for (;;) {
      const { rows } = await kit.super.query<{ marks: number; waiting: number }>(
        `SELECT (SELECT count(*) FROM ai.event_marks WHERE org_id = $1)::integer AS marks,
                (SELECT count(*) FROM ai.texts WHERE org_id = $1 AND state = 'waiting')::integer
                  AS waiting`,
        [org],
      );
      const now = rows[0] ?? { marks: 0, waiting: 0 };
      const why = options.stopped();
      if (why !== null) throw new Refusal(why);
      if (enough(now)) return;
      options.told?.(now.marks, now.waiting);
      const state = `${now.marks} ${now.waiting}`;
      if (state !== last) {
        last = state;
        since = Date.now();
      } else if (Date.now() - since > options.waits.stillMs) {
        const minutes = Math.round(options.waits.stillMs / 60_000);
        throw new Refusal(`nothing has moved in ${minutes} minutes: run the same again`);
      }
      await sleep(options.waits.pollMs);
    }
  };
}

/** Reasons that say how the run went, and nothing of the event. */
const OF_THE_RUN = new Set(["waited_too_long", "no_room", "turned_off"]);

async function heard(kit: Kit, org: string, textsAlone: boolean): Promise<Map<string, Heard>> {
  const { rows } = await kit.super.query<{
    event_id: string;
    class_uid: keyof typeof EVENT_CLASSES;
    reason: string | null;
    text: string | null;
    act: string | null;
    answers: Record<string, number> | null;
    answered_by: string | null;
  }>(
    `SELECT m.event_id::text, m.class_uid, coalesce(t.reason, m.reason) AS reason, t.text,
            encode(t.act, 'hex') AS act, t.answers, t.answered_by
     FROM ai.event_marks m LEFT JOIN ai.texts t USING (text_id)
     WHERE m.org_id = $1`,
    [org],
  );
  const all = new Map<string, Heard>();
  for (const row of rows) {
    if (!textsAlone && row.reason !== null && OF_THE_RUN.has(row.reason)) {
      throw new Refusal(`the reader left events out (${row.reason}): run the same again`);
    }
    const eventClass: EventClass = EVENT_CLASSES[row.class_uid];
    all.set(row.event_id, {
      class: eventClass,
      text: row.text === null ? null : digestOf(row.text),
      answers: row.answers,
      reason: row.reason,
      act: row.act,
      said: row.text,
      answeredBy: row.answered_by,
    });
  }
  return all;
}
