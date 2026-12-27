/**
 * The row of `functions` (SPEC-039 §Data contracts §2, §Operational §5): what the sender says of
 * itself, and how the function goes, for the page. While PostgreSQL is down nothing can be written,
 * so what is known stays here and the next write says it.
 */
import type pg from "pg";
import type { Line } from "./line.js";
import { noticeKeyRefused } from "./notices.js";
import type { VendorState } from "./pace.js";
import { inTransaction } from "./pool.js";
import type { FunctionNow } from "./switches.js";

/** This version's evaluation, as the image carries it (§Operational §13). */
export interface Evaluation {
  passed: boolean;
  /** The record as it is, or nothing. */
  record: unknown;
}

export type State = VendorState | "no_sender" | "stores_silent" | "versions_differ" | "not_passed";

export interface StateDeps {
  pool: pg.Pool;
  line: Line;
  evaluation: Evaluation;
  now: () => Date;
}

const VENDOR_STATES: ReadonlySet<string> = new Set([
  "working",
  "vendor_silent",
  "key_refused",
  "not_found",
]);

export class FunctionState {
  private current: { state: State; since: Date };
  private readAt: Date | null = null;
  private readingFailsSince: Date | null = null;

  constructor(private readonly deps: StateDeps) {
    this.current = { state: "no_sender", since: deps.now() };
  }

  /** What the two halves of the reader ask before they read or send. */
  fn(): FunctionNow {
    const { line, evaluation } = this.deps;
    return { sender: line.known, reported: line.reported(), passed: evaluation.passed };
  }

  /** From the row that the last start left: a refused key is tried with one text and not with 8. */
  async begin(): Promise<void> {
    const { rows } = await this.deps.pool.query<{
      address: string | null;
      model: string | null;
      state: State;
      state_since: Date;
      last_answer_at: Date | null;
    }>(
      `SELECT address, model, state, state_since, last_answer_at FROM ai.functions
       WHERE function = 'triage'`,
    );
    const row = rows[0];
    if (row === undefined) return;
    this.current = { state: row.state, since: row.state_since };
    if (row.address !== null && row.model !== null && VENDOR_STATES.has(row.state)) {
      this.deps.line.goOnFrom({
        address: row.address,
        model: row.model,
        state: row.state as VendorState,
        since: row.state_since.getTime(),
        lastAnswerAt: row.last_answer_at?.getTime() ?? null,
      });
    }
  }

  /** A round of the reading ended, whatever it found, and each org was read. */
  read(at: Date): void {
    this.readAt = at;
    this.readingFailsSince = null;
  }

  /** An org was read. A long way to go is not a store that does not answer. */
  readOne(at: Date): void {
    this.readAt = at;
  }

  /** PostgreSQL or ClickHouse did not answer it. */
  readingFailed(at: Date): void {
    this.readingFailsSince ??= at;
  }

  /** The first of these that holds: nothing below it can be told while it does. */
  look(): { state: State; since: Date } {
    const { line, evaluation, now } = this.deps;
    const at = (state: State, since: Date) => ({ state, since });
    const still = (state: State) =>
      at(state, this.current.state === state ? this.current.since : now());
    if (!evaluation.passed) this.current = still("not_passed");
    else if (this.readingFailsSince) {
      this.current = at("stores_silent", this.readingFailsSince);
    } else if (!line.answers) this.current = still("no_sender");
    else if (line.differs) this.current = still("versions_differ");
    else this.current = at(line.pace.state, new Date(line.pace.since));
    return this.current;
  }

  async write(): Promise<void> {
    const { pool, line, evaluation, now } = this.deps;
    const { state, since } = this.look();
    const { known } = line;
    const lastAnswerAt = line.pace.lastAnswerAt === null ? null : new Date(line.pace.lastAnswerAt);
    await inTransaction(pool, async (db) => {
      // What the sender said last stays while it says nothing.
      const { rows } = await db.query<{ last_answer_at: Date | null }>(
        `INSERT INTO ai.functions AS f
           (function, address, model, data_version, list_digest, question_set, state, state_since,
            last_answer_at, read_at, evaluation, passed)
         VALUES ('triage', $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         ON CONFLICT (function) DO UPDATE
           SET address = coalesce(EXCLUDED.address, f.address),
               model = coalesce(EXCLUDED.model, f.model),
               data_version = coalesce(EXCLUDED.data_version, f.data_version),
               list_digest = coalesce(EXCLUDED.list_digest, f.list_digest),
               question_set = coalesce(EXCLUDED.question_set, f.question_set),
               state = EXCLUDED.state, state_since = EXCLUDED.state_since,
               last_answer_at = GREATEST(f.last_answer_at, EXCLUDED.last_answer_at),
               read_at = coalesce(EXCLUDED.read_at, f.read_at),
               evaluation = EXCLUDED.evaluation, passed = EXCLUDED.passed
         RETURNING last_answer_at`,
        [
          known?.address ?? null,
          known?.model ?? null,
          known?.data_version ?? null,
          known?.list_digest ?? null,
          known?.question_set ?? null,
          state,
          since,
          lastAnswerAt,
          this.readAt,
          evaluation.record == null ? null : JSON.stringify(evaluation.record),
          evaluation.passed,
        ],
      );
      if (known !== null && line.pace.state === "key_refused") {
        const refusedSince = new Date(line.pace.since);
        await noticeKeyRefused(db, refusedSince, rows[0]?.last_answer_at ?? null, now());
      }
    });
  }
}
