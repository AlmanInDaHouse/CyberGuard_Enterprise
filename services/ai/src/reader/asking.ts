/**
 * The queue's exit (SPEC-039 §Operational §2, §4 and §5): the newest text first, at most 8 at once,
 * and the switch looked at before each.
 */
import type pg from "pg";
import { EVENT_CLASSES, type EventClass } from "../filter/index.js";
import type { Line, Reply, Seat } from "./line.js";
import { MAX_IN_FLIGHT } from "./pace.js";
import { inTransaction } from "./pool.js";
import { addUsage } from "./spending.js";
import { type FunctionNow, type Recipient, onNow, turnOff } from "./switches.js";
import { LONGEST_WAIT_HOURS, type Queryable } from "./waiting.js";

const RETRY_MS = 5_000;

export interface AskingDeps {
  pool: pg.Pool;
  line: Line;
  fn: () => FunctionNow;
  now: () => Date;
  /** Waits, or ends at once when the program stops. */
  wait: (ms: number) => Promise<void>;
  stopped: () => boolean;
  /** An error's names and codes; called once for each trouble. */
  failed: (what: string, err: unknown) => void;
  /** A place is free, or the vendor works again: there may be more to ask. */
  free?: () => void;
}

/** A text on its way, or whose answer waits to be written. */
interface Held {
  textId: string;
  orgId: string;
  eventClass: EventClass;
  text: string;
  recipient: Recipient;
  /** When an earlier try had sent it, if one had. */
  sentBefore: Date | null;
}

export interface Counts {
  rated: number;
  notRated: Record<string, number>;
}

export class Asking {
  /** For the log, which takes them and starts again. */
  counts: Counts = { rated: 0, notRated: {} };
  private readonly held = new Map<string, Promise<void>>();

  constructor(private readonly deps: AskingDeps) {}

  /** Sends all that may be sent now. Returns how many texts it sent. */
  async fill(): Promise<number> {
    let sent = 0;
    // An org that is off, whose texts the next look at the switches ends.
    const off = new Set<string>();
    // An answer that waits for PostgreSQL holds its place: a crash asks again no more than 8.
    while (this.held.size < MAX_IN_FLIGHT && !this.deps.stopped()) {
      const seat = this.deps.line.seat();
      if (seat === null) break;
      let held: Held | null;
      try {
        held = await this.take(off);
      } catch (err) {
        seat.leave();
        throw err;
      }
      if (held === null) {
        seat.leave();
        break;
      }
      sent += 1;
      this.held.set(held.textId, this.carry(held, seat));
    }
    return sent;
  }

  /** Every text on its way has ended. */
  async settled(): Promise<void> {
    while (this.held.size > 0) await Promise.all(this.held.values());
  }

  get inFlight(): number {
    return this.held.size;
  }

  /**
   * The newest that waits in an org whose switch is on at this moment. What it writes says where the
   * text goes before it goes, so that a text that may have left never reads as one that did not.
   */
  private async take(off: Set<string>): Promise<Held | null> {
    for (;;) {
      const { rows } = await this.deps.pool.query<{
        text_id: string;
        org_id: string;
        class_uid: keyof typeof EVENT_CLASSES;
        text: string;
        sent_at: Date | null;
      }>(
        `SELECT text_id::text, org_id, class_uid, text, sent_at FROM ai.texts
         WHERE state = 'waiting' AND text_id <> ALL ($1::bigint[]) AND org_id <> ALL ($2::text[])
           AND arrived_at > $3::timestamptz - make_interval(hours => $4)
         ORDER BY arrived_at DESC, text_id DESC LIMIT 1`,
        [[...this.held.keys()], [...off], this.deps.now(), LONGEST_WAIT_HOURS],
      );
      const row = rows[0];
      if (row === undefined) return null;
      const on = await onNow(this.deps.pool, row.org_id, this.deps.fn());
      if (on === null) {
        off.add(row.org_id);
        continue;
      }
      const { address, model, data_version } = on.recipient;
      const taken = await this.deps.pool.query(
        `UPDATE ai.texts SET sent_at = $2, address = $3, model = $4, data_version = $5
         WHERE text_id = $1 AND state = 'waiting'`,
        [row.text_id, this.deps.now(), address, model, data_version],
      );
      if (taken.rowCount !== 1) continue;
      return {
        textId: row.text_id,
        orgId: row.org_id,
        eventClass: EVENT_CLASSES[row.class_uid],
        text: row.text,
        recipient: on.recipient,
        sentBefore: row.sent_at,
      };
    }
  }

  private async carry(held: Held, seat: Seat): Promise<void> {
    const reply = await seat.send(held.eventClass, held.text, held.recipient);
    // The answer's own moment: PostgreSQL may take it much later.
    const at = this.deps.now();
    if (reply.kind === "word" && reply.word === "changed") {
      // It is another's now: the look says whose, before any other text is taken.
      await this.deps.line.look().catch(() => {});
    }
    // The answer is paid for: PostgreSQL's silence does not lose it.
    for (let first = true; ; first = false) {
      try {
        if (first || !(await this.written(held, reply, at))) await this.write(held, reply, at);
        break;
      } catch (err) {
        if (first) this.deps.failed("answer", err);
        if (this.deps.stopped()) break;
        await this.deps.wait(RETRY_MS);
        if (this.deps.stopped()) break;
      }
    }
    this.held.delete(held.textId);
    this.deps.free?.();
  }

  /** Whether an earlier try of this answer was committed, and only PostgreSQL's word for it was lost:
   *  written again, the text would count twice in what the org spends. */
  private async written(held: Held, reply: Reply, at: Date): Promise<boolean> {
    const r = await this.deps.pool.query(
      `SELECT 1 FROM ai.texts
       WHERE text_id = $1 AND ended_at = $2 AND reason IS NOT DISTINCT FROM $3`,
      [held.textId, at, reply.kind === "word" ? reply.word : null],
    );
    return r.rowCount === 1;
  }

  private async write(held: Held, reply: Reply, at: Date): Promise<void> {
    const { pool } = this.deps;
    if (reply.kind === "answer") {
      await inTransaction(pool, async (db) => {
        await this.rated(db, held, reply, at);
        await addUsage(db, held.orgId, at, reply.tokens);
      });
      this.counts.rated += 1;
      return;
    }
    if (reply.kind === "not_sent") return this.neverLeft(pool, held);
    if (reply.kind === "no_sender") {
      // A sender that was reached may have sent it before it went silent.
      if (!reply.left) await this.neverLeft(pool, held);
      return;
    }
    switch (reply.word) {
      case "rate":
      case "busy":
        return this.neverLeft(pool, held);
      case "changed":
        await inTransaction(pool, async (db) => {
          this.count("turned_off", await turnOff(db, held.orgId, held.recipient, at));
          await this.neverLeft(db, held);
        });
        return;
      case "refused":
        await inTransaction(pool, async (db) => {
          await this.neverLeft(db, held);
          await this.notRated(db, held, "refused_by_sender", at);
        });
        return;
      case "vendor_refused":
      case "bad_answer": {
        const { word, tokens } = reply;
        await inTransaction(pool, async (db) => {
          await this.notRated(db, held, word, at);
          await addUsage(db, held.orgId, at, tokens);
        });
        return;
      }
      // The text waits, and what it says of the vendor is the pace's.
      case "key":
      case "not_found":
      case "unavailable":
        return;
    }
  }

  /**
   * The rating, with the end the database gives it (`db/migrations/0002_retention.ts`). A text that
   * stopped waiting while it was on its way, by the switch or by its age, takes its answer too, and
   * its act's next events take it when no other text of the act came in between.
   */
  private async rated(
    db: Queryable,
    held: Held,
    reply: Extract<Reply, { kind: "answer" }>,
    at: Date,
  ): Promise<void> {
    await db.query(
      `UPDATE ai.texts t
       SET state = 'rated', reason = NULL, question_set = $2, answered_by = $3, answers = $4,
           rating = $5, probability = $6, leading_question = $7, input_tokens = $8, output_tokens = $9,
           tokens_estimated = $10, answered_at = $11, ended_at = $11,
           in_use = NOT EXISTS (SELECT 1 FROM ai.texts o WHERE o.org_id = t.org_id
                                AND o.act = t.act AND o.in_use AND o.text_id <> t.text_id)
       WHERE text_id = $1 AND state <> 'rated'`,
      [
        held.textId,
        reply.questionSet,
        reply.answeredBy,
        JSON.stringify(reply.answers),
        reply.rated.rating,
        reply.rated.probability,
        reply.rated.leading,
        reply.tokens.input,
        reply.tokens.output,
        reply.tokens.estimated,
        at,
      ],
    );
  }

  private async notRated(
    db: Queryable,
    held: Held,
    reason: "refused_by_sender" | "vendor_refused" | "bad_answer",
    at: Date,
  ): Promise<void> {
    const r = await db.query(
      `UPDATE ai.texts SET state = 'not_rated', reason = $2, ended_at = $3
       WHERE text_id = $1 AND state = 'waiting'`,
      [held.textId, reason, at],
    );
    this.count(reason, r.rowCount ?? 0);
  }

  private async neverLeft(db: Queryable, held: Held): Promise<void> {
    await db.query(
      held.sentBefore === null
        ? `UPDATE ai.texts SET sent_at = $2, address = NULL, model = NULL, data_version = NULL
           WHERE text_id = $1`
        : "UPDATE ai.texts SET sent_at = $2 WHERE text_id = $1",
      [held.textId, held.sentBefore],
    );
  }

  private count(reason: string, n: number): void {
    if (n > 0) this.counts.notRated[reason] = (this.counts.notRated[reason] ?? 0) + n;
  }
}
