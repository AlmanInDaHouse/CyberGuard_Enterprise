/**
 * The daily check (SPEC-039 §Operational §8): 12 invented events, whose ratings tell whether the
 * model behind the address is still the one that the admin turned on.
 */
import { readFileSync } from "node:fs";
import type pg from "pg";
import { z } from "zod";
import type { Line, Tokens } from "./line.js";
import { noticeModelChanged } from "./notices.js";
import { inTransaction } from "./pool.js";
import type { Rating } from "./rating.js";
import { addUsage, utcDay } from "./spending.js";
import { type FunctionNow, type OrgOn, onNow } from "./switches.js";
import type { Queryable } from "./waiting.js";

/** So many of the 12 with another rating are another model. */
const CHANGED_RATINGS = 2;
/** An event with no rating, because the vendor refused it or answered badly, is asked again then. */
const AGAIN_MS = 60 * 60_000;

const fileSchema = z.strictObject({
  id: z.string().min(1),
  events: z
    .array(
      z.strictObject({
        name: z.string().regex(/^[a-z_]+$/),
        class: z.enum(["process", "network", "logon"]),
        text: z.string().min(1).max(8192),
      }),
    )
    .length(12),
});
export type DailyEvent = z.infer<typeof fileSchema>["events"][number];

/** The file beside this code. Not among `questions/`, where each file is a question set. */
export function loadDailyEvents(): DailyEvent[] {
  const file = new URL("./daily-1.json", import.meta.url);
  return fileSchema.parse(JSON.parse(readFileSync(file, "utf8"))).events;
}

export interface DailyDeps {
  pool: pg.Pool;
  line: Line;
  fn: () => FunctionNow;
  now: () => Date;
  events?: readonly DailyEvent[];
}

/** The day's answers so far. In memory alone: a reader that starts again asks the 12 again. */
interface Run {
  key: string;
  ratings: Map<string, Rating>;
  names: Set<string>;
  againAt: number;
}

export type DailyResult = "nothing" | "waits" | "same" | "reference" | "changed";

export class DailyCheck {
  private run: Run | null = null;
  /** The texts that the vendor worked for and that `usage` does not have yet: PostgreSQL may be away
   *  when an answer comes, and no text is asked again for it. */
  private readonly owed: { orgId: string; at: Date; tokens: Tokens | null }[] = [];
  private readonly events: readonly DailyEvent[];

  constructor(private readonly deps: DailyDeps) {
    this.events = deps.events ?? loadDailyEvents();
  }

  /** One look: it sends what is missing of the day's, while the vendor answers. */
  async turn(): Promise<DailyResult> {
    const { pool, line, now } = this.deps;
    await this.countOwed();
    const set = line.known?.question_set;
    if (!line.answers || line.differs || set === undefined) return "nothing";
    const org = await this.payer();
    if (org === null) return "nothing";
    const { recipient } = org;
    const day = utcDay(now());
    const done = await pool.query(
      `SELECT 1 FROM ai.daily_checks
       WHERE function = 'triage' AND address = $1 AND model = $2 AND day = $3`,
      [recipient.address, recipient.model, day],
    );
    if (done.rowCount !== 0) return "nothing";

    const key = JSON.stringify([day, set, recipient]);
    if (this.run?.key !== key) {
      this.run = { key, ratings: new Map(), names: new Set(), againAt: 0 };
    }
    const { run } = this;
    if (now().getTime() < run.againAt) return "waits";
    for (const event of this.events) {
      if (run.ratings.has(event.name)) continue;
      // The switch, before each text as for any other (§Operational §6).
      if ((await onNow(pool, org.orgId, this.deps.fn())) === null) return "waits";
      const seat = line.seat();
      if (seat === null) return "waits";
      const reply = await seat.send(event.class, event.text, recipient);
      if (reply.kind === "answer") {
        run.ratings.set(event.name, reply.rated.rating);
        run.names.add(reply.answeredBy);
        await this.count(org.orgId, reply.tokens);
        continue;
      }
      if (reply.kind === "word") {
        if (["bad_answer", "vendor_refused", "refused"].includes(reply.word)) {
          run.againAt = now().getTime() + AGAIN_MS;
        }
        if (reply.word === "bad_answer" || reply.word === "vendor_refused") {
          await this.count(org.orgId, reply.tokens);
        }
      }
      return "waits";
    }
    const result = await inTransaction(pool, (db) => this.write(db, org, run, day));
    this.run = null;
    return result;
  }

  private async count(orgId: string, tokens: Tokens | null): Promise<void> {
    this.owed.push({ orgId, at: this.deps.now(), tokens });
    await this.countOwed();
  }

  private async countOwed(): Promise<void> {
    for (let next = this.owed[0]; next !== undefined; next = this.owed[0]) {
      await addUsage(this.deps.pool, next.orgId, next.at, next.tokens);
      this.owed.shift();
    }
  }

  /**
   * The org whose `usage` counts the day's texts: the first by its id of those that are on. The
   * vendor bills them to the one account of the installation, so they count once, and the sum of
   * the orgs is what the bill says.
   */
  private async payer(): Promise<OrgOn | null> {
    const { rows } = await this.deps.pool.query<{ org_id: string }>(
      "SELECT org_id FROM ai.cursors WHERE active ORDER BY org_id",
    );
    for (const { org_id } of rows) {
      const on = await onNow(this.deps.pool, org_id, this.deps.fn());
      if (on !== null) return on;
    }
    return null;
  }

  private async write(db: Queryable, org: OrgOn, run: Run, day: string): Promise<DailyResult> {
    const { address, model } = org.recipient;
    const at = this.deps.now();
    const { rows } = await db.query<{
      created_at: Date;
      answered_by: string;
      ratings: Record<string, Rating>;
      confirmed_since: boolean;
    }>(
      `SELECT d.created_at, d.answered_by, d.ratings,
              EXISTS (SELECT 1 FROM ai.switches s
                      WHERE s.function = d.function AND s.turned_on AND s.address = d.address
                        AND s.model = d.model AND s.created_at > d.created_at) AS confirmed_since
       FROM ai.daily_checks d
       WHERE d.function = 'triage' AND d.address = $1 AND d.model = $2 AND d.is_reference
       ORDER BY d.day DESC LIMIT 1`,
      [address, model],
    );
    const reference = rows[0];
    // Another name in the midst of the 12 is another name.
    const answeredBy =
      [...run.names].find((name) => name !== reference?.answered_by) ??
      ([...run.names][0] as string);
    const changed =
      reference === undefined
        ? 0
        : [...run.ratings].filter(([name, rating]) => reference.ratings[name] !== rating).length;
    // The first run after an admin's key. It is compared with the reference before it all the same:
    // an admin of one org who turns it on does not hide a change from the others.
    const isReference = reference === undefined || reference.confirmed_since;
    await db.query(
      `INSERT INTO ai.daily_checks (function, address, model, day, answered_by, ratings,
                                    is_reference, changed, created_at)
       VALUES ('triage', $1, $2, $3, $4, $5, $6, $7, $8)`,
      [
        address,
        model,
        day,
        answeredBy,
        JSON.stringify(Object.fromEntries(run.ratings)),
        isReference,
        changed,
        at,
      ],
    );
    if (
      reference !== undefined &&
      (changed >= CHANGED_RATINGS || answeredBy !== reference.answered_by)
    ) {
      await noticeModelChanged(db, org.recipient, reference.created_at, day, at);
      return "changed";
    }
    return isReference ? "reference" : "same";
  }
}
