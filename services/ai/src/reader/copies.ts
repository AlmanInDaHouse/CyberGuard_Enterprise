/**
 * The copy of what was sent, when someone asks for it (SPEC-039 §Data contracts §2, §Operational
 * §10): the text, the same with the names back, the computer and the time of the event it was made
 * from, and where, with which model and when it went. The text can end, or the event take another,
 * within the copy's hour, so the copy holds it all. The map stays here.
 */
import type pg from "pg";
import type { MapEntry } from "../filter/index.js";
import { oneByOne } from "./one-by-one.js";
import { inTransaction } from "./pool.js";
import type { Queryable } from "./waiting.js";

/** The copies an org gets in an hour. */
export const COPIES_AN_HOUR = 30;
const REQUESTS_A_TURN = 100;

/**
 * SPEC-038 §Data contracts §4: each placeholder of the map in its order, from where the one before
 * ended. An original that looks like a placeholder is never replaced again.
 */
export function withNames(text: string, map: readonly MapEntry[]): string {
  let named = "";
  let from = 0;
  for (const { placeholder, original } of map) {
    const at = text.indexOf(placeholder, from);
    if (at === -1) throw new Error("the map is not the text's");
    named += text.slice(from, at) + original;
    from = at + placeholder.length;
  }
  return named + text.slice(from);
}

interface Request {
  request_id: string;
  org_id: string;
  agent_id: string;
  event_id: string;
}

export interface Copied {
  given: number;
  noText: number;
  tooMany: number;
}

/**
 * Answers the requests of the last hour that have no answer. One older was for a person who is no
 * longer waiting, and its answer would keep the names for an hour that nobody asked. One that
 * cannot be answered holds up no other.
 */
export async function answerCopies(pool: pg.Pool, now: () => Date): Promise<Copied> {
  const done: Copied = { given: 0, noText: 0, tooMany: 0 };
  const { rows } = await pool.query<Request>(
    `SELECT r.request_id, r.org_id, r.agent_id, r.event_id FROM ai.copy_requests r
     WHERE r.created_at > $1::timestamptz - interval '1 hour'
       AND NOT EXISTS (SELECT 1 FROM ai.copies c WHERE c.request_id = r.request_id)
     ORDER BY r.created_at, r.request_id LIMIT $2`,
    [now(), REQUESTS_A_TURN],
  );
  await oneByOne(rows, async (request) => {
    const answer = await inTransaction(pool, (db) => answerOne(db, request, now()));
    done[answer] += 1;
  });
  return done;
}

async function answerOne(db: Queryable, request: Request, at: Date): Promise<keyof Copied> {
  const { request_id, org_id } = request;
  const refuse = async (reason: "no_text" | "too_many") => {
    await db.query(
      `INSERT INTO ai.copies (request_id, org_id, reason, created_at, kept_until)
       VALUES ($1, $2, $3, $4, $4::timestamptz + interval '1 hour') ON CONFLICT DO NOTHING`,
      [request_id, org_id, reason, at],
    );
  };
  const given = await db.query<{ n: number }>(
    `SELECT count(*)::integer AS n FROM ai.copies
     WHERE org_id = $1 AND reason IS NULL AND created_at > $2::timestamptz - interval '1 hour'`,
    [org_id, at],
  );
  if ((given.rows[0]?.n ?? 0) >= COPIES_AN_HOUR) {
    await refuse("too_many");
    return "tooMany";
  }
  // A text that never left has no copy: the page says that it was sent.
  const { rows } = await db.query<{
    text: string;
    entries: MapEntry[];
    agent_id: string;
    event_id: string;
    event_time: Date;
    computer: string | null;
    address: string;
    model: string;
    sent_at: Date;
  }>(
    `SELECT t.text, m.entries, t.agent_id, t.event_id, t.event_time, t.address, t.model, t.sent_at,
            (SELECT a.hostname FROM ingest.agents a WHERE a.agent_id = t.agent_id) AS computer
     FROM ai.event_marks e
     JOIN ai.texts t ON t.text_id = e.text_id AND t.org_id = e.org_id
     JOIN ai.maps m ON m.text_id = t.text_id
     WHERE e.org_id = $1 AND e.agent_id = $2 AND e.event_id = $3
       AND t.sent_at IS NOT NULL AND t.kept_until > $4`,
    [org_id, request.agent_id, request.event_id, at],
  );
  const row = rows[0];
  if (row === undefined) {
    await refuse("no_text");
    return "noText";
  }
  await db.query(
    `INSERT INTO ai.copies (request_id, org_id, text, named_text, agent_id, event_id, computer,
                            event_time, address, model, sent_at, created_at, kept_until)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $12::timestamptz + interval '1 hour')
     ON CONFLICT DO NOTHING`,
    [
      request_id,
      org_id,
      row.text,
      withNames(row.text, row.entries),
      row.agent_id,
      row.event_id,
      row.computer,
      row.event_time,
      row.address,
      row.model,
      row.sent_at,
      at,
    ],
  );
  return "given";
}
