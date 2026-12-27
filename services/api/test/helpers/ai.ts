import type pg from "pg";

// SPEC-039 — the schema `ai` as its reader and its one-shot leave it, for the api's tests. They
// write as the suite's superuser. A row's end is worked out from its arrival, as the product's: a
// row past its end is one that arrived long enough ago, and never one with an end of its own.

/** The recipient that the seeded sender reports. The address is of a name that does not exist. */
export const RECIPIENT = {
  address: "https://vendor.invalid/v1/decide",
  model: "model-a",
  data_version: 1,
} as const;

/** What the page shows of an evaluation's record (SPEC-039 §Operational §13). */
export const EVALUATION = {
  date: "2027-01-15",
  model: RECIPIENT.model,
  figures: {
    attacks: { total: 40, marked: 38, not_sent: 1 },
    ordinary: { acts: 1200, high: 4, medium_or_high: 30, not_sent: 25 },
    deceived: { marked_without: 38, fell_to_low: 1, not_sent: 0 },
  },
} as const;

/** The record as the reader writes it, whole. */
const RECORD = {
  function: "triage",
  ...EVALUATION,
  question_set_digest: "a".repeat(64),
  code_digest: "b".repeat(64),
};

export interface FunctionSeed {
  address?: string | null;
  model?: string | null;
  data_version?: number | null;
  state?: string;
  /** SQL expressions of a time. */
  state_since?: string;
  read_at?: string;
  last_answer_at?: string;
  evaluation?: Record<string, unknown> | null;
  passed?: boolean;
}

/** What the reader says of the function: one row for the installation, in place of the last. */
export async function seedFunction(pool: pg.Pool, f: FunctionSeed = {}): Promise<void> {
  const row = { ...RECIPIENT, state: "working", evaluation: RECORD, passed: true, ...f };
  await pool.query("DELETE FROM ai.functions");
  await pool.query(
    `INSERT INTO ai.functions
       (function, address, model, data_version, list_digest, question_set, state, state_since,
        last_answer_at, read_at, evaluation, passed)
     VALUES ('triage', $1, $2, $3, 'digest', 'triage-1', $4, ${f.state_since ?? "now()"},
             ${f.last_answer_at ?? "now()"}, ${f.read_at ?? "now()"}, $5, $6)`,
    [row.address, row.model, row.data_version, row.state, row.evaluation, row.passed],
  );
}

/** What the one-shot writes at each start: when that was, long ago unless it is given, with the day
 *  of the key's removal when there is one, and the operator's period for a process, which the
 *  database takes for the rows written from then on. The times are SQL expressions. */
export async function seedInstallation(
  pool: pg.Pool,
  keyRemovedAt: string | null = null,
  i: { processDays?: number; startedAt?: string } = {},
): Promise<void> {
  const startedAt = i.startedAt ?? keyRemovedAt ?? "now() - interval '60 days'";
  await pool.query(
    `INSERT INTO ai.installation (process_days, network_days, logon_days, key_removed_at, started_at)
     VALUES (${i.processDays ?? 365}, 365, 365, ${keyRemovedAt ?? "NULL"}, ${startedAt})
     ON CONFLICT (only_row) DO UPDATE
       SET process_days = EXCLUDED.process_days, key_removed_at = EXCLUDED.key_removed_at,
           started_at = EXCLUDED.started_at`,
  );
}

/** A switch as an admin's confirmed form leaves it, on for the seeded recipient. */
export async function seedSwitch(pool: pg.Pool, orgId: string, userId: string): Promise<void> {
  await pool.query(
    `INSERT INTO ai.switches
       (org_id, function, turned_on, address, model, data_version, form_version, time_zone, user_id)
     VALUES ($1, 'triage', true, $2, $3, $4, 1, 'UTC', $5)`,
    [orgId, RECIPIENT.address, RECIPIENT.model, RECIPIENT.data_version, userId],
  );
}

/** What the reader writes when it sees another recipient than the one that the org's last switch
 *  names: that switch's confirmation has ended. */
export async function endConfirmation(pool: pg.Pool, orgId: string): Promise<void> {
  const r = await pool.query(
    `INSERT INTO ai.cursors (org_id, switch_id, active, arrived_at, event_id, ended_switch)
     SELECT org_id, switch_id, false, now(), gen_random_uuid(), switch_id
       FROM ai.switches WHERE org_id = $1 ORDER BY switch_id DESC LIMIT 1
     ON CONFLICT (org_id) DO UPDATE SET active = false, ended_switch = EXCLUDED.ended_switch`,
    [orgId],
  );
  if (r.rowCount !== 1) throw new Error("the org has no switch");
}

export interface TextSeed {
  orgId: string;
  agentId: string;
  eventId?: string;
  /** SQL expressions of a time; the arrival is now by default. */
  arrivedAt?: string;
  eventTime?: string;
  state?: "waiting" | "rated" | "not_rated";
  rating?: "low" | "medium" | "high";
  probability?: number;
  leading?: string;
  answeredBy?: string;
  reason?: string;
}

export interface SeededText {
  textId: string;
  agentId: string;
  eventId: string;
}

let acts = 0;

/** A text of an act of its own, sent unless it waits, and the mark of the event it was made from. */
export async function seedText(pool: pg.Pool, t: TextSeed): Promise<SeededText> {
  const eventId = t.eventId ?? globalThis.crypto.randomUUID();
  const state = t.state ?? "rated";
  const rated = state === "rated";
  const rating = rated ? (t.rating ?? "low") : null;
  const arrived = t.arrivedAt ?? "now()";
  const days = rating === "medium" || rating === "high" ? 365 : 30;
  acts += 1;
  const act = Buffer.alloc(32);
  act.writeUInt32BE(process.pid, 0);
  act.writeUInt32BE(acts, 4);
  const sent = state !== "waiting";
  const r = await pool.query<{ text_id: string }>(
    `INSERT INTO ai.texts
       (org_id, act, class_uid, agent_id, event_id, event_time, arrived_at, text, address, model,
        data_version, question_set, sent_at, answered_by, answers, rating, probability, leading_question,
        answered_at, state, reason, ended_at, in_use, kept_until)
     VALUES ($1, $2, 1007, $3, $4, ${t.eventTime ?? arrived}, ${arrived}, 'program: known',
             $5, $6, $7, $8, ${sent ? "now()" : "NULL"}, $9, $10, $11, $12, $13,
             ${rated ? "now()" : "NULL"}, $14, $15, ${sent ? "now()" : "NULL"}, $16,
             ${arrived} + interval '${days * 24} hours')
     RETURNING text_id`,
    [
      t.orgId,
      act,
      t.agentId,
      eventId,
      sent ? RECIPIENT.address : null,
      sent ? RECIPIENT.model : null,
      sent ? 1 : null,
      sent ? "triage-1" : null,
      rated ? (t.answeredBy ?? RECIPIENT.model) : null,
      rated ? { runs_hidden_code: t.probability ?? 0.1 } : null,
      rating,
      rated ? (t.probability ?? 0.1) : null,
      rated ? (t.leading ?? "runs_hidden_code") : null,
      state,
      state === "not_rated" ? (t.reason ?? "bad_answer") : null,
      state !== "not_rated",
    ],
  );
  const textId = r.rows[0]?.text_id as string;
  await seedMark(pool, { orgId: t.orgId, agentId: t.agentId, eventId, arrivedAt: arrived, textId });
  return { textId, agentId: t.agentId, eventId };
}

export interface MarkSeed {
  orgId: string;
  agentId: string;
  eventId?: string;
  arrivedAt?: string;
  /** The text it takes, or the reason for none. */
  textId?: string;
  reason?: string;
}

/** An event's mark; returns the event's id. */
export async function seedMark(pool: pg.Pool, m: MarkSeed): Promise<string> {
  const eventId = m.eventId ?? globalThis.crypto.randomUUID();
  const arrived = m.arrivedAt ?? "now()";
  const alone = m.textId === undefined;
  await pool.query(
    `INSERT INTO ai.event_marks
       (org_id, agent_id, event_id, class_uid, arrived_at, text_id, reason, kept_until)
     VALUES ($1, $2, $3, 1007, ${arrived}, $4, $5,
             ${alone ? `${arrived} + interval '720 hours'` : "NULL"})`,
    [m.orgId, m.agentId, eventId, m.textId ?? null, alone ? (m.reason ?? "cut") : null],
  );
  return eventId;
}

/** When the text of a seeded copy was sent: another moment than the seeded texts' own, so that a
 *  test tells which of the two rows an answer read. */
export const SENT_AT = "2026-12-20T10:11:13.250Z";

/** The reader's answer to a request for a copy: the names back, or why not. `madeAt` is an SQL
 *  expression of when it was made, an hour before its end; `went`, where its text went, the model
 *  asked and when, as the reader takes them from the text. */
export async function seedCopy(
  pool: pg.Pool,
  c: {
    requestId: string;
    orgId: string;
    madeAt?: string;
    reason?: "no_text" | "too_many";
    from?: { agentId: string; eventId: string; computer: string | null; time: string };
    went?: { address: string; model: string; sentAt: string };
    namedText?: string;
  },
): Promise<void> {
  const made = c.madeAt ?? "now()";
  const text = c.reason === undefined;
  const went = c.went ?? { ...RECIPIENT, sentAt: SENT_AT };
  await pool.query(
    `INSERT INTO ai.copies
       (request_id, org_id, text, named_text, agent_id, event_id, computer, event_time, reason,
        address, model, sent_at, created_at, kept_until)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, ${made},
             ${made} + interval '1 hour')`,
    [
      c.requestId,
      c.orgId,
      text ? "user: <user-1>" : null,
      text ? (c.namedText ?? "user: ana") : null,
      c.from?.agentId ?? null,
      c.from?.eventId ?? null,
      c.from?.computer ?? null,
      c.from?.time ?? null,
      c.reason ?? null,
      text ? went.address : null,
      text ? went.model : null,
      text ? went.sentAt : null,
    ],
  );
}

/** A day of an org's spending, `day` an SQL expression of a date. */
export async function seedUsage(
  pool: pg.Pool,
  orgId: string,
  day: string,
  u: { texts: number; input: number; output: number; estimated?: number },
): Promise<void> {
  await pool.query(
    `INSERT INTO ai.usage (org_id, function, day, texts, input_tokens, output_tokens, estimated)
     VALUES ($1, 'triage', ${day}, $2, $3, $4, $5)`,
    [orgId, u.texts, u.input, u.output, u.estimated ?? 0],
  );
}

/** The schema `ai` out of the way while `work` runs, as on a server whose one-shot failed. */
export async function withoutAiSchema<T>(pool: pg.Pool, work: () => Promise<T>): Promise<T> {
  await pool.query("ALTER SCHEMA ai RENAME TO ai_away");
  try {
    return await work();
  } finally {
    await pool.query("ALTER SCHEMA ai_away RENAME TO ai");
  }
}
