import { createHash, randomUUID } from "node:crypto";
import type pg from "pg";

// Rows of the schema `ai`, written as the role that writes them in the product. Times are given as
// an age in hours, counted back from the database's clock.

export const DAY = 24;

export type ClassUid = 1007 | 4001 | 3002;
export type Rating = "low" | "medium" | "high";

export interface TextRow {
  org: string;
  classUid?: ClassUid;
  /** What tells an act from another in the org; one of its own when it is not given. */
  act?: string;
  agentId?: string;
  ageHours?: number;
  /** With one, the text is rated. With neither this nor `reason`, it waits. */
  rating?: Rating;
  reason?: string;
  inUse?: boolean;
}

export function actKey(name: string): Buffer {
  return createHash("sha256").update(name).digest();
}

/** A text with its map, and the mark of the event it was made from. As `cg_ai`. */
export async function insertText(ai: pg.Pool | pg.PoolClient, row: TextRow): Promise<string> {
  const { org, classUid = 1007, ageHours = 0, rating, reason } = row;
  const agentId = row.agentId ?? randomUUID();
  const eventId = randomUUID();
  const state = rating ? "rated" : reason ? "not_rated" : "waiting";
  const r = await ai.query<{ text_id: string }>(
    `INSERT INTO texts (org_id, act, class_uid, agent_id, event_id, event_time, arrived_at, text,
                        state, reason, rating, probability, leading_question, answered_by, answers,
                        answered_at, ended_at, in_use, kept_until)
     SELECT $1, $2, $3, $4, $5, at, at, 'the text of a test', $6, $7, $8::text,
            CASE WHEN $8::text IS NOT NULL THEN 0.5 END,
            CASE WHEN $8::text IS NOT NULL THEN 'a_question' END,
            CASE WHEN $8::text IS NOT NULL THEN 'a-model' END,
            CASE WHEN $8::text IS NOT NULL THEN '{}'::jsonb END,
            CASE WHEN $8::text IS NOT NULL THEN at END,
            CASE WHEN $6 <> 'waiting' THEN at END, $9, at
       FROM (SELECT now() - make_interval(hours => $10::integer) AS at) t
     RETURNING text_id`,
    [
      org,
      actKey(row.act ?? eventId),
      classUid,
      agentId,
      eventId,
      state,
      reason ?? null,
      rating ?? null,
      row.inUse ?? true,
      ageHours,
    ],
  );
  const textId = r.rows[0]?.text_id as string;
  await ai.query("INSERT INTO maps (text_id, org_id, entries) VALUES ($1, $2, '[]')", [
    textId,
    org,
  ]);
  await insertMark(ai, { org, classUid, agentId, eventId, ageHours, textId });
  return textId;
}

export interface MarkRow {
  org: string;
  classUid?: ClassUid;
  agentId?: string;
  eventId?: string;
  ageHours?: number;
  /** Its text; without one the mark says why, `cut` unless given. */
  textId?: string;
  reason?: string;
}

/** An event's mark. As `cg_ai`. */
export async function insertMark(ai: pg.Pool | pg.PoolClient, row: MarkRow): Promise<void> {
  await ai.query(
    `INSERT INTO event_marks (org_id, agent_id, event_id, class_uid, arrived_at, text_id, reason)
     VALUES ($1, $2, $3, $4, now() - make_interval(hours => $5::integer), $6, $7)`,
    [
      row.org,
      row.agentId ?? randomUUID(),
      row.eventId ?? randomUUID(),
      row.classUid ?? 1007,
      row.ageHours ?? 0,
      row.textId ?? null,
      row.textId ? null : (row.reason ?? "cut"),
    ],
  );
}

/** The last time a computer had an act. As `cg_ai`. */
export async function insertAct(
  ai: pg.Pool | pg.PoolClient,
  row: { org: string; classUid?: ClassUid; act?: string; agentId?: string; ageHours?: number },
): Promise<void> {
  const agentId = row.agentId ?? randomUUID();
  await ai.query(
    `INSERT INTO acts (org_id, act, agent_id, class_uid, last_seen)
     VALUES ($1, $2, $3, $4, now() - make_interval(hours => $5::integer))`,
    [row.org, actKey(row.act ?? agentId), agentId, row.classUid ?? 1007, row.ageHours ?? 0],
  );
}

/** A request for a copy, as `cg_api`, and its answer, as `cg_ai`, made `ageMinutes` ago. */
export async function insertCopy(
  api: pg.Pool,
  ai: pg.Pool,
  row: { org: string; ageMinutes?: number },
): Promise<string> {
  const r = await api.query<{ request_id: string }>(
    `INSERT INTO ai.copy_requests (org_id, user_id, agent_id, event_id)
     VALUES ($1, gen_random_uuid(), gen_random_uuid(), gen_random_uuid()) RETURNING request_id`,
    [row.org],
  );
  const id = r.rows[0]?.request_id as string;
  await ai.query(
    `INSERT INTO copies (request_id, org_id, text, named_text, agent_id, event_id, computer,
                         event_time, address, model, sent_at, created_at, kept_until)
     SELECT $1, $2, 'a text', 'a text', gen_random_uuid(), gen_random_uuid(), 'a-computer', now(),
            'https://vendor.invalid/v1', 'a-model', now(), at, at + interval '1 hour'
       FROM (SELECT now() - make_interval(mins => $3::integer) AS at) t`,
    [id, row.org, row.ageMinutes ?? 0],
  );
  return id;
}

/** An admin's act on the switch. As `cg_api`. */
export async function insertSwitch(
  api: pg.Pool,
  row: { org: string; on?: boolean; address?: string; model?: string; dataVersion?: number },
): Promise<string> {
  const on = row.on ?? true;
  const r = await api.query<{ switch_id: string }>(
    `INSERT INTO ai.switches (org_id, function, turned_on, address, model, data_version,
                              form_version, time_zone, user_id)
     VALUES ($1, 'triage', $2, $3, $4, $5, $6, $7, gen_random_uuid()) RETURNING switch_id`,
    on
      ? [
          row.org,
          true,
          row.address ?? "https://vendor.invalid/v1",
          row.model ?? "a-model",
          row.dataVersion ?? 1,
          1,
          "Europe/Madrid",
        ]
      : [row.org, false, null, null, null, null, null],
  );
  return r.rows[0]?.switch_id as string;
}
