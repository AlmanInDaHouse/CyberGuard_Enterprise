import type pg from "pg";
import {
  type AiEvent,
  type Facts,
  type FilterResult,
  type MapEntry,
  type NotSentReason,
  type ReadEvent,
  type Seen,
  readEvent as filterReadEvent,
} from "../filter/index.js";
import type { EventBatch, StoredEvent } from "./events.js";
import { partOfDay } from "./part-of-day.js";
import { inTransaction } from "./pool.js";
import { AS_CLICKHOUSE, type Cursor, type FunctionNow, type OrgOn, onNow } from "./switches.js";
import {
  LONGEST_WAIT_HOURS,
  MAX_WAITING,
  type Queryable,
  endNoRoom,
  endOverdue,
} from "./waiting.js";

/**
 * SPEC-039 §Operational §1.3 to §1.7: the marks of one batch of events, with its new texts, their
 * maps, the acts seen and the cursor, in one transaction. Each step is one statement for the batch.
 */

/** CGES's number of a start, of a connection opened and of a logon: the events that get a mark. */
const MARKED_ACTIVITY = 1;
/** An act is asked once in this time, whatever set of questions asked it. */
const RATED_DAYS = 30;
/** An act whose text was refused, or badly answered, is not asked again for so long (§Operational §5). */
const REFUSED_HOURS = 24;
/** The computers kept for an act (§Data contracts §2): one more than `few` reaches. */
const COMPUTERS_AN_ACT = 6;
/** The columns that the database bounds (`0001_schema.ts`). */
const TEXT_CHARACTERS = 8192;
const ACT = /^[0-9a-f]{64}$/;
/** The filter takes a while over a batch, and tens of milliseconds over a hostile line: the other works
 *  of the process have their turn after so long. */
const TURN_MS = 50;

/** The platform whose events the triage was examined over (SPEC-042 §Data contracts §6). */
const EXAMINED = "windows";
/** Why one of any other is not rated. It is the reader's word and not the filter's, which is not asked,
 *  and whose own list of reasons is a part of what the exam is of. */
const OTHER_PLATFORM = { sent: false, reason: "other_platform" } as const;

type ReadEventFn = (orgId: string, event: AiEvent) => ReadEvent;

export interface MarkInput {
  org: OrgOn;
  /** What `org` was found on with. The batch is marked only if it is on still. */
  fn: FunctionNow;
  batch: EventBatch;
  now: Date;
  readEvent?: ReadEventFn;
  /** §Operational §2's bound; a test sets its own. */
  maxWaiting?: number;
}

/** What was done, in counts for a log line. */
export interface Marked {
  /** False when the function went off, or another reader took the batch: nothing was written. */
  written: boolean;
  events: number;
  marks: number;
  /** New texts, `waiting`. */
  texts: number;
  /** Events that SPEC-038 does not send, by reason, those `waited_too_long` and those of
   *  `other_platform`. */
  notRated: Record<string, number>;
  /** Texts that this batch left with no room. */
  noRoom: number;
}

/** An event with what the filter says of it, or why the filter was not asked. */
interface Prepared {
  stored: StoredEvent;
  /** When it first arrived, as far as is known: its first copy of the batch or, for one that was read
   *  before, its mark's. The end of its text and its 24 hours count from it (§Data contracts §5). */
  arrivedAt: string;
  /** The act of the text that its mark has, for one that was read before; else `null`. */
  markedAct: string | null;
  read: ReadEvent | typeof OTHER_PLATFORM;
}

/** The text of an act as it stands, for a new event of the act. */
interface TextInUse {
  textId: string;
  rated: boolean;
  /** Whether an event may take it. One that is not so gives way to a new text. */
  usable: boolean;
}

interface NewText {
  act: string;
  event: Prepared;
  text: string;
  map: MapEntry[];
}

type Mark = {
  event: Prepared;
  textId: string | null;
  newText: string | null;
  reason: string | null;
};

/** What the filter says of one event. It has its own guard; this one is for what passes it. */
function guarded(readEvent: ReadEventFn, orgId: string, event: AiEvent): ReadEvent {
  try {
    const read = readEvent(orgId, event);
    if (read.sent && !ACT.test(read.act)) return { sent: false, reason: "filter_failed" };
    return read;
  } catch {
    return { sent: false, reason: "filter_failed" };
  }
}

function guardedWrite(write: (facts: Facts) => FilterResult, facts: Facts | null): FilterResult {
  if (facts === null) return { sent: false, reason: "filter_failed" };
  try {
    const result = write(facts);
    if (result.sent && result.text.length > TEXT_CHARACTERS) {
      return { sent: false, reason: "too_long" };
    }
    return result;
  } catch {
    return { sent: false, reason: "filter_failed" };
  }
}

/** An agent can send another's event id, so an event is known by both. */
const keyOf = (agentId: string, eventId: string): string => `${agentId}/${eventId}`;

/**
 * The batch's events that get a mark, each once and as its last arrival says it: an agent that
 * resends an event within a batch has one mark, of what the event says now (§Operational §1.5) and
 * with its first arrival, as if the two copies had come in two batches. One of another platform than
 * the examined one is told apart here, before the filter reads anything of it.
 */
async function prepare(input: MarkInput): Promise<Prepared[]> {
  const readEvent = input.readEvent ?? filterReadEvent;
  const last = new Map<string, Pick<Prepared, "stored" | "arrivedAt">>();
  for (const stored of input.batch.events) {
    if (stored.event.activity_id !== MARKED_ACTIVITY) continue;
    const key = keyOf(stored.agentId, stored.eventId);
    const arrivedAt = last.get(key)?.arrivedAt ?? stored.arrivedAt;
    last.delete(key);
    last.set(key, { stored, arrivedAt });
  }
  const prepared: Prepared[] = [];
  let turn = performance.now();
  for (const event of last.values()) {
    const read =
      event.stored.platform === EXAMINED
        ? guarded(readEvent, input.org.orgId, event.stored.event)
        : OTHER_PLATFORM;
    prepared.push({ ...event, markedAct: null, read });
    if (performance.now() - turn < TURN_MS) continue;
    await new Promise((next) => setImmediate(next));
    turn = performance.now();
  }
  return prepared;
}

/** Gives each event that has a mark already what the mark knows of it: its first arrival, and the act
 *  that its text is of. */
async function readMarksBefore(db: Queryable, orgId: string, events: Prepared[]): Promise<void> {
  const { rows } = await db.query<{
    agent_id: string;
    event_id: string;
    arrived_at: string;
    act: string | null;
  }>(
    `SELECT m.agent_id::text, m.event_id::text, encode(t.act, 'hex') AS act,
            to_char(m.arrived_at AT TIME ZONE 'UTC', ${AS_CLICKHOUSE}) AS arrived_at
     FROM unnest($2::uuid[], $3::uuid[]) AS n (agent_id, event_id)
     JOIN ai.event_marks m
       ON m.org_id = $1 AND m.agent_id = n.agent_id AND m.event_id = n.event_id
     LEFT JOIN ai.texts t ON t.text_id = m.text_id`,
    [orgId, events.map((e) => e.stored.agentId), events.map((e) => e.stored.eventId)],
  );
  const before = new Map(rows.map((r) => [keyOf(r.agent_id, r.event_id), r]));
  for (const event of events) {
    const mark = before.get(keyOf(event.stored.agentId, event.stored.eventId));
    if (mark === undefined) continue;
    event.arrivedAt = mark.arrived_at;
    event.markedAct = mark.act;
  }
}

/** §Operational §1.6. `computers` are those that had the act before; at most 6 are known. */
function seenBy(computers: ReadonlySet<string>, agentId: string): Seen {
  if (computers.size === 0) return "never";
  if (computers.size === 1 && computers.has(agentId)) return "here";
  return computers.size < COMPUTERS_AN_ACT ? "few" : "many";
}

async function textsInUse(
  db: Queryable,
  orgId: string,
  acts: string[],
  now: Date,
): Promise<Map<string, TextInUse>> {
  // A text that was refused is not asked again for a day; one that nobody answered is.
  const { rows } = await db.query<{
    act: string;
    text_id: string;
    rated: boolean;
    usable: boolean;
  }>(
    `SELECT encode(t.act, 'hex') AS act, t.text_id::text, t.state = 'rated' AS rated,
            t.kept_until > $3::timestamptz AND CASE t.state
              WHEN 'waiting' THEN true
              WHEN 'rated' THEN t.answered_at > $3::timestamptz - make_interval(hours => $4)
              ELSE t.reason IN ('refused_by_sender', 'vendor_refused', 'bad_answer')
                   AND t.ended_at > $3::timestamptz - make_interval(hours => $5)
            END AS usable
     FROM ai.texts t
     WHERE t.org_id = $1 AND t.in_use
       AND t.act = ANY (SELECT decode(a, 'hex') FROM unnest($2::text[]) a)`,
    [orgId, acts, now, RATED_DAYS * 24, REFUSED_HOURS],
  );
  return new Map(rows.map((r) => [r.act, { textId: r.text_id, rated: r.rated, usable: r.usable }]));
}

async function computersOf(
  db: Queryable,
  orgId: string,
  acts: string[],
): Promise<Map<string, Set<string>>> {
  const { rows } = await db.query<{ act: string; agents: string[] }>(
    `SELECT encode(act, 'hex') AS act, array_agg(agent_id::text) AS agents
     FROM ai.acts
     WHERE org_id = $1 AND act = ANY (SELECT decode(a, 'hex') FROM unnest($2::text[]) a)
     GROUP BY act`,
    [orgId, acts],
  );
  return new Map(rows.map((r) => [r.act, new Set(r.agents)]));
}

/** A text in PostgreSQL's `jsonb` holds neither a NUL nor half of a pair, and a command line can:
 *  one such event would stop the reader for good. The map shows the replacement character there. */
const storable = (original: string): string =>
  original.replaceAll(String.fromCharCode(0), "\u{FFFD}").replace(/\p{Surrogate}/gu, "\u{FFFD}");

const utc = (time: string): string => `${time}+00`;

/** The new texts with their maps. Returns the id of each by its act. */
async function writeTexts(
  db: Queryable,
  orgId: string,
  texts: NewText[],
  replaced: string[],
): Promise<Map<string, string>> {
  if (replaced.length > 0) {
    await db.query("UPDATE ai.texts SET in_use = false WHERE text_id = ANY($1::bigint[])", [
      replaced,
    ]);
  }
  if (texts.length === 0) return new Map();
  const { rows } = await db.query<{ act: string; text_id: string }>(
    `INSERT INTO ai.texts
       (org_id, act, class_uid, agent_id, event_id, event_time, arrived_at, text)
     SELECT $1, decode(n.act, 'hex'), n.class_uid, n.agent_id, n.event_id, n.event_time,
            n.arrived_at, n.text
     FROM unnest($2::text[], $3::smallint[], $4::uuid[], $5::uuid[], $6::timestamptz[],
                 $7::timestamptz[], $8::text[])
            AS n (act, class_uid, agent_id, event_id, event_time, arrived_at, text)
     RETURNING encode(act, 'hex') AS act, text_id::text`,
    [
      orgId,
      texts.map((t) => t.act),
      texts.map((t) => t.event.stored.event.class_uid),
      texts.map((t) => t.event.stored.agentId),
      texts.map((t) => t.event.stored.eventId),
      texts.map((t) => utc(t.event.stored.time)),
      texts.map((t) => utc(t.event.arrivedAt)),
      texts.map((t) => t.text),
    ],
  );
  const ids = new Map(rows.map((r) => [r.act, r.text_id]));
  await db.query(
    `INSERT INTO ai.maps (text_id, org_id, entries)
     SELECT n.text_id, $1, n.entries FROM unnest($2::bigint[], $3::jsonb[]) AS n (text_id, entries)`,
    [
      orgId,
      texts.map((t) => ids.get(t.act)),
      texts.map((t) =>
        JSON.stringify(t.map.map((e) => ({ ...e, original: storable(e.original) }))),
      ),
    ],
  );
  return ids;
}

/** The mark of an event that is sent again takes the text or the reason of what it says now, and keeps
 *  its first arrival and its class: the database would put them back (`db/migrations/0002_retention.ts`). */
async function writeMarks(
  db: Queryable,
  orgId: string,
  marks: Mark[],
  newIds: Map<string, string>,
): Promise<void> {
  if (marks.length === 0) return;
  await db.query(
    `INSERT INTO ai.event_marks (org_id, agent_id, event_id, class_uid, arrived_at, text_id, reason)
     SELECT $1, * FROM unnest($2::uuid[], $3::uuid[], $4::smallint[], $5::timestamptz[],
                              $6::bigint[], $7::text[])
     ON CONFLICT (org_id, agent_id, event_id) DO UPDATE
       SET text_id = EXCLUDED.text_id, reason = EXCLUDED.reason, kept_until = EXCLUDED.kept_until`,
    [
      orgId,
      marks.map((m) => m.event.stored.agentId),
      marks.map((m) => m.event.stored.eventId),
      marks.map((m) => m.event.stored.event.class_uid),
      marks.map((m) => utc(m.event.arrivedAt)),
      marks.map((m) => m.textId ?? (m.newText === null ? null : newIds.get(m.newText))),
      marks.map((m) => m.reason),
    ],
  );
}

interface Sighting {
  act: string;
  agentId: string;
  classUid: number;
  arrivedAt: string;
}

async function writeActs(db: Queryable, orgId: string, seen: Sighting[]): Promise<void> {
  if (seen.length === 0) return;
  await db.query(
    `INSERT INTO ai.acts AS a (org_id, act, agent_id, class_uid, last_seen)
     SELECT $1, decode(n.act, 'hex'), n.agent_id, n.class_uid, n.last_seen
     FROM unnest($2::text[], $3::uuid[], $4::smallint[], $5::timestamptz[])
            AS n (act, agent_id, class_uid, last_seen)
     ON CONFLICT (org_id, act, agent_id) DO UPDATE
       SET last_seen = GREATEST(a.last_seen, EXCLUDED.last_seen)`,
    [
      orgId,
      seen.map((s) => s.act),
      seen.map((s) => s.agentId),
      seen.map((s) => s.classUid),
      seen.map((s) => utc(s.arrivedAt)),
    ],
  );
}

/** Holds the org's cursor until the transaction ends, and says whether it is where the batch was
 *  read from, with the function on: a look at the switches may have moved it since. */
async function stillOurs(db: Queryable, input: MarkInput): Promise<boolean> {
  await db.query("SELECT 1 FROM ai.cursors WHERE org_id = $1 FOR UPDATE", [input.org.orgId]);
  const on = await onNow(db, input.org.orgId, input.fn);
  return (
    on !== null &&
    on.cursor.arrivedAt === input.org.cursor.arrivedAt &&
    on.cursor.eventId === input.org.cursor.eventId
  );
}

const nothing = (events: number): Marked => ({
  written: false,
  events,
  marks: 0,
  texts: 0,
  notRated: {},
  noRoom: 0,
});

/**
 * Marks a batch and moves the cursor past it. An event that SPEC-038 does not send, or of another
 * platform, has its reason, whatever its act has. One that is sent again and says the same act as its
 * mark's text keeps that mark, whatever has become of the text: it costs nothing and loses no rating
 * (§Operational §1.5). Any other takes its act's text when the act was asked (`TextInUse.usable`);
 * else the first of its act is written, `waiting`, and the others of the batch take that. An event
 * that first arrived more than 24 hours ago asks nothing: it takes a rating, and else reads
 * `waited_too_long`.
 */
export async function markBatch(pool: pg.Pool, input: MarkInput): Promise<Marked> {
  const { org, batch, now } = input;
  const cursor: Cursor | null = batch.cursor;
  if (cursor === null) return nothing(0);
  const prepared = await prepare(input);
  const acts = [...new Set(prepared.flatMap((p) => (p.read.sent ? [p.read.act] : [])))];
  const tooOld = now.getTime() - LONGEST_WAIT_HOURS * 3600 * 1000;

  return inTransaction(pool, async (db) => {
    if (!(await stillOurs(db, input))) return nothing(batch.events.length);
    // Before a new event could take one that waited too long.
    await endOverdue(db, now, org.orgId);
    await readMarksBefore(db, org.orgId, prepared);
    const inUse = await textsInUse(db, org.orgId, acts, now);
    const computers = await computersOf(db, org.orgId, acts);

    const marks: Mark[] = [];
    const texts = new Map<string, NewText>();
    const sightings = new Map<string, Sighting>();
    const notRated: Record<string, number> = {};
    const refuse = (
      event: Prepared,
      reason: NotSentReason | "waited_too_long" | typeof OTHER_PLATFORM.reason,
    ) => {
      marks.push({ event, textId: null, newText: null, reason });
      notRated[reason] = (notRated[reason] ?? 0) + 1;
    };

    for (const event of prepared) {
      const { stored, read } = event;
      if (!read.sent) {
        refuse(event, read.reason);
        continue;
      }
      const { act } = read;
      const known = computers.get(act) ?? new Set<string>();
      const text = inUse.get(act);
      const old = Date.parse(`${event.arrivedAt.replace(" ", "T")}Z`) < tooOld;
      if (event.markedAct === act) {
        // Its mark stands. The act was seen again, which is written below.
      } else if (text?.usable && (text.rated || !old)) {
        marks.push({ event, textId: text.textId, newText: null, reason: null });
      } else if (old) {
        refuse(event, "waited_too_long");
      } else if (texts.has(act)) {
        marks.push({ event, textId: null, newText: act, reason: null });
      } else {
        const part = partOfDay(stored.time, org.timeZone);
        const written = guardedWrite(
          read.write,
          part === null ? null : { seen: seenBy(known, stored.agentId), part_of_day: part },
        );
        if (written.sent) {
          texts.set(act, { act, event, text: written.text, map: written.map });
          marks.push({ event, textId: null, newText: act, reason: null });
        } else {
          refuse(event, written.reason);
        }
      }
      if (known.has(stored.agentId) || known.size < COMPUTERS_AN_ACT) {
        known.add(stored.agentId);
        computers.set(act, known);
        // In the order they arrived: the last one stays.
        sightings.set(`${act}/${stored.agentId}`, {
          act,
          agentId: stored.agentId,
          classUid: stored.event.class_uid,
          arrivedAt: stored.arrivedAt,
        });
      }
    }

    const replaced = [...texts.keys()].flatMap((act) => inUse.get(act)?.textId ?? []);
    const newIds = await writeTexts(db, org.orgId, [...texts.values()], replaced);
    await writeMarks(db, org.orgId, marks, newIds);
    await writeActs(db, org.orgId, [...sightings.values()]);
    const noRoom = texts.size === 0 ? 0 : await endNoRoom(db, now, input.maxWaiting ?? MAX_WAITING);
    await db.query(
      "UPDATE ai.cursors SET arrived_at = $2, event_id = $3, updated_at = $4 WHERE org_id = $1",
      [org.orgId, utc(cursor.arrivedAt), cursor.eventId, now],
    );
    return {
      written: true,
      events: batch.events.length,
      marks: marks.length,
      texts: texts.size,
      notRated,
      noRoom,
    };
  });
}
