import { type Kysely, sql } from "kysely";

/**
 * SPEC-042 §Data contracts §6 — `other_platform`, one reason more of a mark with no text: the event
 * is of another platform than the one the triage was examined over, and the filter was not asked. A
 * text cannot have it. Run as `cg_ai_owner`; run again, it changes nothing.
 */
export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    ALTER TABLE event_marks
      DROP CONSTRAINT IF EXISTS event_marks_reason,
      ADD CONSTRAINT event_marks_reason
        CHECK (reason IN ('cut', 'unavailable', 'too_long', 'not_closed',
                          'filter_failed', 'refused_by_sender', 'vendor_refused',
                          'bad_answer', 'waited_too_long', 'no_room', 'turned_off',
                          'other_platform'))
  `.execute(db);
}

/** The marks of that reason go with it: an event with no mark is one that the reader did not read. */
export async function down(db: Kysely<unknown>): Promise<void> {
  await sql`DELETE FROM event_marks WHERE reason = 'other_platform'`.execute(db);
  await sql`
    ALTER TABLE event_marks
      DROP CONSTRAINT IF EXISTS event_marks_reason,
      ADD CONSTRAINT event_marks_reason
        CHECK (reason IN ('cut', 'unavailable', 'too_long', 'not_closed',
                          'filter_failed', 'refused_by_sender', 'vendor_refused',
                          'bad_answer', 'waited_too_long', 'no_room', 'turned_off'))
  `.execute(db);
}
