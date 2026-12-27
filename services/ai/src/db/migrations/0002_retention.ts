import { type Kysely, sql } from "kysely";

/**
 * SPEC-039 §Data contracts §5 — when what is kept ends, and the one place that deletes it. Run as
 * `cg_ai_owner`.
 *
 * **The end is the database's to write.** A trigger works out `kept_until` of a text, and of a mark
 * with no text, each time the row is written: from its arrival, its rating, and the operator's
 * period for its class in `installation`. So a rating of medium or high moves the end by itself.
 * When the periods change, the one-shot writes the ends again (`../installation.ts`), so the column
 * is the end for whoever reads it.
 *
 * **A row that exists keeps its arrival and its class,** and a copy the time it was made: another
 * trigger puts them back. So the reader's account, which writes those columns, keeps no row past its
 * end with them. What it can do, if it is taken over: rate a text high, write again what it read,
 * and hold a lock, for which a call below fails and ingest says it (SPEC-039's Amendment 2026-12-27).
 *
 * **`delete_expired()`** (ADR-0022, the second Amendment of 2026-12-26) deletes what is past its
 * end: the copies, the acts, the marks with no text, and the texts with their maps and marks. From
 * 30 days after the key was removed, everything of those five. A call deletes ten pieces of each at
 * most and starts none after 5 seconds, and the next call goes on: a common act has hundreds of
 * thousands of marks. The maps go first, with the names, and a text when no mark points to it. A row
 * that another transaction holds is left for the next call, and a table that one holds fails the call
 * after 2 seconds.
 *
 * It takes no argument, returns counts alone, and runs with its owner's rights and a search path of
 * its own. `0003_runtime_grants` opens it to `cg_ingest`; nobody else may run it.
 */
export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    CREATE OR REPLACE FUNCTION keep_beginning() RETURNS trigger
      LANGUAGE plpgsql SET search_path = ai, pg_temp AS $$
    BEGIN
      IF TG_TABLE_NAME = 'copies' THEN
        NEW.created_at := OLD.created_at;
        NEW.kept_until := LEAST(OLD.kept_until, NEW.kept_until);
      ELSIF TG_TABLE_NAME = 'acts' THEN
        NEW.class_uid := OLD.class_uid;
      ELSE
        NEW.arrived_at := OLD.arrived_at;
        NEW.class_uid := OLD.class_uid;
      END IF;
      RETURN NEW;
    END
    $$
  `.execute(db);
  // PostgreSQL runs a table's triggers by their names: this one before the one that writes the end.
  for (const table of ["texts", "event_marks"]) {
    await sql`
      CREATE OR REPLACE TRIGGER ${sql.raw(`${table}_keep_beginning`)} BEFORE UPDATE ON ${sql.raw(table)}
        FOR EACH ROW WHEN ((NEW.arrived_at, NEW.class_uid) IS DISTINCT FROM (OLD.arrived_at, OLD.class_uid))
        EXECUTE FUNCTION keep_beginning()
    `.execute(db);
  }
  await sql`
    CREATE OR REPLACE TRIGGER copies_keep_beginning BEFORE UPDATE ON copies
      FOR EACH ROW EXECUTE FUNCTION keep_beginning()
  `.execute(db);
  // An act's row is seen again and again, and only its class stays.
  await sql`
    CREATE OR REPLACE TRIGGER acts_keep_beginning BEFORE UPDATE ON acts
      FOR EACH ROW WHEN (NEW.class_uid IS DISTINCT FROM OLD.class_uid)
      EXECUTE FUNCTION keep_beginning()
  `.execute(db);

  await sql`
    CREATE OR REPLACE FUNCTION set_kept_until() RETURNS trigger
      LANGUAGE plpgsql SET search_path = ai, pg_temp AS $$
    DECLARE
      period integer;
      longest integer := 30;
    BEGIN
      IF TG_TABLE_NAME = 'event_marks' THEN
        IF NEW.text_id IS NOT NULL THEN
          NEW.kept_until := NULL;
          RETURN NEW;
        END IF;
      ELSIF NEW.state = 'rated' AND NEW.rating IN ('medium', 'high') THEN
        longest := 365;
      END IF;
      SELECT CASE NEW.class_uid WHEN 1007 THEN process_days
                                WHEN 4001 THEN network_days
                                ELSE logon_days END
        INTO period FROM installation;
      NEW.kept_until := NEW.arrived_at + make_interval(hours => 24 * LEAST(longest, period));
      RETURN NEW;
    END
    $$
  `.execute(db);
  await sql`
    CREATE OR REPLACE TRIGGER texts_set_kept_until BEFORE INSERT OR UPDATE ON texts
      FOR EACH ROW EXECUTE FUNCTION set_kept_until()
  `.execute(db);
  // Most marks have a text and no end of their own: the trigger does not run for them.
  await sql`
    CREATE OR REPLACE TRIGGER event_marks_set_kept_until BEFORE INSERT OR UPDATE ON event_marks
      FOR EACH ROW WHEN (NEW.text_id IS NULL OR NEW.kept_until IS NOT NULL)
      EXECUTE FUNCTION set_kept_until()
  `.execute(db);

  await sql`
    CREATE OR REPLACE FUNCTION delete_expired(
      OUT texts_gone bigint, OUT maps_gone bigint, OUT marks_gone bigint, OUT acts_gone bigint,
      OUT copies_gone bigint)
      LANGUAGE plpgsql SECURITY DEFINER
      SET search_path = ai, pg_temp SET lock_timeout = '2s' AS $$
    DECLARE
      stop_at   constant timestamptz := clock_timestamp() + interval '5 seconds';
      piece     constant integer := 20000;
      periods   installation%ROWTYPE;
      past      timestamptz;
      ended     bigint[];
      gone      bigint;
      this_turn bigint;
    BEGIN
      texts_gone := 0; maps_gone := 0; marks_gone := 0; acts_gone := 0; copies_gone := 0;
      SELECT * INTO periods FROM installation;
      -- What ends by this moment goes. Thirty days after the key was removed, that is everything.
      past := CASE WHEN periods.key_removed_at <= now() - interval '720 hours'
                   THEN 'infinity' ELSE now() END;
      FOR turn IN 1..10 LOOP
        this_turn := 0;

        DELETE FROM copies WHERE request_id = ANY (ARRAY(
          SELECT request_id FROM copies WHERE kept_until <= past
           ORDER BY kept_until LIMIT piece FOR UPDATE SKIP LOCKED));
        GET DIAGNOSTICS gone = ROW_COUNT;
        copies_gone := copies_gone + gone; this_turn := this_turn + gone;

        -- Locked in one statement and judged again in the next: a text that a mark still points to
        -- waits for the mark's end, and no new mark can point to a row this transaction holds.
        ended := ARRAY(
          SELECT text_id FROM texts WHERE kept_until <= past
           ORDER BY kept_until LIMIT 1000 FOR UPDATE SKIP LOCKED);
        IF cardinality(ended) > 0 THEN
          DELETE FROM maps WHERE text_id = ANY (ARRAY(
            SELECT text_id FROM maps WHERE text_id = ANY (ended) FOR UPDATE SKIP LOCKED));
          GET DIAGNOSTICS gone = ROW_COUNT;
          maps_gone := maps_gone + gone; this_turn := this_turn + gone;

          DELETE FROM event_marks WHERE ctid = ANY (ARRAY(
            SELECT ctid FROM event_marks WHERE text_id = ANY (ended)
             LIMIT piece FOR UPDATE SKIP LOCKED));
          GET DIAGNOSTICS gone = ROW_COUNT;
          marks_gone := marks_gone + gone; this_turn := this_turn + gone;

          DELETE FROM texts t WHERE t.text_id = ANY (ended)
             AND NOT EXISTS (SELECT 1 FROM event_marks m WHERE m.text_id = t.text_id)
             AND NOT EXISTS (SELECT 1 FROM maps p WHERE p.text_id = t.text_id);
          GET DIAGNOSTICS gone = ROW_COUNT;
          texts_gone := texts_gone + gone; this_turn := this_turn + gone;
        END IF;

        DELETE FROM event_marks WHERE ctid = ANY (ARRAY(
          SELECT ctid FROM event_marks WHERE kept_until <= past
           ORDER BY kept_until LIMIT piece FOR UPDATE SKIP LOCKED));
        GET DIAGNOSTICS gone = ROW_COUNT;
        marks_gone := marks_gone + gone; this_turn := this_turn + gone;

        DELETE FROM acts WHERE ctid = ANY (ARRAY(
          SELECT a.ctid
            FROM (VALUES (1007, periods.process_days), (4001, periods.network_days),
                         (3002, periods.logon_days)) AS c (class_uid, days)
            JOIN acts a ON a.class_uid = c.class_uid
             AND a.last_seen <= past - make_interval(hours => 24 * LEAST(c.days, 365))
           LIMIT piece FOR UPDATE OF a SKIP LOCKED));
        GET DIAGNOSTICS gone = ROW_COUNT;
        acts_gone := acts_gone + gone; this_turn := this_turn + gone;

        EXIT WHEN this_turn = 0 OR clock_timestamp() >= stop_at;
      END LOOP;
    END
    $$
  `.execute(db);

  await sql`
    REVOKE EXECUTE ON FUNCTION keep_beginning(), set_kept_until(), delete_expired() FROM PUBLIC
  `.execute(db);
}

export async function down(db: Kysely<unknown>): Promise<void> {
  await sql`DROP TRIGGER IF EXISTS texts_set_kept_until ON texts`.execute(db);
  await sql`DROP TRIGGER IF EXISTS event_marks_set_kept_until ON event_marks`.execute(db);
  for (const table of ["texts", "event_marks", "copies", "acts"]) {
    await sql`DROP TRIGGER IF EXISTS ${sql.raw(`${table}_keep_beginning`)} ON ${sql.raw(table)}`.execute(
      db,
    );
  }
  await sql`DROP FUNCTION IF EXISTS delete_expired(), set_kept_until(), keep_beginning()`.execute(
    db,
  );
}
