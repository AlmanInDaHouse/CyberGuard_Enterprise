import { type Kysely, sql } from "kysely";

/**
 * SPEC-039 §Data contracts §2 — the schema `ai`. Run as `cg_ai_owner`, which owns it. A row that
 * belongs to an org carries its `org_id`. The classes are CGES's numbers: 1007, 4001 and 3002.
 *
 * - `functions`: what the sender says of itself, the function's state, and this version's
 *   evaluation. One row for each function.
 * - `switches`, `prices`, `copy_requests`: a row for each act of a person, which nobody changes.
 * - `cursors`: for each org, the last event read, under which switch, and whether the function was
 *   on when the reader last looked, so that one turned off and on begins at the new moment.
 * - `texts`: one row for each act asked. `in_use`: the one that a new event of its act takes; the
 *   index lets an org have one for each act.
 * - `maps`: what each placeholder of a text stands for.
 * - `event_marks`: one row for each event read, by the agent too, since an agent can send another's
 *   event id. It points to its text, whose end is its own, or says why it has none, with an end.
 * - `acts`: which computers had each act, and when last.
 * - `usage`, `daily_checks`: by day, UTC.
 * - `notices`: what an email says once. `once_key` tells two of a kind apart.
 * - `copies`: the answer to a request, for an hour.
 * - `installation`: one row, which the one-shot writes at each start.
 *
 * A period is written in hours, since a day of a session's time zone can have 23 or 25. No row says
 * that it arrived later than a day from now: its end counts from there, and the one role that
 * writes it could keep it for ever.
 */
export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    CREATE TABLE IF NOT EXISTS functions (
      function       text        PRIMARY KEY CONSTRAINT functions_function CHECK (function = 'triage'),
      address        text,
      model          text,
      data_version   integer,
      list_digest    text,
      question_set   text,
      state          text        NOT NULL
                       CONSTRAINT functions_state
                       CHECK (state IN ('working', 'no_sender', 'vendor_silent', 'key_refused',
                                        'not_found', 'stores_silent', 'versions_differ',
                                        'not_passed')),
      state_since    timestamptz NOT NULL DEFAULT now(),
      last_answer_at timestamptz,
      read_at        timestamptz,                          -- the reader's last round, whatever it found
      evaluation     jsonb,                                -- this version's record, or nothing
      passed         boolean     NOT NULL DEFAULT false
    )
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS switches (
      switch_id    bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      org_id       text        NOT NULL,
      function     text        NOT NULL CONSTRAINT switches_function CHECK (function = 'triage'),
      turned_on    boolean     NOT NULL,
      address      text,
      model        text,
      data_version integer,
      form_version integer,                                -- of the text that the admin read
      time_zone    text,
      user_id      uuid        NOT NULL,
      created_at   timestamptz NOT NULL DEFAULT now(),
      CONSTRAINT switches_on_is_whole CHECK (
        NOT turned_on OR num_nulls(address, model, data_version, form_version, time_zone) = 0)
    )
  `.execute(db);
  await sql`
    CREATE INDEX IF NOT EXISTS switches_last ON switches (org_id, function, switch_id DESC)
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS prices (
      price_id            bigint         GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      org_id              text           NOT NULL,
      function            text           NOT NULL CONSTRAINT prices_function CHECK (function = 'triage'),
      input_per_million   numeric(12, 6) NOT NULL CONSTRAINT prices_input CHECK (input_per_million >= 0),
      output_per_million  numeric(12, 6) NOT NULL CONSTRAINT prices_output CHECK (output_per_million >= 0),
      currency            text           NOT NULL CONSTRAINT prices_currency CHECK (currency IN ('EUR', 'USD')),
      notice_amount       numeric(12, 2) CONSTRAINT prices_notice_amount CHECK (notice_amount > 0),
      user_id             uuid           NOT NULL,
      created_at          timestamptz    NOT NULL DEFAULT now()
    )
  `.execute(db);
  await sql`
    CREATE INDEX IF NOT EXISTS prices_last ON prices (org_id, function, price_id DESC)
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS cursors (
      org_id     text        PRIMARY KEY,
      switch_id  bigint      NOT NULL REFERENCES switches (switch_id),
      active     boolean     NOT NULL,
      arrived_at timestamptz NOT NULL,                     -- to the millisecond, as ClickHouse has it
      event_id   uuid        NOT NULL,
      updated_at timestamptz NOT NULL DEFAULT now()
    )
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS texts (
      text_id          bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      org_id           text        NOT NULL,
      act              bytea       NOT NULL CONSTRAINT texts_act_length CHECK (octet_length(act) = 32),
      class_uid        smallint    NOT NULL CONSTRAINT texts_class CHECK (class_uid IN (1007, 4001, 3002)),
      -- The event the text was made from, the first of its act, whose arrival its end counts from.
      agent_id         uuid        NOT NULL,
      event_id         uuid        NOT NULL,
      event_time       timestamptz NOT NULL,
      arrived_at       timestamptz NOT NULL,
      text             text        NOT NULL CONSTRAINT texts_text_length CHECK (length(text) <= 8192),
      -- Where it went, once sent.
      address          text,
      model            text,
      data_version     integer,
      question_set     text,
      sent_at          timestamptz,
      -- What came back.
      answered_by      text,
      answers          jsonb,
      rating           text        CONSTRAINT texts_rating CHECK (rating IN ('low', 'medium', 'high')),
      probability      double precision
                         CONSTRAINT texts_probability CHECK (probability BETWEEN 0 AND 1),
      leading_question text,
      input_tokens     integer,
      output_tokens    integer,
      tokens_estimated boolean,
      answered_at      timestamptz,
      state            text        NOT NULL DEFAULT 'waiting'
                         CONSTRAINT texts_state CHECK (state IN ('waiting', 'rated', 'not_rated')),
      reason           text        CONSTRAINT texts_reason
                         CHECK (reason IN ('refused_by_sender', 'vendor_refused', 'bad_answer',
                                           'waited_too_long', 'no_room', 'turned_off')),
      ended_at         timestamptz,                        -- when it stopped waiting
      in_use           boolean     NOT NULL DEFAULT true,
      created_at       timestamptz NOT NULL DEFAULT now(),
      kept_until       timestamptz NOT NULL,             -- the database writes it: 0002_retention
      CONSTRAINT texts_rated_is_whole CHECK (
        CASE WHEN state = 'rated'
             THEN num_nulls(rating, probability, leading_question, answered_by, answers, answered_at) = 0
             ELSE num_nonnulls(rating, probability, leading_question) = 0
        END),
      CONSTRAINT texts_not_rated_says_why CHECK ((state = 'not_rated') = (reason IS NOT NULL)),
      CONSTRAINT texts_waiting_has_not_ended CHECK ((state = 'waiting') = (ended_at IS NULL)),
      CONSTRAINT texts_waiting_is_in_use CHECK (state <> 'waiting' OR in_use),
      CONSTRAINT texts_kept_a_year_at_most CHECK (kept_until <= arrived_at + interval '8760 hours'),
      CONSTRAINT texts_arrived_by_now CHECK (arrived_at <= now() + interval '24 hours')
    )
  `.execute(db);
  await sql`
    CREATE UNIQUE INDEX IF NOT EXISTS texts_one_in_use ON texts (org_id, act) WHERE in_use
  `.execute(db);
  // The newest first, and the oldest when there is no room.
  await sql`
    CREATE INDEX IF NOT EXISTS texts_waiting ON texts (arrived_at DESC, text_id DESC)
      WHERE state = 'waiting'
  `.execute(db);
  await sql`CREATE INDEX IF NOT EXISTS texts_kept_until ON texts (kept_until)`.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS maps (
      text_id bigint PRIMARY KEY REFERENCES texts (text_id) ON DELETE CASCADE,
      org_id  text   NOT NULL,
      entries jsonb  NOT NULL                              -- [{ field, placeholder, original }], in order
    )
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS event_marks (
      org_id     text        NOT NULL,
      agent_id   uuid        NOT NULL,
      event_id   uuid        NOT NULL,
      class_uid  smallint    NOT NULL
                   CONSTRAINT event_marks_class CHECK (class_uid IN (1007, 4001, 3002)),
      arrived_at timestamptz NOT NULL,
      text_id    bigint      REFERENCES texts (text_id),
      reason     text        CONSTRAINT event_marks_reason
                   CHECK (reason IN ('cut', 'unavailable', 'too_long', 'not_closed',
                                     'filter_failed', 'refused_by_sender', 'vendor_refused',
                                     'bad_answer', 'waited_too_long', 'no_room', 'turned_off')),
      kept_until timestamptz,                              -- the database writes it: 0002_retention
      PRIMARY KEY (org_id, agent_id, event_id),
      CONSTRAINT event_marks_text_or_reason CHECK (
        (text_id IS NULL) = (reason IS NOT NULL) AND (text_id IS NULL) = (kept_until IS NOT NULL)),
      CONSTRAINT event_marks_kept_30_days_at_most
        CHECK (kept_until <= arrived_at + interval '720 hours'),
      CONSTRAINT event_marks_arrived_by_now CHECK (arrived_at <= now() + interval '24 hours')
    )
  `.execute(db);
  await sql`
    CREATE INDEX IF NOT EXISTS event_marks_text ON event_marks (text_id) WHERE text_id IS NOT NULL
  `.execute(db);
  await sql`
    CREATE INDEX IF NOT EXISTS event_marks_kept_until ON event_marks (kept_until)
      WHERE kept_until IS NOT NULL
  `.execute(db);
  // A computer's events of the last days that were not rated.
  await sql`
    CREATE INDEX IF NOT EXISTS event_marks_no_text
      ON event_marks (org_id, agent_id, arrived_at) WHERE reason IS NOT NULL
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS acts (
      org_id    text        NOT NULL,
      act       bytea       NOT NULL CONSTRAINT acts_act_length CHECK (octet_length(act) = 32),
      agent_id  uuid        NOT NULL,
      class_uid smallint    NOT NULL CONSTRAINT acts_class CHECK (class_uid IN (1007, 4001, 3002)),
      last_seen timestamptz NOT NULL                       -- an arrival, never the event's own time
                  CONSTRAINT acts_seen_by_now CHECK (last_seen <= now() + interval '24 hours'),
      PRIMARY KEY (org_id, act, agent_id)
    )
  `.execute(db);
  await sql`CREATE INDEX IF NOT EXISTS acts_last_seen ON acts (class_uid, last_seen)`.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS usage (
      org_id        text    NOT NULL,
      function      text    NOT NULL CONSTRAINT usage_function CHECK (function = 'triage'),
      day           date    NOT NULL,                      -- UTC
      texts         integer NOT NULL DEFAULT 0,
      input_tokens  bigint  NOT NULL DEFAULT 0,
      output_tokens bigint  NOT NULL DEFAULT 0,
      estimated     integer NOT NULL DEFAULT 0,            -- of the texts, those the vendor did not count
      PRIMARY KEY (org_id, function, day)
    )
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS notices (
      notice_id    bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      kind         text        NOT NULL
                     CONSTRAINT notices_kind
                     CHECK (kind IN ('amount_passed', 'key_refused', 'model_changed', 'key_removed',
                                     'deletion_near')),
      org_id       text,                                   -- none for the whole installation
      function     text        NOT NULL CONSTRAINT notices_function CHECK (function = 'triage'),
      once_key     text        NOT NULL,
      numbers      jsonb       NOT NULL DEFAULT '{}'::jsonb,
      created_at   timestamptz NOT NULL DEFAULT now(),
      send_from    timestamptz NOT NULL DEFAULT now(),
      withdrawn_at timestamptz,
      CONSTRAINT notices_once UNIQUE NULLS NOT DISTINCT (kind, org_id, function, once_key)
    )
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS copy_requests (
      request_id uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id     text        NOT NULL,
      user_id    uuid        NOT NULL,
      agent_id   uuid        NOT NULL,
      event_id   uuid        NOT NULL,
      created_at timestamptz NOT NULL DEFAULT now()
    )
  `.execute(db);
  await sql`
    CREATE INDEX IF NOT EXISTS copy_requests_created ON copy_requests (created_at)
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS copies (
      request_id     uuid        PRIMARY KEY REFERENCES copy_requests (request_id),
      org_id         text        NOT NULL,
      text           text,
      named_text     text,                                 -- the same, with the names back
      -- The event the text was made from.
      agent_id       uuid,
      event_id       uuid,
      computer       text,
      event_time     timestamptz,
      -- Where the text went, the model asked and when: the text can end before the copy does.
      address        text,
      model          text,
      sent_at        timestamptz,
      reason         text        CONSTRAINT copies_reason CHECK (reason IN ('no_text', 'too_many')),
      created_at     timestamptz NOT NULL DEFAULT now(),
      kept_until     timestamptz NOT NULL DEFAULT now() + interval '1 hour',
      CONSTRAINT copies_text_or_reason CHECK (
        CASE WHEN reason IS NULL
             THEN num_nulls(text, named_text, agent_id, event_id, event_time, address, model,
                            sent_at) = 0
             ELSE num_nonnulls(text, named_text, agent_id, event_id, computer, event_time, address,
                               model, sent_at) = 0
        END),
      CONSTRAINT copies_kept_an_hour_at_most CHECK (kept_until <= created_at + interval '1 hour'),
      CONSTRAINT copies_made_by_now CHECK (created_at <= now() + interval '5 minutes')
    )
  `.execute(db);
  await sql`CREATE INDEX IF NOT EXISTS copies_kept_until ON copies (kept_until)`.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS daily_checks (
      function     text        NOT NULL CONSTRAINT daily_checks_function CHECK (function = 'triage'),
      address      text        NOT NULL,
      model        text        NOT NULL,
      day          date        NOT NULL,                   -- UTC
      answered_by  text        NOT NULL,
      ratings      jsonb       NOT NULL,                   -- by the event's name, its rating
      is_reference boolean     NOT NULL,
      changed      integer     NOT NULL DEFAULT 0,         -- against the reference
      created_at   timestamptz NOT NULL DEFAULT now(),
      PRIMARY KEY (function, address, model, day)
    )
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS installation (
      only_row       boolean     PRIMARY KEY DEFAULT true
                       CONSTRAINT installation_only_row CHECK (only_row),
      process_days   integer     NOT NULL CONSTRAINT installation_process CHECK (process_days > 0),
      network_days   integer     NOT NULL CONSTRAINT installation_network CHECK (network_days > 0),
      logon_days     integer     NOT NULL CONSTRAINT installation_logon CHECK (logon_days > 0),
      key_removed_at timestamptz,
      started_at     timestamptz NOT NULL DEFAULT now()
    )
  `.execute(db);
}

export async function down(db: Kysely<unknown>): Promise<void> {
  await sql`
    DROP TABLE IF EXISTS installation, daily_checks, copies, copy_requests, notices, usage, acts,
      event_marks, maps, texts, cursors, prices, switches, functions
  `.execute(db);
}
