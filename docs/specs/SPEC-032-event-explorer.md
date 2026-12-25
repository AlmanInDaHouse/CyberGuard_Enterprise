# SPEC-032: The event explorer — an org-scoped search of the events, and a host's timeline

- **ID:** SPEC-032
- **Title:** The event explorer — an org-scoped search of the events, and a host's timeline
- **Status:** Accepted
- **Depends on:**
  - ADR-0015 Amendment 2026-12-15 (ratified by Manuel on 2026-12-15; on this branch): the api's reader may serve an
    org-scoped, read-only search of `cges_events`, under hard limits, audited, a logon's user
    withheld from a viewer, and `cg_api`'s row policy widened to classes 1007, 4001 and 3002. This
    SPEC sets the values and the forms that amendment leaves to it. Manuel ratified the amendment on 2026-12-15.
  - ADR-0003 (the events in ClickHouse), ADR-0014 (the human authentication model), ADR-0022 (the
    single-node deployment, the api's ClickHouse user by a grant and a row policy), ADR-0018 §9 and
    ADR-0019 §7 (a reader of class-specific columns selects by `class_uid`), ADR-0012 §2 and its
    Amendment 2026-12-06 (a read that must not see duplicates collapses them by event).
  - SPEC-008, SPEC-009, SPEC-010, SPEC-023 and SPEC-026, which this SPEC extends and amends by
    scope as *Effect on other documents* says.
- **Authors:** Manuel (project owner; the decisions of 2026-12-15), Claude Code (proposal and
  implementation)

## Context

1. **No route reads an event that no alert cites.** The drill, the forensic export and the report
   read the events an incident's alerts cite, by their ids (`services/api/src/read/queries.ts:376-400`).
   An analyst cannot see what else ran on a host around an incident, nor find a process, a
   connection or a logon by its attributes.
2. **The store.** `cges_events` is a `ReplacingMergeTree(arrived_at)`, partitioned by
   `(org_id, toYYYYMMDD(time))` and ordered by `(org_id, time, event_id)`
   (`services/ingest/src/db/clickhouse-bootstrap.ts:76-95`), with the network columns of class
   4001 (`:118-124`) and the logon columns of class 3002 (`:133-144`). Only the org and the time
   narrow a read: a filter on the agent, or on any other column, is evaluated over every row of the
   org in the time range. The table has no projection: a projection keeps rows the deduplication
   and the time-to-live drop (Session 113, debt #187's entry in `docs/debts.md`).
3. **The volume.** At the size the release states, 500 endpoints, and Session 110's reading of the
   rate, T is about 585 rows a second (`docs/product/sizing-note.md:47`), a day about 50.5 M rows
   (`:194`); a week at T holds about 354 M rows.
4. **The api's ClickHouse user** in the bundle has `readonly = 2`, `SELECT` on `cges_events` alone,
   and a row policy that admits class 1007 alone (`deploy/docker/clickhouse/initdb/10-users.sh:24-26`;
   SPEC-023 §Operational §4, `docs/specs/SPEC-023-production-deployment.md:208`): "A route that
   returns another class … widens the policy in the SPEC that adds it." The initialisation runs
   once, so a ClickHouse right a release adds is an upgrade step (`docs/operations/upgrade.md:178-182`).
5. **What the logs keep of a request's URL.** The api's Fastify logger, at `API_LOG_LEVEL`
   (`services/api/src/server.ts:27`, `services/api/src/app.ts:53-56`), logs each request's URL,
   its query string included, at `info`; the proxy logs each request's URI
   (`deploy/docker/proxy/Caddyfile:37-39`). A filter in a URL would be written to both.
6. **Manuel's decisions of 2026-12-15**, in chat:
   - on the scope of v1, "B ahora, C en v1.1 (Recomendado)": v1 adds, among other surfaces, an
     event explorer; real response (isolating a host, killing a process, a channel from the server
     to the agent) is v1.1;
   - on people data and evidence, "a1+b1+c1 (Recomendado)": by a1, an admin and an analyst see a
     logon's `user_name`, a viewer sees only its uid, and every explorer query is audited; by b1,
     ADR-0015 is amended to allow an org-scoped read-only search over `cges_events` with row and
     time-range limits; by c1, `class_uid` enters the drill's row and the sealed forensic unit
     (ADR-0016 Amendment 2026-12-15, outside this SPEC).
7. **The dashboard** has no page that reads events but an incident's (`dashboard/app/incidents/[id]/page.tsx:43-47`);
   its navigation is built by role (`dashboard/src/components/app-nav.tsx:14-24`).

## Scope

### In scope

1. **`GET /v1/events`**, the search, and **`GET /v1/events/timeline`**, one agent's events in
   time order (§Data contracts §1 to §3).
2. **The limits** of ADR-0015's Amendment 2026-12-15, item 2: their values (§Data contracts §6),
   ClickHouse's settings on each query, and a ceiling on `cg_api`'s time (§Data contracts §7).
3. **The roles**: every role searches; a logon's user name and domain reach an admin and an
   analyst alone (§Operational §1).
4. **The audit rows** `events.search` and `events.timeline`, written before each query
   (§Data contracts §5).
5. **`cg_api`'s row policy** widened to classes 1007, 4001 and 3002, and its settings profile, in
   the initialisation and by an upgrade step (§Data contracts §7, §Operational §7).
6. **No filter value in a log or a URL** of the api, the proxy or the dashboard (§Operational §5).
7. **The dashboard**: the page `/events`, its handlers, an incident's Timeline tab and the pivots
   between them (§Operational §6).
8. **A measurement** on the sizing harness's volume (explore_ac_013).

### Out of scope

- **Response actions from a row** (isolating a host, killing a process): v1.1, its ADR later
  (Manuel's decision (1) of 2026-12-15).
- **The command line and the process's user**: roadmap §B2 is parked (ADR-0020), the columns are
  empty, and no member of a row names them (ADR-0015 Amendment 2026-12-15, item 3).
- **A query language, free text, saved searches, counts and charts.** The MITRE coverage and KPI
  views are another surface of v1, under their own SPEC.
- **An export of results** (CSV or JSON): a document that leaves the product, later, under the
  forensic export's posture (SPEC-009's third Amendment 2026-10-15).
- **The parent's image as a member of a row**: resolving it costs a look-back per page (debt #187);
  the `parent_image` filter alone resolves it (§Operational §3). Destination: an amendment after
  debt #187's change.
- **An agent's host name in a row**: the agents' inventory is an admin's and an analyst's
  (SPEC-026 §Operational §1). Destination: an amendment that reads it for those roles.
- **Filters not in §Data contracts §1**: a logon's outcome, a protocol, a direction.
- **Other tables and classes**: `heartbeats`, `cges_quarantine`, a class other than 1007, 4001 and
  3002.
- **A copy of the store ordered by agent, or an index for the search**: only if explore_ac_013
  fails (*Open questions*, 2).
- **A search across orgs**; **an automatic refresh or a stream** of results.
- **What the drill shows a viewer of a logon**: ADR-0016's Amendment 2026-12-15 and its SPEC.

## Data contracts

### 1. `GET /v1/events` — the search

| Parameter | Form | Selects | Roles |
|---|---|---|---|
| `from`, `to` | Required. A time as `toISOString()` writes it, from `1970-01-01T00:00:00.000Z` to `2261-12-31T23:59:59.999Z`, within the column's `DateTime64(9)`; `from` before `to`, at most 7 days apart | `from <= time < to` | all |
| `agent_id` | A UUID in canonical text form, either case | the agent's rows | all |
| `class_uid` | `1007`, `4001` or `3002`, repeated for more than one | rows of those classes; absent, of the three | all |
| `image` | 1 to 260 code points | class 1007 rows whose `image_file_name` contains it, compared without regard to case | all |
| `parent_image` | 1 to 260 code points | class 1007 rows whose parent (§Operational §3) has an image that contains it, without regard to case | all |
| `ip` | An IPv4 or IPv6 address, or a CIDR range of either | class 4001 rows whose `src_ip` or `dst_ip` is in it; class 3002 rows whose `src_ip` is | all |
| `port` | An integer from 1 to 65535 | class 4001 rows whose `src_port` or `dst_port` is it | all |
| `process_uid` | 1 to 128 code points | class 1007 and 4001 rows whose `process_uid` is it | all |
| `logon_type_id` | An integer from 0 to 255 | class 3002 rows of that logon type | all |
| `user_uid` | 1 to 256 code points | class 3002 rows whose `user_uid` is it, without regard to case | all |
| `user_name`, `user_domain` | 1 to 256 code points each | class 3002 rows whose `user_name`, or `user_domain`, is it, without regard to case | admin, analyst |
| `limit` | An integer from 1 to 500; absent, 100 | the page's size | all |
| `cursor` | The `next_cursor` of an earlier answer | the rows after it, in the route's order | all |

- **The list is closed.** A parameter not in the table, or one given twice (but `class_uid`, at
  most once per class), is refused. An empty parameter is absent, as on SPEC-009's lists. A text
  value holds no character from U+0000 to U+001F, nor U+007F.
- **A row matches every parameter given.** A parameter that reads a class's columns admits that
  class's rows alone, so `image` with `class_uid=4001` answers no row.
- **Text is literal.** `image` and `parent_image` are substrings, the user's and the domain's names
  and the uids whole values: no wildcard, pattern or escape syntax.
- **An address** is the range of that address alone. A row whose address column is empty, or does
  not read as an address, is in no range, and fails no query.
- **The order** is `(time, event_id)` descending, the newest first.

### 2. `GET /v1/events/timeline` — a host's timeline

`agent_id` (required), `from` and `to`, `limit` and `cursor`, as §1 gives them, and no other
parameter: the agent's rows of the three classes, in `(time, event_id)` ascending, the oldest
first. An agent of another org, or with no event in the range, answers an empty page.

The timeline takes no filter. A parameter of §1 that this list does not name, `user_name` and
`user_domain` among them, answers `400 bad_request` to every role and writes no row. The role
check on the user's name and domain is the search's alone (§Operational §2).

### 3. The answer

`200 { "items": ExplorerEvent[], "next_cursor": string | null }`. `next_cursor` is `null` when no
row of the range follows the page's last; otherwise it is opaque to the client: base64url of
`{ "t": <its event_time>, "id": <its event_id> }`, which the api reads back in that form alone.

`ExplorerEvent` holds the columns' names, as the drill's row does (SPEC-010 §Data contracts §1). A
member that the row's class does not fill is `null`.

| Member | Type | Classes |
|---|---|---|
| `event_id`, `agent_id` | string (UUID) | all |
| `class_uid`, `activity_id` | number | all |
| `event_time` | string, `YYYY-MM-DD HH:MM:SS.nnnnnnnnn` in UTC, as the drill's | all |
| `process_pid` | number | 1007, 4001 |
| `process_uid` | string, `""` when the connection's process had none (SPEC-019) | 1007, 4001 |
| `process_name`, `image_file_name` | string | 1007 |
| `process_parent_pid`, `process_exit_code` | number or `null` | 1007 |
| `src_ip` | string | 4001, 3002 |
| `dst_ip`, `net_protocol`, `net_direction` | string | 4001 |
| `src_port`, `dst_port` | number | 4001 |
| `user_uid`, `status_code`, `status_detail`, `auth_protocol`, `src_hostname` | string | 3002 |
| `user_name`, `user_domain` | string; `null` in a viewer's answer | 3002 |
| `logon_type_id`, `status_id`, `auth_protocol_id` | number | 3002 |
| `elevated_token` | boolean or `null` | 3002 |

### 4. The statuses

| Status | Body `error` | When |
|---|---|---|
| `400` | `range_required` | `from` or `to` absent |
| `400` | `range_too_wide` | `to` more than 7 days after `from` |
| `400` | `page_too_large` | `limit` above 500 |
| `400` | `bad_request` | any other parameter refused by §1 or §2, `from` not before `to`, or a `cursor` that does not decode to its form |
| `401` | `unauthorized` | no session, as on every read |
| `403` | `forbidden` | a viewer's `user_name` or `user_domain` on `GET /v1/events`, with its `access.denied` row |
| `422` | `too_many_rows` | ClickHouse stopped the query at the rows-read limit (§6) |
| `422` | `timeout` | ClickHouse stopped the query at the time limit (§6) |
| `429` | `rate_limited` | the user's searches of the last minute are at the limit (§6) |
| `429` | `busy` | the user's, or the api's, searches in flight are at the limit (§6) |
| `503` | `unavailable` | a store cannot answer: Redis for the session or the counter, Postgres for the audit row, ClickHouse for the query (SPEC-009 Amendment 2026-10-14, item 3) |
| `500` | `internal` | anything else (SPEC-009 Amendment 2026-10-14, item 4) |

- **A `422` answers no row.** ClickHouse reports a limit in its response's error or, once rows
  have been written, as an exception after them (debt #193, `services/api/src/clickhouse-rows.ts`):
  either way the page is not answered.
- **ADR-0015's Amendment 2026-12-15, item 2,** refuses "a request beyond a limit … with `400`,
  which names the limit". This SPEC reads it for the limits a request's own parameters pass, the
  range and the page. The rate and the searches in flight, which no parameter passes, answer `429`,
  as SPEC-008's rate limits do, and name the limit as well.
- **Every answer**, refusals included, carries `Cache-Control: no-store`, as SPEC-026's routes do.

### 5. The audit rows

| Action | Written by | `target_id` | `detail` |
|---|---|---|---|
| `events.search` | `GET /v1/events` | the `agent_id` given, or `NULL` | `from`, `to`, `limit`, each other parameter given, as its schema admitted it (`class_uid` its classes joined by commas), and on a page after the first `after`, the time and the event id the cursor names |
| `events.timeline` | `GET /v1/events/timeline` | the agent | `from`, `to`, `limit`, and `after` as above |

- Each row has SPEC-008's columns: the session's user and org, outcome `ok`, the request's source
  address (SPEC-008's Amendment 2026-10-15 on the source address behind a proxy) and its id as
  `correlation_id`.
- The row is written and committed before the query runs. If it cannot be written, the request
  answers `503` and runs no query (ADR-0015 Amendment 2026-12-15, item 5).
- Each page is a request, and writes its row.
- The row records what was asked, not what was answered: a page holds at most its `limit` rows.
  The query's ClickHouse `query_id` is the request's id, so ClickHouse's `query_log`, which its
  administrator alone reads and keeps seven days, gives the rows each query returned and the error
  that stopped one.
- A request refused before the row (`400`, `401`, `403`, `429`) writes none, but a role's refusal,
  which writes `access.denied` (SPEC-008 Amendment 2026-10-16, item 1).

### 6. The limits

| Limit | Value | Held by |
|---|---|---|
| The range | `from` before `to`, at most 7 days | the api, before any store but the session's |
| The page | 1 to 500 rows, 100 when absent | the api, which reads one row more to set `next_cursor` |
| A query's time | 15 s | ClickHouse's `max_execution_time`, sent with each query |
| A query's rows read | 200 000 000 | ClickHouse's `max_rows_to_read`, sent with each query |
| The overflow modes | `throw` | ClickHouse's `read_overflow_mode` and `timeout_overflow_mode`, sent with each query, so that a limit never cuts a page short |
| Searches per user | 60 a minute, both routes together | the api, on a Valkey counter `rl:search:<user_id>`, under the api's `rl:` prefix |
| Searches in flight | 2 per user, 4 in the api's process | the api; a slot is held until the query has ended in ClickHouse, answered in full or failed. A client that goes does not end it: the api does not abandon the query, which runs to its end or its time limit, and holds the slot until then, so that no slot frees while its query still runs |
| The parent's look-back | 1 day before `from` | as detection's (`services/ingest/src/detect/types.ts:13`); its rows count toward the rows read |

Each value is a constant of the api's code. A change to one is an amendment of this SPEC (ADR-0015
Amendment 2026-12-15, item 2), set by explore_ac_013's measurement; the suite may build the app
with lower values to reach them.

### 7. `cg_api` in ClickHouse

In the bundle:

- **The row policy** on `cyberguard.cges_events` for `cg_api`, named `cg_api_event_classes`,
  admits the rows of classes 1007, 4001 and 3002. It replaces `cg_api_process_activity`, which
  admitted class 1007 alone.
- **A settings profile** `cg_api_limits`, assigned to `cg_api`, sets `max_execution_time` to 300
  with a maximum of 300: a query of the api that sends none runs under 300 s, one that sends less
  runs under its own, and none, neither a request nor a process that holds the api's credential,
  runs longer (ADR-0015 Amendment 2026-12-15, item 2). The drill, the export and the report send
  none.
- **Unchanged:** `readonly = 2`; `SELECT` on `cyberguard.cges_events` alone; no system table, no
  `heartbeats`, no `cges_quarantine`. The dev stack's shared user is unchanged.

### 8. The dashboard's handlers

`POST /api/events/search` and `POST /api/events/timeline`, on the dashboard's origin. The body is a
JSON object of at most 16 KiB whose members are the parameters of the api's route, `class_uid` an
array, and no other. Each handler calls the api's route with those parameters in its query string,
`Cookie: cgsess=<token>` alone and the request's `X-Forwarded-For`, and answers the api's status
and body with `Cache-Control: no-store`. Its own refusals: `403 { error: "forbidden" }` for a
cross-site request, before it reads the body (SPEC-009's second Amendment 2026-10-15, item 2), and
`400 { error: "bad_request" }` for a body it refuses; no answer from the api is
`503 { error: "unavailable" }`.

## Operational

### 1. The roles

Manuel's decision a1 of 2026-12-15. SPEC-026 §Operational §1's matrix gains:

| Capability | admin | analyst | viewer |
|---|---|---|---|
| Search the events and read a host's timeline (`GET /v1/events`, `GET /v1/events/timeline`) | ✅ | ✅ | ✅ |
| A logon's `user_name` and `user_domain` in those answers, and the filters on them | ✅ | ✅ | ❌, the `user_uid` alone |

For a viewer the query reads neither column, and the api answers both as `null`: the name is
withheld by the api, before ClickHouse is asked, and not by the dashboard (ADR-0015 Amendment
2026-12-15, item 4).

### 2. The order of the checks

1. The session: `401`.
2. The role, on `GET /v1/events` alone: a viewer's search that carries `user_name` or
   `user_domain` answers `403`, with its `access.denied` row, whatever its other parameters. On
   `GET /v1/events/timeline` the two are parameters outside its list, refused at step 3 for every
   role (§Data contracts §2).
3. The parameters (§Data contracts §1, §2, §6): `400`, before any store but the session's is read.
4. The rate, then the searches in flight: `429`. Neither runs a query or writes an `events.*` row.
   Each request that reaches this step counts toward the rate, one refused here included; one
   refused at an earlier step does not.
5. The audit row (§Data contracts §5): `503` when it cannot be written, with no query.
6. The query: `200`, `422` or `503`.

### 3. The query

- **One fixed query.** One `SELECT` on `cges_events`, whose text depends only on which parameters
  are present, never on their values. Each value is a typed ClickHouse query parameter; the org is
  the session's; no column, function, expression, order or setting comes from the request
  (ADR-0015 Amendment 2026-12-15, item 3).
- **By class.** It selects `class_uid` among the classes asked, of the three, and reads each class's
  columns for its rows alone (ADR-0018 §9, ADR-0019 §7).
- **Each event once.** A resend's copies collapse to one row, as `FINAL` or `GROUP BY event_id`
  does (ADR-0012 §2 and its Amendment 2026-12-06, which records what each form cost detection).
  Every copy of an event lies in one partition, since the copies share their org and their time.
- **The page.** The rows after the cursor in the route's order, `(time, event_id)` compared as
  ClickHouse orders them, `event_id` as a UUID and not as its text, so that no row is repeated or
  skipped between two pages; `limit` plus one rows are read.
- **The parent.** For `parent_image`, a process row's parent is the one detection resolves: the
  latest Launch of the same agent whose `process_pid` is the row's `process_parent_pid`, at most a
  day before the row and not after it, and none when that Launch's own Terminate is earlier than
  the row (SPEC-016 §Operational §1, as its Amendment 2026-12-06 states it). A row with no parent
  does not match.
- **The settings** of §Data contracts §6, and `query_id`, the request's id.
- **Each page is the store at its read.** A row that arrives later, with a time the pages already
  passed, is not on a later page; a new search sees it.

### 4. Detection keeps its share

The server is one node (ADR-0022): searches and detection's cycles read the same ClickHouse. The
range, the rows read, the time, the rate and the searches in flight bound what searches take, and
explore_ac_013 measures detection's lag under them.

### 5. No filter value in a log or a URL

- **The request line.** The api logs a request of either route with its path, never its query
  string, at any level. The rule holds for these two routes; the api may apply it to every route.
  It is held where the logger writes a request, so that it covers every line that names one:
  Fastify's lines for the request's arrival, its completion and an error among them.
- **An error.** On these routes an error is logged with its type, its code, its stack's frames and
  the request's id, never its message, which can quote a value: a ClickHouse error's message stays
  in ClickHouse's `query_log` under the request's id, and the audit row keeps the parameters that
  reproduce the request. A `422`, a `503` and a `500` are logged so.
- **Every line of the api's process** is held to these two rules: its own loggers', the stores'
  clients' and the console's.
- The dashboard never puts `image`, `parent_image`, `ip`, `port`, `logon_type_id`, `user_uid`,
  `user_name` or `user_domain` in a URL, the page's address, a link or a request the browser
  sends: they travel in the handlers' bodies (§Data contracts §8), and in the api's query string
  on the internal leg alone. The proxy's log then holds none of them.
- **What an address may hold**, and the proxy's log with it: on `/events`, the mode, `agent_id`,
  `class_uid`, `from`, `to` and `process_uid`; on an incident's page, the tab and the Timeline's
  cursor (a time and an event id). None names a person or a network address.
- What keeps them: the audit row (§Data contracts §5); ClickHouse's `query_log`, seven days, for
  its administrator alone (SPEC-023 §Operational §4); ClickHouse's own log, which may write a failed
  query's text at `error`, rotated by size. `docs/operations/data-protection.md` names all three.

### 6. The dashboard

- **The navigation** gains "Events", for every role (`navEntries`,
  `dashboard/src/components/app-nav.tsx:14-24`): directly after *Playbooks* when SPEC-033's
  entries are present, otherwise directly after *Alerts*. SPEC-033 §Operational §4 places its
  *Overview*, *Coverage* and *Playbooks* after *Alerts*, so whichever of the two SPECs' code lands
  first, the entries every role has read *Incidents*, *Alerts*, *Overview*, *Coverage*,
  *Playbooks*, *Events* once both have landed.
- **`/events`**, every role. Two modes: *Search*, newest first, and *Host timeline*, one agent,
  oldest first. The form gives the range (the last 15 minutes, hour, day or week, or two times, in
  UTC), the agent (its id; for an admin or an analyst, also picked from the agents' list), the
  classes, and the filters of §Data contracts §1; the user's name and domain fields are an admin's
  and an analyst's alone. The form posts to the handler of its mode.
- **The results.** Each row shows its time, its agent, its class, its activity and its class's
  members; a viewer's logon rows show the uid. *Older* (search) and *Later* (timeline) fetch the
  next page with `next_cursor`. Each status of §Data contracts §4 has its message: the `422`s ask
  for a narrower range, `rate_limited` for a minute's wait, `busy` for the running search's end.
- **Pivots.** From a row: *This host ±30 minutes*, the timeline of its agent from its time minus
  30 minutes to its time plus 30; and, on a row with a `process_uid`, *This process*, a search of
  that `process_uid` over the page's range.
- **The address** of `/events` may carry the mode, `agent_id`, `class_uid`, `from`, `to` and
  `process_uid`, and no other filter (§5). A pivot sets them, and the page runs that search when it
  opens; otherwise it runs none until the form is posted.
- **No automatic refresh**: each search is one the user asked for, and writes its audit row.
- **An incident's Timeline tab.** The incident page gains two tabs, *Overview*, its content today,
  and *Timeline*, chosen by the address (`?tab=timeline`), so that the timeline is read only when
  its tab is open. Every role. The page's server reads `GET /v1/events/timeline` for the incident's
  `agent_id`, from the earliest of its alerts' `event_time` minus 30 minutes to the latest plus 30
  minutes, the start moved to 7 days before the end when the span is longer, with the session alone
  and the request's `X-Forwarded-For`. The rows whose `event_id` the incident's events (SPEC-010)
  hold are marked. *Later* pages through, the cursor in the address; *Open in Events* opens
  `/events` in *Host timeline* mode with the agent and the window.

### 7. Installation and upgrade

- **A new installation** gets §Data contracts §7 from `deploy/docker/clickhouse/initdb/10-users.sh`.
- **An installed stack** gets it by the first step of `docs/operations/upgrade.md`'s *Steps a
  release adds*: the statements that replace the row policy and create the profile, run as the
  administrator with the ClickHouse container's own client, and a check that prints both, before
  the new api starts. That document goes through the runbooks' pull request, which `deploy-ci`
  reads.
- **A stack upgraded without that step** answers the explorer's process rows alone, with no error,
  and runs the api's queries without the ceiling (*Risks*).

### 8. No new deployment configuration

No environment variable, setting or port is added. The limits are constants (§Data contracts §6);
the counter is under the api's `rl:` prefix, so Valkey's ACL is unchanged (SPEC-023 §Operational
§4). This SPEC changes no path of the capture or of detection and no column of `cges_events`, so
the elevated gate does not apply (CLAUDE.md, compensating control 4).

## Security considerations

- **What it opens.** Every role reads every process and connection event of its org, with their
  addresses and ports; an admin and an analyst read every logon with its user's name and domain, a
  viewer with its uid alone (a1). Before it, a route returned only the process events an alert
  cites.
- **A compromised api** reads every row of the three classes, where its ClickHouse user read class
  1007 alone; it still writes nothing, reads no other class or table, and runs no query past 300 s
  (§Data contracts §7). R11 changes with it (*The threat model's entries*).
- **Injection.** One fixed query, each value a typed parameter, a closed list of filters; a value
  holding SQL or pattern characters matches as text (explore_ac_002).
- **An oracle on a person.** A viewer's filters on the name and the domain are refused, not
  ignored, since a search that matched would name a person by elimination; the refusal is recorded.
  Another org's agent answers an empty page, as an agent with no event does.
- **Who searched for whom.** Every page is recorded before it is read, with its filters, the name
  searched among them: an admin reads it in the audit view (SPEC-026). The row holds a monitored
  host's address and a person's name, which SPEC-008's `detail` excluded until now (*Effect on
  other documents*).
- **No cross-site search.** The routes are `GET` and change nothing but the audit row; a cross-site
  request carries no `cgsess` (`SameSite=Strict`), and the handlers refuse a cross-site request
  first.
- **The leg between the dashboard and the api** now carries search terms and logon data, in plain
  HTTP on the host's internal network (ADR-0022 §3, R13, debt #97).
- **What the product cannot withhold.** An image path under a user's profile, and a logon's source
  host name, can carry a person's name, and every role reads them; a1 withholds the logon's user
  alone.

## Acceptance criteria

The api's criteria are vitest tests of `services/api` (testcontainers), named `explore_ac_NNN` in
files `services/api/test/explore-ac-NNN-<slug>.test.ts`; the dashboard's are its vitest tests, in
`dashboard/test/explore-ac-NNN-<slug>.test.ts(x)`; all run in `ts-ci`. deploy_ac_007 runs in
`deploy-ci`. explore_ac_013 is measured, not run by CI.

- **explore_ac_001 (the roles; blocks CI)** — `explore-ac-001-roles.test.ts`. Both routes answer
  `200` to each of the three roles and `401` without a session. A viewer's request with `user_name`
  or `user_domain` answers `403`, writes one `access.denied` row
  (`{ "reason": "role", "route": "GET /v1/events" }`) and no `events.search` row, and ClickHouse
  runs no query for it. Over a fixture with logons, a viewer's rows of class 3002 carry `user_uid`
  and `null` name and domain, and the query ClickHouse logged for that request (its `query_log`
  row, by the request's id) read neither column; an analyst's and an admin's carry both. On
  `GET /v1/events/timeline`, a viewer's and an analyst's request with `user_name` answers
  `400 bad_request` and writes no row, neither `access.denied` nor `events.timeline`.
- **explore_ac_002 (the filters)** — `explore-ac-002-filters.test.ts`. Over a fixture of the three
  classes and two agents, each parameter of §Data contracts §1 selects exactly the rows it names:
  the range's bounds, a row at `from` included, one at `to` excluded and one a nanosecond before
  `to` included; one and two
  classes; `image` in another case, and with `%`, `_` and a quote matched as text; `ip` as an IPv4
  and an IPv6 address and range, on `src_ip` and `dst_ip` and on a logon's `src_ip`, with rows whose
  address is empty or not an address present and the query not failing; `port` on either end;
  `process_uid` on a process and on its connections; `logon_type_id`; `user_uid`, `user_name` and
  `user_domain` in another case. Two parameters together select their intersection; a parameter of
  one class with another class asked answers no row.
- **explore_ac_003 (the parent)** — `explore-ac-003-parent-image.test.ts`. `parent_image` matches a
  child whose parent launched before `from`, within a day; not one whose parent launched more than
  a day before it; not one whose parent pid was reused by a later Launch of another image before
  it; not one whose parent's Terminate is earlier than it.
- **explore_ac_004 (the parameters)** — `explore-ac-004-parameters.test.ts`. With ClickHouse
  stopped: `from` or `to` absent answers `range_required`, a range of 7 days and 1 ms
  `range_too_wide`, `limit=501` `page_too_large`; an unknown or repeated parameter, a time in
  another form or outside its bounds, `from` equal to `to`, a malformed UUID, address, port or
  logon type, a text of 261 code points or with a control character, and a cursor that does not
  decode, `bad_request`. None writes an `events.*` row. A range of exactly 7 days answers `200` once
  ClickHouse is back.
- **explore_ac_005 (the pages)** — `explore-ac-005-pages.test.ts`. 1203 events, with groups of
  equal `time` across the page boundaries, page as 500, 500 and 203 rows, newest first on the
  search and oldest first on the timeline, no row repeated or missing, the last `next_cursor`
  `null`; an event inserted twice appears once.
- **explore_ac_006 (the org)** — `explore-ac-006-org-scope.test.ts`. Another org's events appear on
  neither route; another org's agent answers an empty page.
- **explore_ac_007 (the limits)** — `explore-ac-007-limits.test.ts`. Each query's `query_log` row
  holds §Data contracts §6's four settings. With the rows-read limit lowered below the fixture's
  rows, a search answers `422 too_many_rows` with no row. A query ClickHouse stops at the time
  limit answers `422 timeout` with no row, whether ClickHouse reports it in its response's error
  or after the first rows, both read through a ClickHouse stand-in.
- **explore_ac_008 (the audit row)** — `explore-ac-008-audit.test.ts`. A search with every filter
  writes one `events.search` row with §Data contracts §5's columns and `detail`, committed before
  the query (a ClickHouse client that reads `audit_log` when the query reaches it finds the row,
  not the two stores' clocks compared); a second page adds `after`; a timeline writes
  `events.timeline` with the agent as target. When the row cannot be written, the request answers
  `503` and ClickHouse runs no query.
- **explore_ac_009 (the load)** — `explore-ac-009-load.test.ts`. A user's 61st search within a
  minute answers `429 rate_limited`. With a ClickHouse client that holds its answers, a user's
  third search in flight answers `429 busy`, and so does the api's fifth across users; neither
  writes an `events.*` row nor queries ClickHouse, and a slot frees when its query ends, not when
  its client disconnects. A request refused with `400` or `403` does not count toward the 60.
- **explore_ac_010 (the bundle's user)** — `explore-ac-010-readonly-user.test.ts`. As a ClickHouse
  user with `readonly = 2`, the row policy and the profile of §Data contracts §7, created by the
  suite: both routes answer `200` with the settings they send; a row of a fourth class is never
  returned; a query that sends `max_execution_time` above 300 is refused by ClickHouse.
- **explore_ac_011 (no value in a log)** — `explore-ac-011-logs.test.ts`. With `API_LOG_LEVEL` at
  `trace`, a search and a timeline whose parameters carry marker values, each answered `200`, then
  `422` and `503` from a ClickHouse stand-in whose errors' messages quote the markers, then `500`
  from a stand-in answer the api cannot read that holds them: no line the api's process writes,
  through its loggers or the console, holds a marker, and the lines of the `422`, `503` and `500`
  carry the error's code and the request's id.
- **explore_ac_012 (a store that cannot answer)** — `explore-ac-012-store-failure.test.ts`. With
  ClickHouse unreachable, both routes answer `503` after their audit row; with Postgres
  unreachable, `503` with no query.
- **explore_ac_013 (measured: the sizing volume).** `services/api/bench/events-sizing.ts` runs the
  api's routes in process over the suite's backends, on a store filled as
  `services/ingest/bench/detect-sizing.ts` places a step's history: N = 500, a day at T with
  Session 110's rate, and logons at 0.01 a second per endpoint, which neither reading of the rate
  saw but the logon filters need. Each query runs 30 times; its p95 is read:
  - a search of the last hour, no filter, a page of 100: at most 1 s;
  - a search of the last day for one agent and an `image`, its first five pages of 100: each at
    most 5 s;
  - an incident's pivot, one agent's 90 minutes, a page of 500: at most 2 s;
  - a search of the last 12 hours by `parent_image`: at most 10 s;
  - the drill, the export and the report of an incident of ten alerts: recorded, against the 300 s
    ceiling;
  - under load: with the second query run back to back at the api's four searches in flight (two
    users, two each) for 15 minutes, while the harness's driver runs at T with f = 0.1 % and its
    canaries, the canary lag's p95 at most 25 s and its median's drift at most 5 s (the sizing
    note's threshold for debt #35), and no detection query fails.

  The development host gives the shape; the release's numbers come from SPEC-023's Linux
  baseline, as the sizing note's do. The results go in the handoff. A threshold that fails lowers
  the limits, by an amendment of this SPEC, before the release, or reopens *Open questions* 2.
- **deploy_ac_007, restated** (`deploy/docker/test/stack.test.mjs`). With one row of each of classes
  1007, 4001, 3002 and a fourth inserted as `cg_ingest`, `cg_api` reads the first three and not the
  fourth; `cg_api`'s `SELECT getSetting('max_execution_time')` answers 300, and a query that sends
  301 is refused; the rest of the criterion stands.
- **explore_ac_014 (the navigation and the form)** — `explore-ac-014-navigation.test.tsx`. Every
  role has the "Events" entry, in §Operational §6's place; the form shows the user's name and
  domain fields to an admin and an analyst, not to a viewer.
- **explore_ac_015 (the handlers)** — `explore-ac-015-handlers.test.ts`. Each handler refuses a
  cross-site request without calling the api, refuses a body over 16 KiB or with an unknown member,
  calls the api with `Cookie: cgsess=<token>` alone and the request's `X-Forwarded-For`, answers the
  api's status and body with `no-store`, and answers `503` when the api does not.
- **explore_ac_016 (no filter in a URL)** — `explore-ac-016-urls.test.tsx`. A search with every
  filter of §Operational §5's list, and its next page: no URL the page sets or requests holds one
  of their values; a pivot's link holds the mode, `agent_id`, `class_uid`, `from`, `to` and
  `process_uid` alone; an incident's Timeline tab's *Later* link holds, beside the incident's path,
  the tab and the cursor alone, which §Operational §5 admits.
- **explore_ac_017 (the incident's Timeline tab)** — `explore-ac-017-incident-timeline.test.tsx`.
  The tab reads the agent's timeline over the alerts' times widened by 30 minutes each side, marks
  the incident's events, and links to `/events` with that agent and window; an incident page
  without the tab reads no timeline; a span over 7 days reads the last 7.
- **explore_ac_018 (the results)** — `explore-ac-018-results.test.tsx`. Rows of each class show
  their members; a viewer's logon row shows the uid and no name; the pivots set §Operational §6's
  windows; *Older* and *Later* send `next_cursor`; each status of §Data contracts §4 shows its
  message.

## Test scenarios

- **SC-EXP-001, around an incident.** An analyst opens an incident's Timeline tab, sees the
  processes, connections and logons of its host 30 minutes either side, the evidence marked, and
  opens one process's connections. Realised by explore_ac_017, explore_ac_018 and explore_ac_002.
- **SC-EXP-002, a hunt.** An analyst searches a week of fleet for processes whose parent is an
  Office application; on a busy fleet the search is refused as too wide, and a day answers. Realised
  by explore_ac_003, explore_ac_007 and explore_ac_013.
- **SC-EXP-003, a viewer.** A viewer searches logons on a host and sees uids and no names; a search
  by name is refused and recorded. Realised by explore_ac_001.
- **SC-EXP-004, who looked.** An admin reads in the audit view that an analyst searched a
  colleague's logons, with the filters. Realised by explore_ac_008.

The api's test ClickHouse gains `CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1`, as the bundle's has
(`deploy/docker/docker-compose.yml:271`), so that explore_ac_010's suite creates its user. Before
the code, each criterion's test is run against the tree without it and seen failing for the missing
behaviour (CLAUDE.md, compensating control 1).

## Risks

| Risk | Mitigation |
|---|---|
| A search starves detection on the single node, against the 30-second promise | §Data contracts §6's limits and the profile's ceiling; explore_ac_013 measures the lag under load |
| A week at T holds about 354 M rows, more than the rows-read limit | The search answers `422 too_many_rows` and the page asks for a narrower range; explore_ac_013 sets the limit |
| A `parent_image` search reads its range and, for the parents, the same range and the day before it; the look-back reads the org's whole day, as detection's does (debt #187), so at T one over more than about a day and a half may reach the rows-read limit | The `422` asks for a narrower range, and a day answers (SC-EXP-002); explore_ac_013 measures 12 hours; a threshold that fails lowers the limits or reopens *Open questions* 2, with debt #187 |
| A stack upgraded without the step answers no connection or logon, silently, and runs without the ceiling | The step's check; the release's notes name the step |
| Search terms, a person's name among them, kept in `audit_log` without a period | SPEC-026's Open question 1, the retention of `audit_log` |
| Search terms in ClickHouse's `query_log` for seven days and in its own log | Its administrator alone reads them; `docs/operations/data-protection.md` names them |
| An image path or a source host name names a person, for every role | Named in the data-protection document; a1 draws the line at the logon's user |
| The drill, the export and the report read without a time bound, and may need more than 300 s on a year of store | *Open questions*, 3 |
| A late row, older than the pages read, is missed by the next page | Each page is the store at its read (§Operational §3); a new search sees it |

## Open questions

1. **Ceilings beyond the time on `cg_api`'s profile** (rows read, memory). A compromised api can
   lift the rows-read limit it sends, within the 300 s. Reopen: explore_ac_013 shows a query within
   the ceiling that starves detection.
2. **A copy of the store ordered by agent, or an index for the search.** The order holds the org
   and the time alone (Context, 2). Changing the store is ADR-0003's and Manuel's. Reopen:
   explore_ac_013 fails on SPEC-023's Linux baseline.
3. **The drill's read has no time bound** (`services/api/src/read/queries.ts:386-395`), so its time
   grows with the store; the profile's 300 s bounds it. Reopen: a drill, an export or a report near
   the ceiling, or SPEC-010's amendment for ADR-0016's Amendment 2026-12-15.
4. **The rows a page returned, kept** past ClickHouse's seven days: a second audit row after the
   answer. Reopen: a buyer's requirement.

## Decision record

Manuel's decisions of 2026-12-15 are Context item 6's: the explorer in v1 ("B ahora, C en v1.1
(Recomendado)"), and its roles, its audit and ADR-0015's amendment ("a1+b1+c1 (Recomendado)").
Within them, Claude Code proposes, each with what it discards:

1. **`GET` routes, without a CSRF token**, as the read API and the forensic routes are. Against a
   `POST` search on the api, which would keep the filters out of its URL at the cost of a CSRF
   token on a read: the api's log rule keeps them out of its log (§Operational §5), and its URL
   travels the internal leg alone.
2. **The audit row before the query, with `limit` and not the rows returned** (ADR-0015 Amendment
   2026-12-15, item 5). Against a row after the read: a query would run unrecorded. Against two
   rows: twice the rows; `query_log` holds the count by the query's id.
3. **The filters verbatim in the row, a name and an address included.** Against a hash: a name's
   hash yields to a dictionary, and the admin who reads the audit needs the name searched.
4. **A viewer's name and domain not read at all, and their filters refused.** Against masking after
   the read, and against ignoring the filters, an oracle by elimination.
5. **The timeline at `/v1/events/timeline`.** Against `/v1/agents/:id/timeline`: the agents'
   routes are an admin's and an analyst's, and a viewer reads the timeline.
6. **The range in the api, the rows read and the time in ClickHouse.** Against a count before the
   query, a second read and a race; against the range alone, whose cost follows the fleet's rate.
7. **Keyset pages in ClickHouse's own order of `(time, event_id)`.** Against offsets, whose cost
   grows with the depth and whose rows shift.
8. **`limit` above 500 refused**, as ADR-0015's amendment asks, where SPEC-009's lists clamp it.
9. **`429` for the rate and the searches in flight** (§Data contracts §4). Against `400`: no
   parameter of the request is wrong.
10. **The row policy and the profile by the initialisation and an upgrade step.** Against a second
    ClickHouse user, a new credential (the ADR's alternatives); against `ingest-migrate` altering
    them, which would put the api's rights in ingest's code.
11. **Personal filters out of every URL**, in the handlers' bodies. Against filters in the page's
    address: the proxy logs it and the browser keeps it.
12. **`process_uid` and `user_uid` added to the filters.** The first ties a process to its
    connections; the second lets a viewer follow an account without its name.
13. **A name or a uid matched whole; a path as a substring.** Against substrings of names, which
    sweep the people of an org a letter at a time.
14. **The parent as detection resolves it.** Against the parent pid alone, which names another
    process once the pid is reused.
15. **The pivot from the alerts' times, ±30 minutes.** Against the incident's `window_start`, which
    depends on grouping's constant.
16. **No automatic refresh.** Each refresh would be an audited query no one asked for.

## Effect on other documents

Each is an amendment by scope of this SPEC, recorded here; the code that implements it lands it.

- **SPEC-008**, its first Amendment 2026-10-16: item 4 on `detail`, the `events.*` rows also hold
  the filters, a monitored host's address or range and a person's name and domain among them;
  `detail` still never holds the requester's address, a password, a code or a token. Item 1's
  last sentence, the request log's URL at `info`, which the Amendment 2026-10-19's item 3 repeats:
  for the explorer's two routes the request log records the path, without the query string
  (§Operational §5).
- **SPEC-009**, §Operational §2: "in the MVP all three roles read" holds for the explorer;
  NFR-009-004: the explorer's routes write one audit row each, as the forensic routes do, and no
  CSRF token is asked; NFR-009-001's clamp of `limit` does not apply to them (Decision record 8).
  Its Amendment 2026-10-14, items 3 and 4, which log a `503`'s cause and a `500`'s type, code,
  message and stack: on the explorer's routes no error's message is logged (§Operational §5).
  The body's `error` gains `range_required`, `range_too_wide`, `page_too_large`, `too_many_rows`,
  `timeout` and `busy`.
- **SPEC-023**, §Operational §4's `cg_api` bullet: the row policy admits classes 1007, 4001 and
  3002, and the profile of §Data contracts §7 applies; deploy_ac_007 reads as restated above; its
  Decision record 4 stays as the record of what was decided then.
- **SPEC-026**, §Operational §1: the matrix gains §Operational §1's rows; §Operational §9: the
  navigation gains "Events", in §Operational §6's place, and the explorer's reads forward
  `X-Forwarded-For`, as the reads that record an address do. Its §Data contracts §4's rule that
  `detail` "holds strings, and never an address, a password, a code, a token or a reason's text"
  is its own rows': the `events.*` rows' `detail` is §Data contracts §5's, numbers, addresses and
  names among it.
- **The dashboard's tests**: dash_ac_010's navigation test
  (`dashboard/test/dash-ac-010-navigation.test.tsx`), whose lists of each role's entries are exact,
  asserts the new entry in §Operational §6's place; the incident page's tests read its *Overview*
  tab, the page's default.
- **`services/ingest/test/bench-measure.test.ts`**, its assertion on `cg_api`'s policy, and the
  comment of `services/ingest/bench/measure/lab-export.sh` that says `cg_api` reads process rows
  alone: with the policy's change.
- **The runbooks**, by the runbooks' pull request: `docs/operations/upgrade.md` (§Operational §7)
  and `docs/operations/data-protection.md` (`cg_api`'s row, the search terms in `audit_log` and in
  ClickHouse's logs).

## The threat model's entries

The threat model's Amendment 2026-12-15 (ratified by Manuel on 2026-12-15) states
this SPEC's effect; its lines on §8 and R11 land with the commit that widens the row policy:

- **§3**: a user reads, within their role, the telemetry the explorer reaches, bounded by the limits
  and recorded before each search; a logon's name and domain withheld from a viewer by the api; the
  one fixed query; the searches that could starve detection, bounded by the limits this SPEC's
  measurement sets and by the ceiling on `cg_api`.
- **§8 and R11**: `cg_api` reads rows of classes 1007, 4001 and 3002, and the api shows them by
  role; the search rows keep the values searched for, in Postgres without a period (R19), and
  ClickHouse's `query_log` keeps them seven days.
- **R13**: the leg between the dashboard and the api also carries the search terms and the logons.
- **The accepted threats**: a user who copies, page by page, every row their role reaches; what a
  compromised api adds through the widened row policy; a person's name inside an image path or a
  workstation's name.

## Amendment 2026-12-25 (SPEC-021): the api's user reads a view

§Data contracts §7 reads as SPEC-021's Amendment 2026-12-25 and ADR-0015's have it. `cg_api` has
`SELECT` on the view `cyberguard_api.cges_events` alone, and not on `cyberguard.cges_events`. The row
policy `cg_api_event_classes` is on the table, for `cg_api_view`, the view's user. The profile
`cg_api_limits`, `readonly = 2` and the rest of §7 stand. The explorer's query does not change, and its
limits reach the table through the view. The
profile's 300 seconds bound every query the api's code sends, but this version of ClickHouse does not
refuse a query that resets the setting (`max_execution_time = DEFAULT`), so a compromised api could run
one without a bound (debt #210). deploy_ac_007 and explore_ac_010 read with the view in the
place of the table. Status stays `Accepted`.

## References

- [ADR-0015](../adr/0015-readonly-clickhouse-reader-in-api.md) — the reader; its Amendment
  2026-12-15.
- [ADR-0016](../adr/0016-forensic-evidence-hash-chain.md) — its Amendment 2026-12-15 (c1).
- [ADR-0012](../adr/0012-normalize-before-correlate-pipeline.md), [ADR-0018](../adr/0018-cges-network-activity-v0-1.md),
  [ADR-0019](../adr/0019-cges-authentication-v0-1.md), [ADR-0020](../adr/0020-process-command-line-and-user.md),
  [ADR-0022](../adr/0022-single-node-production-deployment.md).
- [SPEC-008](SPEC-008-auth-core.md), [SPEC-009](SPEC-009-read-slice.md),
  [SPEC-010](SPEC-010-forensic-event-drill.md), [SPEC-016](SPEC-016-detection-rule-set-v1.md),
  [SPEC-023](SPEC-023-production-deployment.md), [SPEC-026](SPEC-026-dashboard-users-agents-triage-audit.md).
- [The sizing note](../product/sizing-note.md); [the threat model](../security/threat-model.md),
  R11, R13 and §8.
- ClickHouse 24.8: settings `max_execution_time`, `max_rows_to_read`, the overflow modes, settings
  profiles and their constraints, row policies, `query_log`.
