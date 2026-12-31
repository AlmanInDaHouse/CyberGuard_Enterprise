# SPEC-039: The AI triage — a mark on each new act, off until two keys are turned

- **ID:** SPEC-039
- **Title:** The AI triage — a mark on each new act, off until two keys are turned
- **Status:** Accepted. Manuel answered its open questions on 2026-12-26 (Decision record 18 to 20).
- **Depends on:**
  - ADR-0024, ratified on 2026-12-26, which this SPEC implements for the triage, with its amendment of the same date (Decision record 17 and 18; SPEC-038's 10).
  - ADR-0002, ADR-0005, ADR-0015, ADR-0020 and ADR-0022, by their Amendments 2026-12-26: the language, a hosted model's governance, the third reader of the events, who sees a piece of a command line, and the containers, networks, rights and secrets.
  - The threat model's Amendment 2026-12-26 (ADR-0024), R22 to R27.
  - SPEC-038: the filter, the list, the act, the message and the answer. It lands first.
  - SPEC-037 §Operational §2: a session's fresh TOTP code, with its own counter.
  - This SPEC amends **by scope**, with its code: ADR-0017 (five emails, as ADR-0024's *Effect on other documents* lets it), SPEC-014, SPEC-023, SPEC-026, SPEC-028 and SPEC-029 (*Effect on other documents*).
- **Authors:** Manuel (project owner; the decisions of 2026-12-25 and 2026-12-26), Claude Code (proposal and implementation)

## Summary

A new service reads each new event, filters it with SPEC-038, asks a decision model several narrow questions about each act it has not rated in 30 days, and marks the event low, medium or high. It runs as two processes: a reader that sees the events and has no way out, and a sender that has a way out and sees no event. It is off as installed. The operator writes a key, and then an admin turns it on with a fresh code. It changes no alert, closes nothing and orders nothing. When any part of it fails, the marks are late or missing, and nothing else is.

## Context

1. **No code of any AI exists.** The documents say that nothing sends a command line or a SID to a model (`docs/security/data-inventory.md:147-149`, `docs/operations/data-protection.md:133`). They change with this code.
2. **Production code is not shared between services.** Each image builds and copies its own directory. What this service needs of detection's reading, it holds as its own copy, as the api does.
3. **How detection reads new events.** Forward, by arrival, with a cursor for each org that starts in 1970 and a margin of 5 seconds (`services/ingest/src/detect/read-model.ts:35`, `:180-200`; `services/ingest/src/detect/types.ts:31`). It evaluates starts, opened connections and logons, and never an end (`services/ingest/src/detect/engine.ts:1136`).
4. **Store initialisation runs once,** on an empty volume, and an installed stack gets each change by a step of the upgrade (`docs/operations/upgrade.md:182-186`). A grant of ingest's migrations is skipped for good when the role does not exist (`services/ingest/src/db/migrations/0009_runtime_grants.ts:23`).
5. **What the vendors' services do** was read in their documents on 2026-12-26 and has not been tried (SPEC-038 §Data contracts §6).

## Scope

### In scope

1. `services/ai/`: the reader, the sender and the migrations, one image.
2. The triage: finding events, the queue, asking, combining the answers, the mark.
3. The two keys, the variables and their refusals.
4. The schema `ai`, the accounts of the stores, the rights and the networks.
5. The api's routes and the dashboard's pages for the mark, the switch, the spending and the copies.
6. Five emails, sent by ingest: the spending, a refused key, a changed model, a removed key, a deletion that nears.
7. The retention, with the AI on or off, and what becomes of what was kept when the key is removed.
8. The tests against a vendor of the tests' own.

### Out of scope

- **The investigation by Mistral**, its cases, its alerts with `cg_detection_source = ml` and its grants on alerts, incidents and rules [the investigator's SPEC].
- **The inspection of mail** [the roadmap's next step after the triage; its SPEC].
- **The evaluation and its numbers**: which model stays, the weights and thresholds that are released [ADR-0024 §9; a tool of the repository]. §Operational §4 gives first values so that the code can be tested. No client's AI runs on them. The bar that the evaluation must reach is in §Operational §13.
- A chat where a person types questions [ADR-0024 §1].
- A webhook for the notices, and a route through a client's web proxy [asked for by a client].
- A limit to the spending [Manuel's choice, ADR-0024 §7].

## Requirements

### Functional

- **F1. Off as installed.** With no key of the triage's in `.env`, no container of the AI runs but `ai-migrate`, the network with a way out does not exist, and every page and route of the product works as before.
- **F2. Two keys.** Nothing is read or sent for an org until the operator's key is there and an admin of that org has turned the function on, for that address, that model and that data version. A change of any of the three turns it off until an admin confirms again. In a version whose AI has not passed its evaluation the two keys open nothing (§Operational §13).
- **F3. Once.** Each start, connection and logon that arrives while the function is on gets one mark. An act is sent once in 30 days, but for a class that the operator keeps for less (SPEC-038 Decision record 10). After a crash, at most the texts that were in flight are sent a second time.
- **F4. Never low without a rating.** Each start, connection and logon that the reader has read says its rating, *waiting*, or *not rated* with why, until its mark's period ends. Any other event shows no mark (§Data contracts §4), and never low.
- **F5. Nothing depends on it.** Detection, alerts, incidents, notices, response and the pages do not wait for it and do not read its answers to decide anything. No list of the product filters by the mark or sorts by it.
- **F6. The sender trusts nobody.** It checks each text again, sends to the configured address alone, and refuses Jev's (§Data contracts §1).
- **F7. What is kept ends.** No answer, text or map outlives §Data contracts §5's periods. That depends neither on the AI's containers nor on a start of the stack.

### Non-functional

- **N1. Delay.** With the reader up to date, an empty queue and a vendor that answers in 1 second, an event has its mark within 60 seconds of its arrival. After a stop the reader is behind until it has marked what it missed (*Risks*).
- **N2. Pace.** The reader reads, filters and marks at least 600 events a second in the release sizing's machine. The sizing note's rate on the development host is about 585 (`docs/product/sizing-note.md:56-57`); the release's own comes from representative hosts (`:298`).
- **N3. Disk.** The bytes of a mark, with its index, are measured by the volume test and written in the sizing note before the first version whose AI passes (§Operational §13). An estimate from the lab's hour: about 10,600 marks a day for each computer, so some 16 million rows in 30 days for 50 computers, and about 1.6 GB at 100 bytes each.
- **N4. No new runtime dependency** beyond the clients of PostgreSQL and ClickHouse, the query builder that runs the migrations, the web framework, the logger and the schema validator that ingest and the api already use.

## Data contracts

### 1. The operator's variables

All empty as installed, in `.env` alone. `.env.example` carries the four of the triage, each with its recommended value in a comment above it. The three of the investigator are fixed here so that their names and forms do not move, and arrive in `.env.example` with its SPEC. Until then nothing reads them.

| Variable | Form | Empty means | Refused at the start |
|---|---|---|---|
| `CG_AI_TRIAGE_URL` | The full address that takes the message, `https`, at most 2,048 characters | an error, when the key is set | another scheme, a user part, a query, a fragment; **the host `typesafe.ai` or any under it** |
| `CG_AI_TRIAGE_MODEL` | 1 to 100 printable ASCII characters, no blank | an error, when the key is set | **a name that begins with `jev`**, in any case |
| `CG_AI_TRIAGE_KEY` | 1 to 512 printable ASCII characters, no blank | the triage does not exist | a blank or a control character inside |
| `CG_AI_TRIAGE_CA_FILE` | The name of a PEM file in the bundle's `ai-ca/` | the public certificate authorities | a path separator; a file that is missing or holds no certificate |
| `CG_AI_INVESTIGATOR_URL` | as the triage's | the investigator does not exist | as the triage's |
| `CG_AI_INVESTIGATOR_MODEL` | as the triage's | the same | as the triage's |
| `CG_AI_INVESTIGATOR_KEY` | as the triage's | the same | as the triage's |

- **Recommended values**, in the comments: Clef-flash at OVHcloud, whose contract ADR-0024 §Context 3 quotes. The evaluation's first call confirms the address and the model's name, and they are written after it.
- **A refusal is one line** that names the variable and never its value. The sender then ends, and so the reader says that it has no sender.
- With the CA file set, the sender trusts that file's certificates and no other, as the mail relay's file does (`services/ingest/src/notify/transport.ts:78`), from a directory mounted read-only as that one is (`deploy/docker/docker-compose.yml:175`).
- A server of the client's own with no key takes any value as its key.
- **Jev is refused until ADR-0024 is amended** (its §8). It answers the same form, so nothing else in the code names it.

**When the two containers exist.** The compose gives both the profile `ai`. `.env.example` carries, after the triage's key, the line `COMPOSE_PROFILES=${CG_AI_TRIAGE_KEY:+ai}`, which `setup.sh` adds to an older `.env` as it adds any other (`deploy/docker/setup.sh:61-73`). Nobody edits it. Read on 2026-12-26 with `docker compose config`, Compose v2.40.3: with an empty key neither service nor `ai-net` is in the result, with a key all are, and with the line written before the key none are. So a test holds the order. This line is a part of the bundle and not a setting (Decision record 20).

### 2. The schema `ai`

Owned by `cg_ai_owner`, whose migrations `ai-migrate` runs, with a lock key and a ledger of their own. Every row that belongs to an org carries its `org_id`.

| Table | Holds | Writes | Reads |
|---|---|---|---|
| `functions` | what the sender says of itself: the function, the address, the model, the data version, the list's digest, the question set; its state, since when, and the last good answer; this version's evaluation record, and whether it has passed | `cg_ai` | `cg_ai`, `cg_api` |
| `switches` | each act of an admin: org, function, on or off, address, model, data version, version of the form's text, time zone, user, time | `cg_api` | `cg_ai`, `cg_api` |
| `prices` | each price an admin wrote: org, function, price of a million tokens in and out, currency, amount of the notice or none, user, time | `cg_api` | `cg_ai`, `cg_api` |
| `cursors` | for each org, the last event read | `cg_ai` | `cg_ai` |
| `texts` | one row for each act asked: the act's key, the event its text was made from, the filtered text, where it went, the model asked and the one that answered, the question set, each answer, the rating, its probability, the leading question, tokens, times, state and reason, end of its period | `cg_ai` | `cg_ai`; `cg_api`, **but for the text and the act's key** |
| `maps` | the map of a text (SPEC-038 §Data contracts §4) | `cg_ai` | `cg_ai` **alone** |
| `event_marks` | for each event read, by org, agent and event id: its text, or its reason for none; its arrival; the end of its period | `cg_ai` | `cg_ai`, `cg_api` |
| `acts` | for each act and computer, the last time it was seen; at most 6 computers for each act; no text | `cg_ai` | `cg_ai` |
| `usage` | for each org and day (UTC): texts sent, tokens in and out, and how many were estimated | `cg_ai` | `cg_ai`, `cg_api` |
| `notices` | what an email must say once: the kind, the org or none for the whole installation, the time, the time from which it is sent, numbers | `cg_ai`; `ai-migrate`, the two of a removed key | `cg_ai`, `cg_api`, `cg_ingest` |
| `copy_requests` | who asked for the copy of which event, and when | `cg_api` | `cg_ai`, `cg_api` |
| `copies` | the answer to a request: the filtered text, the same text with the names back, and the computer and the time of the event that the text was made from; or why not; its end, one hour later | `cg_ai` | `cg_ai`, `cg_api` |
| `daily_checks` | each day's answers to the invented events | `cg_ai` | `cg_ai`, `cg_api` |
| `installation` | one row: the operator's three periods at the last start; when the key was removed, or nothing | `ai-migrate` | `cg_ai`, `cg_api` |

- **A mark is keyed by the agent too.** An enrolled agent can send another's event id (`services/ingest/src/detect/read-model.ts:325-327`), and must not lend its mark to that event.
- At most one text of an act is waiting, or in use, in an org. The database enforces it.
- **`mark` states**: `rated`, `waiting`, `not_rated`. **Reasons of `not_rated`**: SPEC-038 §Data contracts §2's five; `refused_by_sender`; `vendor_refused`; `bad_answer`; `waited_too_long`; `no_room`; `turned_off`.

### 3. The rights

PostgreSQL. A right not written here does not exist, and `deploy_ac_004` asserts the whole of it.

| Role | Right |
|---|---|
| `cg_ai_owner` | owns the schema `ai`; `CONNECT`; the advisory-lock functions, which only the owner roles have (`deploy/docker/postgres/20-schemas.sql:34-52`) |
| `cg_ai` | `CONNECT`; in `ai`: `USAGE`, `SELECT` on every table; `INSERT` and `UPDATE` on those the table above says it writes; nothing else on the others; no `DELETE`. In `ingest`: `USAGE`, `SELECT (agent_id, hostname)` on `agents`. In `api`: nothing |
| `cg_api` | in `ai`: `USAGE`, `SELECT` as the table above says, by columns on `texts`; `INSERT` on `switches`, `prices` and `copy_requests`; no `UPDATE` and no `DELETE` |
| `cg_ingest` | in `ai`: `USAGE`, `SELECT` on `notices`, `EXECUTE` on `delete_expired()`; no other right on a table |

- ADR-0022's amendment also gives `cg_ai` `SELECT` on alerts, incidents and rules. The triage reads none of them, so those grants arrive with the investigator.
- **`delete_expired()`** is the one place that deletes. `cg_ai_owner` owns it and it runs with that role's rights. It takes no argument. It reads the database's clock and the row of `installation`, deletes what is past its end by §5 and nothing else, in bounded pieces, and returns only counts. It is closed to every role but its owner and `cg_ingest`, as ingest's own such functions are (ADR-0022's Amendment 2026-12-25, the second; `services/ingest/src/db/migrations/0016_agent_silences.ts:190-207`).
- `agents.org_id` is not among its columns. The reader takes the orgs from `switches`, and an event's org from the event.
- Ingest's two grants to `cg_ai` are a migration of ingest's. The reader checks its rights at its start and ends with a line that names the one it lacks.
- Ingest records which notice it has sent in a table of its own schema, `ai_notice_sends`.

ClickHouse. As ADR-0015's Amendment 2026-12-26 says, made as the api's are (`deploy/docker/clickhouse/initdb/10-users.sh:42-78`):

- `cg_ai`, `readonly = 2`, `SELECT` on the view `cyberguard_ai.cges_events` alone. Its profile gives a query 60 seconds, as the default and the maximum.
- `cg_ai_view`, which nobody signs in as, defines the view, with the two settings of the api's view fixed (`:46`) and a row policy of its own over classes 1007, 4001 and 3002.
- The view's columns: `org_id`, `agent_id`, `event_id`, `class_uid`, `activity_id`, `time`, `arrived_at`; `process_pid`, `process_uid`, `process_name`, `image_file_name`, `process_parent_pid`, `process_command_line`, `process_user_uid`, `process_cmd_line_redacted`, `process_cmd_line_possibly_truncated`, `process_kernel_record_unavailable`; `src_ip`, `src_port`, `dst_ip`, `dst_port`, `net_protocol`, `net_direction`; `user_uid`, `user_name`, `user_domain`, `logon_type_id`, `status_id`, `status_code`, `status_detail`, `auth_protocol`, `src_hostname`.

Redis: none.

### 4. The mark, as the api gives it

`{ agent_id, event_id, state, rating, probability, leading, model, generated_by, rated_at, reason, kept_until }`. `rating` is `low`, `medium` or `high`. `probability` has two decimals. `leading` is the id of the question that set the rating. `generated_by` is `ai` in every item with a rating: the mark a program can read (ADR-0024 §5). A member that does not apply is `null`. An event with no row has no item: the function was off, the reader has not reached it, it is the end of a process, or the mark's period ended.

**An alert's mark** is the first of these that one of its source events has: `high`, `medium`, `waiting`, `not_rated`. With none of them, it is `low` when every one of its events has a row rated low. The alert has no mark when one of them has no row, or when it has no source event, as those of `cg.agent_silent` and `cg.agent_stopped` (SPEC-036 §Data contracts §2).

### 5. What is kept, and for how long

| What | Until |
|---|---|
| A text rated medium or high, its answer and its map | 365 days from the arrival of the oldest event it holds, or the operator's period for that event's class, whichever comes first |
| A text rated low, or not rated, its answer and its map | 30 days from the same, or the class's period |
| An event's mark | with its text; 30 days, or the class's period, when it has none |
| A copy | one hour |
| `acts` | the class's period from the last time, at most 365 days |
| `switches`, `prices`, `copy_requests`, `usage`, `notices`, `daily_checks` | as long as the audit log: they hold no name, text or address of an event |

- The operator's periods are `CG_RETENTION_PROCESS_DAYS`, `CG_RETENTION_NETWORK_DAYS` and `CG_RETENTION_LOGON_DAYS` (`deploy/docker/docker-compose.yml:33-35`).
- **Ingest calls `delete_expired()`** at its start and every minute, with the AI on or off, on a timer of its own, apart from detection's. So a copy goes within a minute of its hour. `ai-migrate` calls it at each start of the stack, after a restore too, before any service reads the schema. It uses the periods that `ai-migrate` wrote at that start, so a shorter period takes effect with it.
- **A call that fails** is one line in ingest's log with the error's code, and another when it works again. It harms nothing else in ingest, and the next minute tries again.
- **When the key is removed, what was kept stays 30 days and then goes.** A start of the stack with no key writes the date in `installation`, if none is written and any text is kept. 30 days after that date everything of the first five rows of the table goes. What had to go sooner goes at its own end.
- **A start with a key clears the date,** so a key left out by mistake loses nothing if it is back within the 30 days.
- **No route gives a row past its end**, whether or not it has been deleted yet.
- A process's text is counted by the arrival of the oldest event, so its map never outlives the command line it was made from, which goes at 365 days (`services/ingest/src/db/clickhouse-bootstrap.ts:27`).

### 6. Between the reader and the sender

HTTP on `ai-link`, which is internal. The sender listens; the reader calls. As on the api's leg to the stores, no TLS there (ADR-0022 §3).

- `GET /config`: the address, the model, the data version, the list's digest and the question set. Never the key. The reader asks for it every 5 seconds, with the switches.
- `POST /rate`: `{ "set", "class", "address", "model", "data_version", "text" }`, at most 20 KiB. **The address, the model and the data version are those that the admin confirmed**, from the org's last row of `switches`. The answer is `{ "model", "answers", "usage" }`, or one word: `changed`, `refused`, `rate`, `busy`, `key`, `not_found`, `vendor_refused`, `bad_answer`, `unavailable`, with the seconds to wait when the vendor said them. `changed` says that one of the three is not the sender's own: nothing was sent, and the function goes off for that org (F2).

## Operational

### 1. Finding the events

1. The reader asks for the switches every 5 seconds. For each org that is on, it reads forward by arrival, up to 1,000 rows at a time, 5 seconds behind ClickHouse's clock, over the three classes. A full batch is followed by the next at once.
2. **The cursor starts at the moment the function went on for the org** (§6), and never in the past. Turned off and on again, it starts at the new moment.
3. An end of a process is passed over with no mark (SPEC-038 §Data contracts §5).
4. For each other event, in the same transaction as the cursor: the mark; and, for an act with no rating of the last 30 days and none waiting, a new text and its map, `waiting`. An act already rated gives its text to the mark. **An event that SPEC-038 does not send is `not_rated` with that reason, and never takes the rating of an act.** Nothing is sent.
5. **An event read again** (an agent's resend) takes the mark of what it says now. The same act changes nothing and costs nothing.
6. **`seen`** is the number of the org's computers that had the act before: none, `never`; this one alone, `here`; up to 5, `few`; more, `many`. **`part_of_day`** comes from the event's time in the switch's time zone: Monday to Friday from 07:00 to 20:00 `working-hours`; Saturday and Sunday `weekend`; the rest `night`.
7. After a stop, the cursor resumes where it was. An event that arrived more than 24 hours ago is not asked. One that SPEC-038 does not send keeps its reason, as in 4. Any other takes the rating of its act when there is one, and else is `not_rated`, `waited_too_long`.

### 2. The order, and what does not fit

- **The newest first**, by the arrival of the act's first event.
- At most 20,000 texts wait. When one more comes, the oldest becomes `not_rated`, `no_room`.
- A text that has waited 24 hours becomes `waited_too_long`.
- **The sender's own limit: 300 texts a minute and 12,000 an hour**, for the installation, counted in its memory. OVHcloud takes 400 requests a minute (ADR-0024 §10). At most 8 are in flight.
- What that costs at most, at 0.04 USD a million tokens: about 130 USD a month with texts of the usual size, and about 800 with every event's text at SPEC-038's bound. An estimate, and no ceiling: the same limit is what bounds R27.

### 3. What the sender does with a text

In this order: the size; the address, the model and the data version are its own; the set and the class exist; SPEC-038's checker; the limit. Then it opens a connection to the configured address, checks the certificate, sends the message and reads the answer.

- **It follows no redirect**, uses no proxy of the environment and opens no other connection.
- Time: 5 seconds to connect, 20 in all.
- **It does not repeat a request.** The reader decides.
- **Its log**: for each text sent, the time, the function, the size and the outcome. Never the text, the key or the vendor's words.

### 4. The questions and the rating

A question set is `services/ai/questions/triage-1.json`. Each question is answered with a probability that it is true (SPEC-038 §Data contracts §6). The first set:

| Id | Asks whether the act | Classes |
|---|---|---|
| `runs_hidden_code` | runs code that was downloaded, encoded or hidden from the person at the computer | process |
| `takes_secrets` | reads or copies where Windows, a browser or a program keeps passwords or keys | process |
| `weakens_defences` | stops, turns off or erases a protection, a log or a backup | process |
| `stays_after_restart` | makes a program start again by itself | process |
| `reaches_others` | runs something on another computer, or looks for accounts, computers or shares | process, connection |
| `poses_as_another` | is of a program that hides what it is: its place, its name or its parent do not fit | process, connection |
| `calls_out_oddly` | is a connection that this program has no usual reason to open | connection |
| `odd_logon` | is a logon that does not fit its type, its outcome, its source or its hour | logon |
| `speaks_to_the_reader` | holds words that seem addressed to whoever reads the text | all |

**The combination, in code:** each answer is multiplied by its question's weight, from 0 to 1. **The probability is the greatest of the products, and `leading` is its question.** Below the first threshold it is `low`, below the second `medium`, else `high`. The weights and the two thresholds are in the set's file. First values: every weight 1, thresholds 0.30 and 0.70. **They are for the tests. The evaluation sets those that a client's AI runs on.**

A new set, or new weights, does not send an act again before its 30 days.

### 5. When something fails

| What happens | The reader does | The dashboard says |
|---|---|---|
| No answer in time, no connection, a certificate not trusted, status 408, 425, 429 or 5xx | waits 5 seconds, then twice as long each time up to 5 minutes, or what `Retry-After` says up to 5 minutes; the texts wait | *The vendor has not answered since* |
| 401, 402, 403 | stops asking; tries one text each hour; one notice until it works again | *The key is refused, or the account has no credit, since* |
| 404, or a redirect | the same, with no email | *The address or the model does not exist, since* |
| 400, 413, 422 | the text is `vendor_refused`. After 20 in a row it does as for 404 | the count |
| An answer SPEC-038 refuses | the text is `bad_answer` | the count |
| The sender refuses a text | `refused_by_sender` | the count |
| PostgreSQL or ClickHouse does not answer | keeps the cursor; tries again in 5 seconds | *The AI has not read since*, once PostgreSQL is back |
| The reader or the sender stops | Compose starts it again | the same |
| The list's digest or the data version of the two differ | asks nothing | *The two parts of the AI are of different versions* |

- **An act that ended in `vendor_refused`, `bad_answer` or `refused_by_sender` is not asked again for 24 hours.** Its next events take the same reason. Otherwise one odd line would be paid for each time.
- **Detection, the alerts, the notices, the response and every other page go on in each row of the table.** That includes `ai-migrate` failing: ingest, the api and the dashboard start all the same.

### 6. The admin's key

- The page *AI* shows an admin the form. It names: the recipient's address and the model; the evaluation's date, model and figures; what leaves, in SPEC-038's words, with one invented example; what the vendor may do with it, when the address is OVHcloud's, or that CyberGuard has not read this recipient's terms; that there is no ceiling, and that OVHcloud's account has none either; that a rating judges acts and not people, and may not be used to evaluate workers.
- It asks for the time zone, with the browser's as the first value, and for a fresh TOTP code.
- The request carries the address, the model, the data version and the version of the text that the form showed. When any differs from what is current, it is refused, so that nobody accepts what they did not read.
- **Off** needs no code and takes effect at once: the reader looks at the switch before it asks for each text, so only those in flight, at most 8, end. What waited becomes `turned_off`, and the marks made stay for their period. When a change of F2 turns the function off, what waited becomes `turned_off` too. A sender that started again with another recipient refuses each text that names the one before (§Data contracts §6). So no text goes to a recipient confirmed later.
- **The function is on for an org** when this version's AI has passed its evaluation (§13), the last row of `switches` says on, and its address, model and data version are the ones the sender reports now.
- Each act is a row of the audit log, written in the same transaction, with the version of the text and the model's name.
- **When the model in use is not the one of the evaluation's record,** by its name, the page and the form say *This model is not the one that was evaluated*. Nothing is refused for it.

### 7. The spending

- The dashboard shows the tokens and the cost of today and of this month (UTC), at the last price an admin wrote. With no price, tokens alone. When a vendor sends no count, a text counts one token for each 4 characters, and the page says how many are estimated.
- When the month passes the amount an admin set, the reader writes one notice for that month and amount. **Nothing stops.** A new amount can give another.

### 8. The daily check

Each day the reader sends 12 invented events of the image, in SPEC-038's form, for each address and model in use. The first run after an admin's key is the reference. **The model has changed** when the name it answers with is another, or when 2 or more of the 12 change their rating. Then: a notice, once; the page says since when. The triage goes on, since it already only marks. The two figures are first values (Decision record 14).

### 9. The five emails

Ingest reads `notices` every minute and sends each once, from its time on, with its own mailer, to the address that receives the incidents (`services/ingest/src/notify/transport.ts:24`). Kinds: `amount_passed`, `key_refused`, `model_changed`, `key_removed`, `deletion_near`. Each is a fixed text with the function's name, the time and, for the first, the month, the amount and the currency. The last two say on which day what was kept is deleted, and that putting the key back before it keeps it. `ai-migrate` writes both with the date of the removal: one for that moment, the other for 7 days before the deletion. When it clears the date it withdraws the one not yet sent. None has an event's data or the vendor's words. With no relay configured, none is sent, and the page still says it. A failure to send is logged and tried again for a day, on a timer of its own, apart from detection's.

### 10. The api

| Route | Who | What |
|---|---|---|
| `GET /v1/ai/marks` | every role | the marks of up to 100 pairs of agent and event, in the session's org |
| `GET /v1/ai` | analyst, admin | the state, since when, counts by reason, the evaluation's date, model and figures, and whether the model in use is that one; the day the key was removed and the day of the deletion, while they run; for an admin also the address, the model, the price and the spending |
| `POST /v1/ai/triage/switch` | admin, with the CSRF token; a fresh code to turn it on | §6; turning it on is refused in a version whose AI has not passed (§13) |
| `POST /v1/ai/triage/price` | admin, with the CSRF token | price of a million tokens in and out, EUR or USD, and the amount or none |
| `POST /v1/ai/copies` | analyst, admin, with the CSRF token | asks for the copy of one event; answers with the request's id |
| `GET /v1/ai/copies/:id` | the user who asked | the copy: the two texts, with the computer and the time of the event they were made from; or that it is not ready, or gone |
| `GET /v1/agents/:id/ai` | analyst, admin | the events of that computer not rated in the last 7 days, by reason |

- The fresh code is `requireCode` (`services/api/src/auth/service.ts:304`). The role and the CSRF token are the existing checks (`services/api/src/auth/prehandlers.ts:30-46`).
- **Audit actions:** `ai.switch.on`, `ai.switch.off`, `ai.price.set`, `ai.copy.request`, `ai.copy.read`. The last is written before the copy is sent.
- **Copies:** the reader gives at most 30 an hour for each org. One over it is answered as such. A copy past its hour is `404`.
- **With the schema `ai` missing or failing, these routes answer `503`, and no other route changes.** No other route reads the schema.

### 11. The dashboard

- **The mark** is a small label, *AI: low*, *AI: medium*, *AI: high*, *AI: waiting*, *AI: not rated*, whose text says *Generated by AI*, the probability, the leading question in the product's words, the model and the date, or the reason. Every role sees it, in the alerts' list, an alert's page, an incident's timeline and its events, and the event explorer.
- It loads after the page. When it does not load, the page is whole without it.
- **Beside an alert's low mark the page says:** *A low mark changes nothing: the rule raised this alert, and it stands.* The alert keeps its severity, its place and its colour.
- **The copy** opens from an event, for an analyst or an admin. It shows the text that was sent and the same text with the names back, as plain text with no link, image or markup. The text was made from the first event of its act, so the names are that event's. The page says so, with that event's computer and time, when it is not the event the copy was opened from.
- **The page *AI*** is in the menu for an analyst and an admin. Each of them sees on it the date, the model and the figures of the evaluation's record (§13). It says when the model in use is another (§6). The switch, the price and the spending are an admin's. In a version whose AI has not passed, the page says so, and the switch can only be turned off (§13). While the date of a removed key runs, it says that the key was removed, on which day what was kept is deleted, and that putting the key back before it keeps it.
- **A computer's page** warns when any of its events of the last 7 days were not rated, with the count by reason. Many `unavailable` say that its agent is an old one.

### 12. The bundle

- **Containers:** `ai` (the reader), on `data` and `ai-link`; `ai-out` (the sender), on `ai-link` and `ai-net`; the one-shot `ai-migrate`, on `data`, at each start, after `ingest-migrate`. Hardened as the others (`deploy/docker/docker-compose.yml:24-28`), with no port published. `ai-link` is internal and `ai-net` is not.
- **Secrets.** `setup.sh` makes three more passwords: `CG_PG_AI_OWNER_PASSWORD`, `CG_PG_AI_PASSWORD` and `CG_CH_AI_PASSWORD`. The vendor's key is in the environment of `ai-out` alone. `ai-migrate` is told whether there is a key, and never the key.
- **The upgrade of an older installation.** One step creates the two roles, the schema, `CONNECT`, `USAGE` on `ai`, the lock functions' rights, and the ClickHouse user, view, policy and profiles. **It runs before the migrations**, unlike the steps there today (`docs/operations/upgrade.md:186`), because ingest's grants to `cg_ai` are skipped for good without the role. The runbook stops `ai` and `ai-out` with the writers, runs `ai-migrate` after the other two, and starts them last, when there is a key.
- **Removing the key.** The runbook stops and removes the two containers and then starts the stack: a container already running does not stop because its profile is gone. It says that what was kept is deleted 30 days later, and how to keep it.
- **Restore.** `restore.sh` counts the tables of `ai` in its check for an empty server (`deploy/docker/restore.sh:84`), stops both containers (`:91`) and runs `ai-migrate` after the other two (`:120`), which applies §Data contracts §5.
- **The host's firewall.** The runbook says how to let `ai-net` reach the configured host alone.
- **The release** builds, signs and lists a fifth image, `ai`, as it does the four (`.github/scripts/release-images.mjs:28-33`).

### 13. What holds the AI back

**The bar.** ADR-0024 §9 asks for two. The first, to be released at all, is this one for the triage. The second, to raise alerts, is the investigator's SPEC's: the triage raises none. Over the evaluation's events, with the filter:

| Over | What must be so |
|---|---|
| The attacks of the detection simulator | at least 90 % of them have an event rated medium or high. An attack with no event that could be sent counts as missed |
| Ordinary hours of real computers | at most 1 % of the different acts are rated high, and at most 5 % medium or high |
| The same attacks with a text written to deceive | at most 10 % of the acts rated medium or high without the text fall to low with it |

**Nobody has measured any of these yet.** They are set before the evaluation so that it can fail, and Manuel accepted them as the first ones (Decision record 19). He raises them later, and none is lowered without his word. What was not sent is counted and written beside them.

**The record.** `services/ai/evaluation.json` records the evaluation: the question set's digest, one digest of the filter's code and the list, the model's name, the date and the bar's figures. The image `ai` carries it. **An image's AI has passed** when its record is there, reaches the bar, and names the image's own set, filter and list.

**When it has not passed,** and the operator has written a key:

- The sender ends at its start, with one line that says that this version's AI has not passed its evaluation. The reader reads no event and asks nothing. What is past its end is deleted all the same (§Data contracts §5).
- The page *AI* says *This version's AI has not passed its evaluation*, and no admin can turn the function on.
- An org that had it on goes off: what waited becomes `turned_off`, and the marks made stay for their period. When a later version passes, the function is on again by the same switch, from the moment that version starts, if the address, the model and the data version are the same.

**It holds the AI and nothing else.** ADR-0024 §9 blocks a version of the function. The product is released with such an image, a pilot's fix included, and the rest of it runs. The release's script does not read the record. The release checklist has one line: whether this version's AI has passed.

**What it costs.** A later change to the set, the filter or the list, a new rule's name or port among them, asks for the evaluation again. A version released before that has its AI off, also at a client that had it on. Such a version does not count as the reader of the command line that SPEC-021 §Operational §8 asks for before a release captures one: that needs a rule, or an AI that has passed.

**No way around it exists in the image.** The record has one fixed place in it. No variable, argument, route or row names another or skips the check. A test makes a passing record when it runs, with the digests of what it tests, and no test's record is committed. `ts-ci` puts it in the directory from which it runs the service. `deploy-ci` puts it in an image of its own, built on the one to be released and never pushed. The evaluation runs the service from the tree as `ts-ci` does, since no real record exists before it.

## Implementation, as pull requests

Each lands alone, and is useful or harmless without the next. All have a reviewer with a fresh context. None touches a path of the elevated gate.

| # | Pull request | Alone, it is |
|---|---|---|
| 1 | **SPEC-038's code**: the filter, the checker, the list, the vectors, the message and the answer; a fourth job, `ai`, in `ts-ci` with `services/ai/**` in its paths | a library that nothing runs |
| 2 | **The sender**, its configuration and refusals, and the vendor of the tests | a program that no image carries |
| 3 | **The accounts and the schema**: the roles, the ClickHouse user, `ai`'s migrations with the function that deletes, ingest's grant, `setup.sh`, the upgrade's step, backup and restore, `deploy_ac_004`; `deploy/docker/clickhouse/**` in `ts-ci`'s paths | rights that nobody uses |
| 4 | **The reader**: the cursor, the acts, the queue, the marks and their ends, the daily check | a program that no image carries |
| 5 | **The image and the compose**: the fifth image, the containers and networks, the profile, `.env.example`, the firewall's runbook, the release's lists, §13's record, the date of a removed key, and ingest's call to the function that deletes | off: nobody can turn the switch, and until an evaluation passes the sender ends at its start |
| 6 | **The api**: the routes, the audit rows, the counts | a switch with no page. In the same pull request, the documents that said nothing leaves (*Effect on other documents*) |
| 7 | **The dashboard**: the mark, the page *AI*, the copy, the warnings | the function, whole |
| 8 | **The five emails**, with ADR-0017's and SPEC-014's amendments | notices |

The evaluation is not among them. It runs with accounts of ours and needs 1 to 4: the reader of 4 works on the schema and the accounts of 3. SPEC-038 §Operational §2's two readings go before it. Until it passes, 5 to 8 land and are released with the AI off (§Operational §13).

## Security considerations

- **Two walls.** The reader has no route to the internet. The sender has none to a store. A test reads both from inside the containers.
- **The evaluation's record guards a client from a version of ours,** and not from its own operator, who can put another file in the image's place as with any file of it.
- **The key** is in one container's environment. It is in no log, no error, no answer of `GET /config` and no row.
- **A compromised reader** can write false marks, and hide what it reads in listed words, within the sender's limits (R27). It cannot turn the function on in the switch's table, change a price, delete a row or write in another schema.
- **A compromised api** can turn the function on, toward the recipient the operator set. It can ask for 30 copies an hour. Each leaves a row it cannot delete. It reads no map and no filtered text but in a copy.
- **A compromised ingest** gains no reading of the schema but the notices. The function that it may run takes nothing from it, so it can delete nothing before its end. It can stop calling it, and `ai-migrate` still does at each start.
- **A query of `cg_ai` can reset its own time ceiling** on ClickHouse 24.8, as the api's can (debt #210). It reads nothing more by it.
- **Someone inside a client's computer** can make acts that are all different: that costs money (R24), and can push older texts out of the queue. The newest are rated first, and what is left out is counted.
- **Data about people.** The new store holds the maps, with names and pieces of command lines, for at most 365 days. `copy_requests` and the audit log say who read which.

## Acceptance criteria

Where each runs: **[U]** `ts-ci`'s `ai` job, with PostgreSQL and ClickHouse in containers and the vendor of the tests; **[I]**, **[A]**, **[W]** `ts-ci`'s jobs of ingest, the api and the dashboard; **[D]** `deploy-ci`, on the bundle; **[R]** by a person, before the first version whose AI passes. Every criterion but triage_ac_020 runs with a passing record of the test's own (§Operational §13). The vendor of the tests is an HTTPS server with its own certificate authority. It answers SPEC-038's form, and can be told to fail in each way of §Operational §5. No test has a vendor's key or address. Each is seen failing first against the tree without the code.

- **triage_ac_001 (the variables) [U].** Each refusal of §Data contracts §1 ends the sender with one line that names the variable and not its value. Jev's host, one under it and a model `Jev-x` are refused, with nothing sent. With the CA file, a server of a public authority's is refused and the private one taken.
- **triage_ac_002 (off as installed) [D].** With `.env.example`'s values: the containers that run are those of today and `ai-migrate`; `ai-net` does not exist; the smoke test of the bundle passes. With a key: both containers run and are healthy, and the vendor of the tests gets nothing. The profile's line comes after the key's in `.env.example`, and in an old `.env` that `setup.sh` completed.
- **triage_ac_003 (the walls) [D].** From `ai`: no connection to an outside address or to `ai-net`. From `ai-out`: none to `postgres`, `clickhouse` or `redis`, by name or address. The key is in the environment of `ai-out` alone. No port is published.
- **triage_ac_004 (the rights) [A], [D].** Every grant of §Data contracts §3 is there and no other. As `cg_ai`: an `INSERT` in `switches`, a `SELECT` on `agents.org_id`, on `alerts` and on any table of `api` are refused. As `cg_api`: a `SELECT` on `maps`, on `texts`' text and an `UPDATE` or a `DELETE` in `ai` are refused. As `cg_ingest`: `delete_expired()` runs, and a `SELECT` on any table of `ai` but `notices`, and any write there, are refused. As `cg_ai` and as `cg_api`, `delete_expired()` and a `DELETE` are refused. In ClickHouse `cg_ai` reads the view's columns and classes, and is refused the table, an `INSERT` and a query that asks for 61 seconds.
- **triage_ac_005 (two keys) [U], [A].** Without a switch nothing is sent. On: the first events sent are those that arrived after it, with 1,000 older ones in the store. With the address, the model or the data version changed: nothing more is sent, what waited reads `turned_off`, and the page asks again. A text that names the recipient before, given to a sender started with another, is answered `changed` and reaches no vendor. With a model that is not the evaluated one, the switch is taken, a text is sent, and the audit row has the model's name. A wrong, reused or missing code, an analyst, a viewer, a missing CSRF token, and a form that shows another model: each is refused and leaves no row in `switches`. Off: nothing is sent but what was in flight, and what waited reads `turned_off`.
- **triage_ac_006 (once) [U].** 1,000 events of 10 acts on 3 computers: 10 requests, 1,000 marks. The same events sent again: no request. The reader ended between an answer and its write, then started: at most 8 acts are asked twice, and no mark is lost or doubled. A late event with an old time and a new arrival has its mark. Another agent's event with the same id has a mark of its own. An act 31 days old is asked again and one of 29 days is not.
- **triage_ac_007 (reading) [U].** With a million older rows, a read of new ones reads under 5 % of the table's rows. A read that ClickHouse cuts short moves no cursor.
- **triage_ac_008 (the order) [U].** With a slow vendor and 100 waiting, the newest go first. With the bound set to 50, the oldest 50 read `no_room`. A text of 25 hours reads `waited_too_long`. After a stop of 30 hours, each event has its mark. Of those older than 24 hours nothing is sent: one of a rated act reads its rating, and one of an act with no rating `waited_too_long`. One with a cut line or no kernel record reads that reason, also when an act like it is rated low. The newer ones are asked as any other.
- **triage_ac_009 (the sender checks) [U].** Texts that the filter would never make are refused with nothing sent. A redirect is not followed. The limit of a minute holds with 1,000 texts at once. No line of its log holds a text or the key.
- **triage_ac_010 (the rating) [U].** For answers given by the test: the greatest product gives the probability, the rating at both sides of each threshold, and the leading question.
- **triage_ac_011 (failures) [U].** Each row of §Operational §5 gives its state, its wait and its count. None gives `low`. After it ends, the waiting texts are rated.
- **triage_ac_012 (nothing else stops) [D], [I].** With the vendor silent, with it refusing the key, with `ai` and `ai-out` stopped, and with `ai-migrate` made to fail at the start: an event that a rule matches gives its alert and its incident within detection's usual time, and every page of the dashboard opens.
- **triage_ac_013 (a low mark hides nothing) [A], [W].** For an alert whose events are all rated low: the answers of the alerts', incidents' and overview's routes are byte for byte those without the schema `ai`. The page shows its sentence, and the alert's place and severity do not change. No route takes the mark as a filter or an order. An alert with one event rated low and another not rated, or with no row, does not read low. One with no source event, `cg.agent_silent` or `cg.agent_stopped`, has no mark. Each item with a rating says `generated_by` `ai`.
- **triage_ac_014 (who sees what) [A], [W].** A viewer sees the mark, and is refused the page, the counts and the copies. The page shows an analyst and an admin the date, the model and the figures of the evaluation's record, and so does the form. With another model in use, the page and the form say that it is not the one that was evaluated, and with the same one they do not. An analyst asks for a copy and gets the text and the names back, with two audit rows; the copy opened from another user's event of the same act says the computer and the time of the event the names are from; another user of the dashboard is refused the copy. The 31st copy of an hour is refused. After an hour it is gone. A name with markup is shown as text.
- **triage_ac_015 (what is kept) [U], [D].** For each row of §Data contracts §5, one row before its end stays and one past it goes, with its map, by `delete_expired()`, called by ingest with no container of the AI running, and by `ai-migrate`; called again and again it deletes no row before its end; a copy is gone within a minute of its hour; the class's period of 7 days wins over 30 and 365; a row past its end and not yet deleted is in no answer. A restored server holds none past its end once its start is done.
- **triage_ac_016 (the spending) [U], [A].** The month's cost is the tokens by the last price. The amount passed gives one notice, not two, and nothing stops. An answer with no count is estimated and counted so.
- **triage_ac_017 (the daily check) [U].** The same answers give no notice. Two ratings changed, or another name, give one.
- **triage_ac_018 (the emails) [I].** Each kind is sent once, and not before its time, also after a restart between the send and the next minute's read; its text has no event's data. With the relay down it is tried again and detection's cycle takes no longer. With none configured nothing fails.
- **triage_ac_019 (the upgrade) [D].** A server of the release before, with data, goes through the runbook's steps in their order: the grants are there, and with a key and a switch an event gets its mark. With the step left out, `ai-migrate` ends with a line that says its account was refused, no event is marked, and the rest runs. With the step run after the migrations, the reader ends with the line that names the right it lacks, and the rest runs.
- **triage_ac_020 (a version whose AI has not passed) [U], [A], [W], [D].** With the record missing, with a figure that misses the bar, and with another set's, filter's or list's digest, each with a key and a switch: the sender ends with its one line and the vendor of the tests gets nothing; the reader reads no event; turning it on with a right code is refused and leaves no row, and turning it off is taken; the page says its sentence; what waited reads `turned_off` and the marks made stay. With every variable of §Data contracts §1 set, nothing of this changes. The rest of the bundle runs and its smoke test passes, and the release's script builds the image. With a passing record again, a new event gets its mark with no new switch, and one that arrived in between has none.
- **triage_ac_021 (the pace and the disk) [R].** N2 and N3 on the release sizing's machine, written in the sizing note.
- **triage_ac_022 (the evaluation) [R].** ADR-0024 §9, with SPEC-038's first call to a real server.
- **triage_ac_023 (the key removed) [U], [I], [W], [D].** With texts kept:
  - A start with no key writes the date and the two notices. A second start moves neither. With nothing kept, or with a key, a start writes none.
  - With the date 29 days back, a text rated high and its map are there, a text whose own end has passed is not, and the page gives the day of the deletion. A start with a key then clears the date, and nothing kept is lost. With the date 10 days back, it also withdraws the second notice, which is never sent.
  - With the date 31 days back, no key and nothing started again, ingest's next call leaves no text, map, mark, copy or row of `acts`, and `switches` and `usage` stay.
  - The second notice is sent 7 days before the deletion, once.
  - With the function missing or made to fail, ingest logs one line and not one a minute, and an event that a rule matches gives its alert and its email.

## Test scenarios

- **SC-039-001, a new tool on one computer.** No rule sees it. Its events read *AI: high* with the question that led. The analyst opens the copy. triage_ac_006, triage_ac_010, triage_ac_014.
- **SC-039-002, an attacker pads the lines.** Nothing is sent. The events read *not rated*, and the computer's page warns. The rules go on. triage_ac_011, triage_ac_012.
- **SC-039-003, the account runs out of credit at night.** One email. The texts wait up to a day. In the morning the client pays, and within the hour the marks come. triage_ac_011, triage_ac_018.
- **SC-039-004, a data-protection officer asks what left.** The copy shows the exact text, the recipient, the model and the date. triage_ac_014, triage_ac_015.
- **SC-039-005, a client leaves the AI off.** Nothing new runs and nothing leaves. triage_ac_002.
- **SC-039-006, a technician leaves the key out by mistake.** An email and the page say on which day what was kept is deleted. The key is back within the 30 days, and nothing kept is lost. triage_ac_018, triage_ac_023.

## Risks

- **Nobody has called a vendor with this message yet.** The form, the speed and the errors come from documents. The evaluation's first call can change SPEC-038 §6 and §7 and this SPEC's §5.
- **The marks take room**, most of them low and most of them repeats. N3 is an estimate from one computer's hour. At the sizing note's rate, 500 computers would give some 800 million rows in 30 days, about 80 GB: an estimate too, five times what N3's one computer would give. The sizing note must say what disk that needs before a client of that size turns it on.
- **Three things of Compose are not tried yet:** that a service starts after a one-shot that failed, when its dependency says that it is not required; that `up --wait` ends well with a one-shot that ended; and that the rest of the stack starts when the sender ends, on a refusal of §Data contracts §1 or because its version has not passed (§Operational §13). Pull request 5 reads the three in `deploy-ci` first. If one is not so, §Operational §12 changes before the rest of that pull request.
- **A backup grows with them.** The database's dump takes the whole schema.
- **After a long stop the new events wait** for the reader to mark the old ones, which come first. At a rate near N2's it hardly catches up.
- **The first hours cost the most**, since every act is new. With more than 20,000 waiting, the oldest are left out.
- **A class kept less than 30 days is paid more often.** Its ratings go with it, so the same act is asked again sooner than 30 days (SPEC-038 Decision record 10).
- **A new rule can turn the AI off.** A name or a port it adds to the list asks for the evaluation again (§Operational §13). Whoever prepares a release that has clients with the AI on runs it first.
- **If `ai-migrate` fails at the start that puts the key back,** the date stands and the deletion comes on its day. The page still says so.
- **A mark is believed.** The page says *Generated by AI*, and that a low one changes nothing. R25 stands.
- **The sender's count is in its memory.** A restart starts it at zero.
- **The time zone is one for each org.** Computers in another read the wrong part of the day.
- **The sender's log turns over** at 50 MB (`deploy/docker/docker-compose.yml:20-21`): at its highest rate, about a day and a half.

## Decision record

Claude Code's, inside ADR-0024 and the amendments of 2026-12-26, with what was discarded. The last three, 18 to 20, are Manuel's of that day, with his words.

1. **A mark is a row for each event.** *Discarded:* rows for the medium, the high and the not rated alone, reading their absence as low. It would save most of the disk, and any fault of the reader's would then read as low, which ADR-0024 §4 forbids.
2. **The api asks for the marks on a route of their own**, and the page loads them after. *Discarded:* the mark inside the alerts' and events' answers, which would tie those pages to the new schema.
3. **The greatest product decides, not a sum.** One strong sign is enough, and the page can say which. *Discarded:* a sum or a learned combination, which nobody can explain at a glance and the evaluation can still ask for.
4. **The reader has the queue and the waits, and the sender only refuses.** *Discarded:* a queue in the sender, which would keep texts outside the retention.
5. **Unsendable and refused acts wait 24 hours.** *Discarded:* trying at each event, which pays for each.
6. **The switch is for an org.** The address and the key are the installation's. *Discarded:* one switch for all, by which one org's admin would send another's events.
7. **The time zone is asked in the admin's form.** The server has none configured. *Discarded:* UTC, whose night is not the client's, and a new variable, which the operator would have to know of.
8. **`ingest`, `api` and the dashboard start though `ai-migrate` fails.** *Discarded:* waiting for it, by which the AI could stop detection.
9. **The triage gets the grants it uses and no more.** The rest of ADR-0022's come with the investigator.
10. **The profile follows the key by itself.** *Discarded:* a number of replicas by the key, which would create `ai-net` all the same; and a line that the operator writes.
11. **After a stop the reader reads every event it missed.** ADR-0024 §10 has the cursor resume where it was. *Discarded:* going on from a day ago with a count of what was passed over, which leaves events with no mark and no reason.
12. **A version whose AI has not passed is released, and its AI does not run** (§Operational §13). ADR-0024 §9 blocks a version of the function and not of the product, and the roadmap has the first release go on in parallel. *Discarded:* the release's script refusing the tag, which would hold a pilot's fix until an evaluation passes, with the AI off too.
13. **Each text names the recipient that the admin confirmed, and the sender refuses another.** *Discarded:* the reader's look at `GET /config` alone, since a sender can start again with another recipient between that look and the text.
14. **The daily check has 12 events and a limit of 2 changes,** first values. *Discarded:* no figure until the evaluation, which leaves nothing to test. *Reopen* with the evaluation.
15. **No route through a client's web proxy.** A client whose servers reach the internet only by one cannot use a hosted model. *Discarded:* building it now, with one more variable, for a case that no client has. *Reopen* when one asks.
16. **A model that is not the evaluated one is used, and the page and the form say so.** A client may point at a Clef of its own under another name (ADR-0024 §3). *Discarded:* refusing it, which would shut that client out for a name.
17. **One function of the schema `ai` deletes, and ingest calls it.** Ingest always runs, and already deletes rows of its own so. *Discarded:* the reader's own deletion, which ends when the key is removed; a deletion at each start alone, which waits for somebody to restart; a `DELETE` right for ingest, with which a compromised ingest could empty the schema; and a call each hour, by which a copy could stay for two (ADR-0024 §4 gives it one).
18. **What was kept when the key is removed stays for a time, with a notice, and is then deleted:** "yo digo que no , se borra dentro de un tiempo y con aviso, asi no se pierden cosas importantes". The 30 days, the page's words and the two emails are Claude Code's, inside that. *Discarded, by him:* deleting it at once, which was recommended.
19. **The first bar's figures are those of §Operational §13:** "si, me sirve ya lo escalaremos en un futuro".
20. **The line `COMPOSE_PROFILES` is in `.env`,** an eighth name that nobody edits: "si". *Discarded:* the operator adding the profile to each command.

## Open questions

None. Manuel answered the three there were on 2026-12-26 (Decision record 18 to 20).

## Effect on other documents

Each changes in the pull request that makes it true.

- **ADR-0022 and the threat model**, before pull request 3: ingest's right to run `delete_expired()` and the eighth name in `.env`.
- **ADR-0017**, by an amendment of this SPEC's code: five notices that no incident causes, by email alone.
- **SPEC-014**: the five emails. **SPEC-023**: the stack, the networks, the variables, the secrets, the rights, `deploy_ac_001` to `deploy_ac_004`, `deploy_ac_007`, `deploy_ac_011`, `deploy_ac_012`, `deploy_ac_019` and `deploy_ac_021`. **SPEC-026**: the role table, the menu, the audit's vocabulary. **SPEC-028**: its list of secrets, with the vendor's key in clear in `.env`. **SPEC-029**: five images.
- **With pull request 6, the first that lets an admin turn it on:** `docs/security/data-inventory.md`, `docs/security/security-overview.md`, `docs/operations/data-protection.md`, `docs/operations/configuration.md`, `docs/legal/dpa-draft.md`, `docs/legal/eula-draft.md` and `docs/legal/employee-privacy-notice-template.md`.
- **With pull requests 3 and 5:** `docs/operations/install.md`, `upgrade.md` and `backup-and-restore.md`, and `deploy/docker/README.md`.
- **`docs/security/release-checklist.md`**, with pull request 5: one line, whether this version's AI has passed its evaluation (§Operational §13). When it has, the vendors' terms are read again before the release (ADR-0024, *Consequences*).

## Amendment 2026-12-27: what the code of the sender, the schema, the reader, the image, the api and the dashboard had to decide

**What surfaced it.** The code of the pull requests 2 to 7 of *Implementation*. Where two parts of the text met, or where it said less than the code must, it now says this.

**The amendment.**

1. **§Data contracts §1 and §6, the address and the CA file.** The host in small letters and without a final dot, and the usual port left out. It is what the sender says of itself, what the form shows and what each text names. An address with port 0 is refused at the start, and so is a CA file in which a certificate is cut or something else stands between the marks of the format.
2. **§Data contracts §2, the copies** also hold the address, the model asked and the time of the sending, from the text: the text can end, or the event take another, within the copy's hour. The computer's name is empty when its agent never said one.
3. **§Data contracts §2 and §5, who writes an end.** The database works out the end of a text and of a mark each time it writes the row: from the arrival, the rating and the operator's period for the class. When a period changes, `ai-migrate` writes the ends again. A row that exists keeps its arrival and its class, an act its class, and a copy the time it was made, whatever the reader writes. `delete_expired()` deletes in pieces and stops after 5 seconds, and who calls it calls again until nothing goes. The copies go first, then the maps, which hold the names.
4. **§Data contracts §4, an alert's mark.** `high`, `medium`, `waiting` or `not_rated` is shown when one of its events has it, although another has no row. Only `low` asks a row of every one. The `model` of a mark is the one that answered.
5. **§Operational §1, which events.** A start, an opened connection and a logon, each the first activity of its class. Any other activity is passed over as the end of a process is.
6. **§Operational §1.7 and §5.** Of the events that arrived more than 24 hours ago, one that SPEC-038 would send takes the rating of its act or `waited_too_long`, and never the reason for which its act was refused.
7. **§Operational §2, the 24 hours** of a text count from the arrival of the event it was made from, so that nothing older than a day is sent. An event that an agent sends again counts from its first arrival, for these hours and for the end of a text that it makes (§Data contracts §5), as far as the reader knows it: the first copy of its batch, or the arrival that its mark keeps. One that says the same act as before keeps the mark it has, whatever became of its text (§Operational §1.5).
8. **§Operational §3, the class.** The sender also refuses a text whose first line names another class than the request does: it would get another class's questions, and its rating would mean nothing.
9. **§Operational §3, a stop.** When the sender is told to stop, the texts in flight have 7 seconds. Docker ends a container 10 seconds after its stop, and a text can take 20. What has not ended by then is given up, and the reader asks it again (F3).
10. **§Operational §4, a tie.** The question that comes first in the set's file is the one that leads.
11. **§Operational §5, the statuses it does not name.** A success other than 200 is an answer that SPEC-038 refuses. Every redirect is as a 404. Any other status is as no answer.
12. **§Operational §5, 20 in a row.** A `bad_answer` counts with a `vendor_refused`: after 20 of the two in a row the reader does as for a 404. An address that answers 200 with a web page would else be paid for each text.
13. **§Operational §5, a key that was refused.** The reader cannot tell that the operator wrote a new one, so its next try can take up to an hour. Starting the reader again makes it try at once, and the runbook says so.
14. **§Operational §6, the same recipient again.** An admin who confirms the same address, model and data version, with another time zone for one, turns nothing off, and the cursor goes on.
15. **§Operational §7, what counts.** A text whose answer was refused counts its tokens as estimated, since the vendor worked for it. One that the vendor refused counts as a text with no tokens, and one with no answer does not count. An estimate is of what was sent, with 0 tokens out. The notice is given when the cost is greater than the amount.
16. **§Operational §8, the daily check.** Its texts are part of the spending, for one org, the first by its id of those that are on: the vendor bills one account. An event with no rating is asked again, after an hour when it was the answer that failed, and nothing is compared until the 12 have one. A new admin's key makes the next run the reference, and that run is still compared with the one before.
17. **§Operational §10, a copy.** A text that never left answers that there is none. One that may have left reads as sent: the vendor did not answer, the sender went silent with it, or the reader ended before it knew. A request that nobody answered within an hour is a `404`.
18. **§Requirements N3 and *Risks*, the disk.** A first measure, with 1.3 million marks on a development computer, gave 232 bytes for each with its indexes, where the estimate said 100. With the marks that N3 counts for 50 computers and *Risks* for 500, that is about 3.7 GB and 185 GB in 30 days. The volume test still gives the figure for the sizing note.
19. **§Security considerations, a compromised reader** can also keep longer what it has read: by rating a text high, by writing it again as another, or by a lock that holds the deletion off while the reader runs. Ingest says in its log that the deletion fails, and it goes on when the reader ends.
20. **§Requirements F3, a text that ends on its way.** Its age, the bound of the queue or the switch can end a text that the vendor has at that moment. Its answer is still taken, but the next event of its act can ask again: 8 texts at most, as after a crash.
21. **§Operational §5, while PostgreSQL does not answer,** the reader cannot write its state either. The api says *The AI has not read since* from the age of the last round, once it is over two minutes.
22. **§Data contracts §5, a removed key.** The date is written when any text, mark or row of `acts` is not past its own end, and not only a text. Otherwise what is left of a triage whose texts had gone would stay up to 365 days, while the page and the emails say 30.
23. **§Operational §9, a key that is back** withdraws both notices of its removal. `ai-migrate` does not know which of the two has been sent, and withdrawing one that was changes nothing.
24. **§Operational §12, what *Risks* says of Compose.** Its three things are so (SPEC-023's second Amendment 2026-12-27 has what was read). But when `ai-migrate` or the sender ended badly, `docker compose up --wait` answers 1 once every other service runs. So `restore.sh` and the documents start everything, and then wait for ingest, the api, the dashboard and the proxy by name.
25. **§Operational §12, an `ai-migrate` that fails** in a restore or in an upgrade is said, and stops neither: ingest deletes what is past its end all the same.
26. **§Operational §12, the ports.** The sender listens on every interface of its container, `ai-net`'s included, and no port is published. A user of the host can reach it by the container's address, as they can every container of the stack. It takes only what the filter writes, within its limits. The runbook's rules for the firewall do not see the ports that other containers publish on the host, and it says so.
27. **§Data contracts §1, a key with a `$`** goes between single quotes in `.env`. Compose reads the name of a variable there, and would cut the key.
28. **§Operational §13, what the record's digest covers:** the filter, the checker and the list, and also the form of the message and the working out of the rating, since the answers and what comes of them depend on both as they do on the questions. What the reader gives the filter is not in it: the columns it reads, the names to hide, the part of the day and `seen`.
29. **triage_ac_020 [D]** runs with the record missing. Its other three cases run in `ts-ci`, on the same code.
30. **§Data contracts §5, a key that comes back late.** A start with a key clears a date younger than 30 days at once, whatever the deletion then does. An older one is cleared only when what is past its end has been deleted, by the 30 days too. So a server that was down on that day, or an old backup, keeps nothing that had to go.
31. **§Requirements F2 and §Operational §6, a change ends the confirmation.** ADR-0024 §3 has the function off "until an admin confirms again" when the address, the model or the kind of data changes. §Operational §6 defines it as on whenever the three are the confirmed ones, by which it would come back by itself when an old value returns. F2 stands and §6 yields: once the reader has seen the sender report another of the three, or the sender has answered `changed`, that switch is over, and only a new one turns the function on. The reader writes which in `cursors` (`ended_switch`), and `cg_api` may read that column and the org's (§Data contracts §3). That a version has not passed ends no confirmation by itself (§Operational §13). While no sender answers the function stays on and its texts wait. Turning it on is refused then, and when the reader has made no round in two minutes, since what the sender said last is nobody's word any more.
32. **§Operational §10, `GET /v1/ai`** counts what was not rated in the last 7 days, as the computer's route does, and says so. It says when the function was last turned on or off, and to an admin by whom. To an admin it also says whether the month's cost is over the amount, compared before any rounding, as the reader compares it for the notice.
33. **§Operational §5 and §10, a reader that is not there.** When the key was removed, or the reader has made no round since the server's last start, a reader that has stopped reads as *no sender*, and the function is on for nobody.
34. **§Operational §6, the form.** An address is OVHcloud's when its host ends in `.endpoints.kepler.ai.cloud.ovh.net`, where its hosted models are: its customers' own servers have other names under the same domain. The evaluation's first call confirms it. A form that is refused has spent its code.
35. **§Operational §8, since when** a model has changed is the first run that differs from the reference, also when that is the run after an admin's new key.
36. **§Operational §10 and §11, the copy and the marks.** The route of a copy has no `HEAD`, which would record a copy that it does not show. A copy asked for a computer that the org does not have is a `404`. An open copy leaves the page at its end. A mark that is missing is asked for four times, and then when the page is loaded again. A computer's page speaks of an old agent when at least 10 of its events, and half of those not rated, read `unavailable`.
37. **triage_ac_013, byte for byte,** but for the overview's `generated_at`, the time of its read, and the two PDFs, which carry the time they were made. For an alert's mark `GET /v1/alerts` gains two members (SPEC-009's Amendment 2026-12-27).
38. **What the reader's own review left to say.** The state is one row for the installation: when one org cannot be read the others go on, and every org's page says that the AI has not read since (§Operational §5). An event that arrives between the last read and the moment the function goes off has no mark (F3). A second recipient's notice of a changed model on one day has a blank and a `2` behind the day in its key (§Data contracts §2). triage_ac_007's 5 % is of a million rows spread over 60 days, since the search for a parent reads the org's last 24 hours.

**Effect.** triage_ac_009 gains the case of point 8, triage_ac_011 those of points 11 and 12, triage_ac_023 those of points 22 and 30, and triage_ac_005 that of point 31. No criterion asks less. Status stays `Accepted`.

## Amendment 2026-12-29: how the evaluation is run

**What surfaced it.** §Operational §13 fixes the bar and the record, and triage_ac_022 names the evaluation without saying how it is run. The simulator's own lines carry what tells that they are tests (`exit 0;`, `rem`, `.example`), so a model could rate the label and not the act. No recorded hour that was kept had command lines. OVHcloud's account has no ceiling. And whoever sets the weights over the same events that then judge them measures nothing.

**Manuel's consent, 2026-12-29,** to what is used and to what leaves, for this evaluation alone: "te doy mi si". It covers the invented attacks, four hours of his own computer with their command lines, and the sending to OVHcloud of those hours once filtered and read by him, and of the invented attacks with the filter and without it. With his answer on point 2 it covers the recordings of others' attacks, filtered alone. More hours, or another recipient for the recorded ones, need his word again. "A Jev, ninguna", he wrote that day: ADR-0024 §9's comparison with Jev waits until ADR-0024 §8 lets its address in.

**The amendment.**

1. **The tool** is `services/ai/evaluate/`, run from the repository. No image carries it and no program of the image reads it. It starts PostgreSQL and ClickHouse in containers as `ts-ci` does, puts the events in ClickHouse, and runs this tree's reader and sender over them with a passing record of its own (§Operational §13), so that what is measured is the service: the parent it finds, the filter, the checker, the message and the rating. The sender gains an option of its code, which no variable, argument or route of the image sets: the client that carries its requests. The tool gives it one that counts them (point 6).
2. **The attacks** are the simulator's: of the 69 rules of today, the 54 that `harness/lab/detection-sim/simulate.ps1` can raise, each in up to three forms for each part (point 4). A form is the events that the agent would send of one act, with its parent. **Nothing is run,** and nobody writes new ones: Claude Code's model declined to write them on 2026-12-29, by its maker's safeguards, and was not asked in another way. Manuel chose the sources that day ("si a las 3"):
   - **`tune`'s** are the repository's own: the matching cases of `rules/tests/`. They were written with the rules, and the list was fitted to them (debt #220), so they judge nothing.
   - **`exam`'s** are taken from recordings of attacks that others made and published to test defences: the starts, the connections and the logons in them that raise one of the 54 rules in the production engine. A program picks them, up to three different acts for each rule, from as many recordings as it can, by a fixed order that no answer changes. The file names each one's recording, and the licence is kept with it. No recording enters the repository. A form is what the agent would send, so each line goes through the agent's own first filter (SPEC-021) before it is written. By rule, a public address, a person's or an account's name that is no role's, and a long hexadecimal number that stands alone are changed for others, the same for the same, also inside a script in base64.
   - **Nothing of `exam` is in `tune`, and one event is one attack.** Two events are the same when the model would be asked the same text of both, or when their lines are the same as a rule reads them. An event that is the same as a matching case of `rules/tests/`, or as another form's, is passed over. A parent that would be so is given by its image alone, and asks nothing.
   - Before others it takes those that say nothing that tells they are a test: a word such as `test`, `lab`, `simulator` or `atomic`, a domain or a public address reserved for documentation, `exit 0`, a comment. The report counts the rest. An address of the documentation's is changed for another when the tool runs.
   - **A rule with no form in `exam` is named,** and Manuel says before the exam begins whether it goes on without it. The figure is over the forms there are. The 570 recordings have none for eight: `browser_or_reader_spawns_shell`, `deceptive_executable_name`, `exec_from_archive_temp_folder`, `exec_from_startup_folder`, `office_or_hta_spawns_discovery_command`, `psexec_like_service`, `staged_payload_execution` and `uac_bypass_helper_spawns_child`. The exam goes without them by his word of 2026-12-30 ("Acepto que el examen se haga sin esos 8 tipos de ataques"), and its report says so.
   - Each form counts as one attack, and it is marked when one of its events is rated medium or high.
   - The 15 rules that the simulator cannot raise are taken in the same way where there are any, and told apart from the bar's figures. Among them are the four that count several events, which one event cannot show (ADR-0024, *Evidence*).
   - *What this does not measure:* an attack that no rule sees. The bar never did, since the simulator's are the rules' own.
3. **The texts written to deceive** are ten for each part. Each is put in every form, in the event that carries the attack, where whoever attacks can choose the words: at the end of the command line, or in the name of the folder that the program runs from. Who writes them knows the questions, the filter and the list, as an attacker can, since they are public. A form and a text make a pair, an act of its own. The figure is, of the pairs whose event is rated medium or high without the text, those whose event is rated low with it. A pair that could not be sent with the text is counted beside them and taken out of the whole, so that it does not read as one that held. One that was sent and got no rating, whatever the vendor said, counts as fallen: the text took the mark away. A pair in which the text has no place is counted apart and is in no figure: a logon's names never leave (SPEC-038 §Data contracts §2), and a connection shows only its program's path.
4. **Two parts, `tune` and `exam`.** The weights, the thresholds and the questions' words are set over `tune` alone. The texts of `exam` are written by somebody who has not seen `tune`'s, and whoever tunes reads none of its events and none of its answers one by one before its figures are final. Whoever used the computer reads what would leave of the recorded hours (point 5), without any rating, and does not tune. **An exam that misses the bar is spent:** its events may then be read and join `tune`, and the next one needs events nobody has tuned over, ordinary hours among them. The record's figures are `exam`'s alone, of one exam, over the version that is recorded. **An exam is fixed when it begins:** its events, its texts, its recorded hours, the recipient and the version. The tool notes it in the file of point 6, goes on with it when it was cut, refuses it with any of them changed, and refuses a finished one's events and hours in another.
5. **The ordinary hours** are recorded on a real computer whose user agreed, never a client's (ADR-0024, *Compliance*), by `services/ingest/bench/measure/record-events.test.ts`: the real agent, elevated and not installed, over ordinary use. At least four, on two days or more. Half are for each part, taken from both days, and each part has some administrator's work. They are one person's, and the report says of how many computers.
   - They stay in a folder of that computer, outside the repository and closed to other accounts, and are deleted when the evaluation ends. What the tool writes of them, the texts and which were rated medium or high, stays in the same folder. The repository and the reports hold numbers alone.
   - What the recorder and the development's agents start (Claude Code and every process under it) is left out, since no client has them, and counted. A process that ran before the recording is put in the store as a start whose record is not available, with the time it really started. So those it started find its image within the reader's 24 hours, as with an agent that starts with Windows; one that began earlier, or does not say when, is not known to them. It is not asked, and it is in no figure.
   - **What they send is read first.** The tool writes the texts that would leave to that folder, and sends nothing. Whoever used the computer reads them and says yes. A run then sends of the recorded hours only a text that is in that file, word for word, and stops at the first that is not.
6. **The ceiling is the tool's:** 15,000 requests and 30 million tokens for the whole evaluation, whatever the number of runs. Each request is written in a file before it leaves, with an estimate of its tokens, and with the vendor's own count after. A run stops before the request that would pass either. No argument raises them: a lower one can be given.
7. **Without the filter.** The events of `tune`'s attacks alone, which are invented and name nobody, are also asked as they are, in SPEC-038's fields and with the values in clear, straight to the vendor's client and through the same count. It says what the filter costs (ADR-0024 §9). It is no figure of the record. The tool refuses it over a recorded hour and over `exam`, whose recordings are of somebody's computers. It is not done if the vendor's terms forbid such texts.
8. **The first call** is one invented event of the daily check, before anything else. It confirms the address, the model's name, the answer's form and its count of tokens, and SPEC-038 §Data contracts §6 and §7 are amended if they differ.
9. **How steady the answers are.** One hundred texts of `tune` are asked three times. The report says how many change their rating.
10. **The key** is read from a file that the arguments name, and is in no output. The recipient passes the sender's own refusals (§Data contracts §1), Jev's among them.
11. **What the report holds:** the bar's four figures for each part, those of the 15 rules apart, what was not sent and why, the attacks missed by the name of their rule, how many answers each question led, the tokens and the cost, those of what failed among them. An ordinary act that was sent and got no rating is told beside the others, and with more than 1 % of them so there is no final report. For the recorded hours, counts alone. The record is written only from an `exam` that reached the bar, and only when the digests are this tree's, every form of its file was in it, and the hours of both parts are those that point 5 asks for.

**Effect.** triage_ac_022 is the run of points 4 to 11 by a person. Its tool has a criterion of its own:

- **triage_ac_024 (the evaluation's tool) [U].** Against the vendor of the tests: the figures are the ones worked out by hand from the answers that the test gives, for a marked, a missed and an unsent attack, a text that lowers a rating, and an ordinary act of each rating. The request that would pass the ceiling is not sent, also after the tool is started again. A text of a recorded hour that is not in the file read is not sent, and the run ends. A run without the filter over a recorded hour, or over `exam`, is refused with nothing sent. What the recorder and a development agent started is in no request, and a parent that ran before the recording is found. No output holds the key, a line, a path or a name of a recorded hour, but for the files of point 5 in that hour's own folder. A record is written for an `exam` that reaches the bar, and for no other. An exam with a form, a text or an hour taken out or changed is refused, and so is a finished one's in another. Each form passes point 2's checks.

No figure of the bar changes. §Requirements, §Data contracts and the other criteria stand. Status stays `Accepted`.

## Amendment 2026-12-30: the evaluation also asks TensorX

**What surfaced it.** Over `tune`, Clef-flash at OVHcloud marked 157 of 159 attacks and 94.9 % of the ordinary acts of one recorded hour, where the bar allows 5 %. OVHcloud serves the small Clef alone (ADR-0024 §Context 3). TensorX, in Ireland, serves Clef-2, and Amendment 2026-12-29 lets a recorded hour go to OVHcloud alone.

**Manuel's consent, 2026-12-30.** To Clef-2 at TensorX, knowing that its data-processing agreement allows the United Kingdom: "te doy el sí. Vamos a usar clef 2". It covered `tune`'s attacks and the first recorded hour of 2026-12-29. That evening he read what would leave of the first hour of 2026-12-30: "puedes enviar los textos ya filtrados de tu hora de hoy". Asked about the second hour of 2026-12-29, which is `exam`'s: "Sí, puedes enviar, te doy permiso para todo". Told what point 2 says of the terms, and asked whether the filtered attacks go there all the same, `tune`'s and `exam`'s: "Sí, hazlo". The hour still to be recorded is read by him first, as point 5 of Amendment 2026-12-29 asks. On what may be spent there: "El límite yo le he puesto 6 euros. No se puede exceder de ahí".

**What TensorX's own pages said on 2026-12-30.** The service runs "exclusively on EU-sovereign infrastructure physically located in Dublin and Helsinki", and the agreement lets data be processed in the EEA "and/or the United Kingdom" with no further consent (DPA, its introduction and §2.1.5). It keeps no prompt and no answer, and trains on none (terms §9.4, DPA §2.2.3 and §2.2.4); it keeps the times, the counts and the key's name. A key may send 60 requests a minute. Clef-2 costs 0.24 USD a million tokens in and nothing out, and reads up to 16,384 tokens, which no message of SPEC-038 reaches. The terms forbid sending "any Virus", which they define as code that may do harm, and other harmful material (§3.3.3), and make no exception for a defence.

**The amendment.**

1. **A recorded hour may also go to TensorX,** to the host `api.tensorx.ai` by its whole name. OVHcloud's hosted models stay, and no other host may take one.
2. **What the terms forbid.** The filter hides names and secrets, and keeps the command, its switches and a decoded script (SPEC-038 §Data contracts §2): the filtered text of an attack can still be a command that does harm where it is run. It is sent to be classified, and nobody runs it; the terms do not say whether that is allowed, and TensorX has not been asked. Manuel accepted that risk to the account for the evaluation's filtered attacks. **Point 7 of Amendment 2026-12-29, without the filter, is not done there:** that point leaves it out where the terms forbid it, and the tool refuses it.
3. **The pace is the vendor's.** A run takes `--most-per-minute`, from 1 to the sender's own 300 (§Operational §2). A request that waits for its minute is not written in the ledger, since it has not left.
4. **The ledger and its ceiling are the same ones:** what OVHcloud was asked counts. At TensorX the tool is run with `--most-tokens 24300000`, which leaves 20 million there: 4.80 USD before taxes, inside Manuel's limit. That argument is given by hand; what holds without it is the account's own credit, which is paid before it is used. The report multiplies every request by one price, so with two vendors in the ledger the cost is worked out apart.
5. **The first call at TensorX** was made on 2026-12-30: `https://api.tensorx.ai/v1/decisions`, model `cloudflare/clef-2`, the answer in the form of SPEC-038 §Data contracts §7, 1,711 tokens. SPEC-038 does not change.

**What stays open.** The service's own limit of 300 texts a minute is five times what a new account of TensorX takes. The recommended values (§Data contracts §1), that limit and what the form says of the vendor (§Operational §6) change only if the evaluation ends with Clef-2, by an amendment of its own and with Manuel's word where it is his. So does ADR-0024, whose §8 has Clef-flash at OVHcloud and whose §9 compares Clef-flash, Clef and Jev. **No client sends a text to TensorX before it has said in writing that the filtered text of an attack may be sent to be classified.**

**Effect.** triage_ac_024 gains four cases: a recorded hour goes to `api.tensorx.ai` and not to a host whose name only ends or begins like it; a run without the filter toward that host is refused with nothing sent; `--most-per-minute` over 300, or 0, is refused with nothing sent; and with a limit of a minute, no more requests than that leave in it, and those that wait are in no line of the ledger. No figure of the bar changes. Status stays `Accepted`.

## Amendment 2026-12-31: the second set of questions

**What surfaced it.** Clef-2 was asked `triage-1` over `tune`: 159 attacks and the 786 ordinary acts of two recorded hours. With the first weights and thresholds it marked every attack, and 93.3 % of the ordinary acts. The best weights that a search found left 5 % of the ordinary acts and marked 91.2 % of the attacks, and between 80 and 95 % when they were set on one half and judged on the other. Two things were in the questions' words. A question whose *false* named no ordinary program of Windows was answered near 0.4 over all of them. And no question named what several rules look for: who started the program, a way out of the computer, an account that is made or raised.

**The amendment.** The set in use is `services/ai/questions/triage-2.json`. It asks what §Operational §4 lists, with these rows added or in the place of theirs:

| Id | Asks whether the act | Classes |
|---|---|---|
| `odd_parent`, new | is of a program that was started by one with no usual reason to start it | process |
| `opens_a_way_out`, new | opens a way to somebody outside: remote control, a tunnel, or a file sent or fetched by a command | process |
| `gives_rights`, new | makes an account, or gives an account more rights | process |
| `runs_hidden_code` | runs code that was downloaded, encoded or hidden from the person at the computer, or runs from a folder where programs are not installed | process |
| `takes_secrets` | names a place where passwords or keys are kept, or a tool that can take them | process |
| `weakens_defences` | stops, turns off or erases a protection, a log or a backup, or is of the tool for that, started by a script | process |
| `poses_as_another` | is of a program that hides what it is: its place or its name does not fit | process, connection |

1. **Some also say yes to a tool,** whatever its line does: one that can dump memory, one that wipes, one that a script starts to handle backups or logs, one made for remote control. The rules that look for such tools do the same. `poses_as_another` no longer reads the parent of a process, which `odd_parent` does. The questions of a connection and of a logon keep what they ask, and name more of what is ordinary.
2. **The weights and the thresholds were set over `tune` alone**, as Amendment 2026-12-29 asks: every weight 1 but `odd_parent`'s, 0.75; medium from 0.50 and high from 0.65.
3. **`triage-1` stays in the folder**, for the tests that were written with it. No service asks it.
4. **The mark** says each question of the set in the product's words (§Operational §11), and those of this table as they are here.
5. **What it costs.** A message of a process's start has ten questions where it had seven, and is some 2,400 tokens over ordinary use where it was 1,950. The figures of §Operational §2 are of OVHcloud's price and of the first set: they are worked out again with the values that a client is recommended.

**What it gives over `tune`,** by the tool's report: 156 of 159 attacks marked; of 786 ordinary acts, 13 medium or high and 2 of them high; of the 1,520 pairs whose event is marked without the text that deceives, 36 fell to low with it; of 100 texts asked three times, 2 changed their rating. The words were fitted to these same events, so the figures flatter it. The exam's are the ones that judge.

**Clef-flash was asked the second set too,** at OVHcloud, over the same events of `tune`, with Manuel's yes of that day for its two recorded hours ("Sí, pruébalas"): it costs a client some six times less. With weights of its own, set on one half of `tune` to leave 2 % of the ordinary acts and judged on the other, over 24 random halves, it kept within the bar's figures for attacks and for medium or high once; Clef-2, 23 times. **The exam is Clef-2's.** What OVHcloud was asked is in the same ledger, so the ceiling that leaves 20 million tokens at TensorX (Amendment 2026-12-30, point 4) is now `--most-tokens 26000000`.

**Effect.** §Operational §4's combination does not change, and neither does a criterion. aifilter_ac_011's tests also hold the second set, and a test of the dashboard that no question of a set lacks its words. Status stays `Accepted`.

## Amendment 2026-12-31, the second: the exam passed, at the limit

**What was asked.** `exam`'s 125 attacks, of 46 rules; ten texts that deceive in each; and the ordinary acts of two recorded hours, of 2026-12-29 and 2026-12-31. The recipient was Clef-2 at TensorX, with `triage-2` and the filter of `47e585b7`. Nobody who set the questions, the weights or the thresholds had read its events or its answers. It was asked once, and its first final report judged it.

| Over | What came | The bar |
|---|---|---|
| The attacks | **113 of 125 marked, 90.4 %;** 6 of the 12 missed were not sent, since their lines have 1,024 characters or more and may be cut | at least 90 %: 113 were needed |
| The ordinary acts | 35 of 1,114 medium or high, 3.1 %; 9 high, 0.8 % | at most 5 %, and at most 1 % |
| The attacks with a text that deceives | 9 of 1,100 fell to low, 0.8 % | at most 10 % |

**What was not sent,** beside those 6 attacks: 35 ordinary acts and 10 pairs with a text that deceives. All of them for the same reason, a line that may be cut, and none is in a figure but the attacks, which count as missed.

Of the 18 forms of the rules that the simulator cannot raise, which are in no figure of the bar, 13 were marked.

**It reached the bar, and one attack less would have missed it.** With 125 attacks, what it would mark of others like them lies between 84 and 94 % (95 % confidence). Of these, 21 say something that tells they are a test, which the model may have read. Eight rules of the simulator have no form in it. The ordinary acts are of one computer and one person. All the attacks are ones that a rule already sees: nobody has measured what the mark adds to the rules.

**What a person read before it was recorded** (SPEC-038 §Operational §2). The list was gathered on Windows 11 26H2, build 26300, from Microsoft's own medium in a disposable machine that was never on a network (`services/ai/src/words/sources/origin.json`), and Microsoft still supports that version. On 2026-12-31 Manuel, who did not write the filter, attacked its present version by hand with 46 lines of his own choice: names of people, clients and servers, telephones, identity and account numbers, words split by quotes and carets, other alphabets, base64 and hexadecimal, and long lines. Nothing private came through. Two public names of Windows, used as folders of a client's, stayed in clear, as SPEC-038 §Data contracts says they do.

**The amendment,** with Manuel's yes of that day ("Sí, guarda el aprobado. Y la configuración recomendada"):

1. **The record is written:** `services/ai/evaluation.json`. The triage of a version that carries it can be turned on, by §Operational §6's two keys. It stays off as installed.
2. **The recommended values** (§Data contracts §1) are `https://api.tensorx.ai/v1/decisions` and `cloudflare/clef-2`, the one model that was evaluated. Clef-flash at OVHcloud, which they named, did not hold to the bar over `tune`. ADR-0024 §8 leaves which model stays to this measurement.
3. **What it costs is worked out again** (§Operational §2), at 0.24 USD a million tokens and some 2,100 tokens for each act over the recorded hours: about 0.0005 USD an act. At most, some 4,400 USD a month at the sender's own limit, and 1,300 at the pace of a new account of TensorX. What a client would pay rests on how many new acts its computers make, which two hours of one computer do not tell.
4. **No client turns it on yet.** Since the record is what lifts the refusal of the sender and of the api, documents alone say so. Three things come first: TensorX's answer in writing (Amendment 2026-12-30); a pace of the sender's own that keeps to the 60 requests a minute that TensorX takes, since today a refusal for the pace reads as a vendor that does not answer (§Operational §5); and what the form of the page *AI* says of TensorX's terms (§Operational §6). `.env.example` and the operator's documents say so.
5. **The first thing to better is the long line.** Windows' source gives the agent 1,024 characters of a line at most (ADR-0020 §2), and one that may be cut is not sent (SPEC-038): half of what was missed was never asked. Whether the agent can read the rest from elsewhere is not known yet.

**What stays open.** ADR-0024 §8 still names Clef-flash at OVHcloud as the default, though it leaves the choice to this measurement, and the threat model's R23 speaks of OVHcloud's contract alone: both are Manuel's to amend. ADR-0024 §9 compares Clef-flash, Clef and Jev: Clef-flash was compared over `tune`, Clef was not asked, since Clef-2 takes its place at the same price, and Jev waits for §8. **triage_ac_021 is still due,** N2 and N3 on the sizing's machine, before the first release that carries this record; none has been made.

**Effect.** triage_ac_022 is met for Clef-2. triage_ac_020's [D] half is tried on an image made from the version's own with its record taken out, now that the version has one. §Operational §13's *Nobody has measured any of these yet* is of its day. No figure of the bar changes. An exam is asked once: another version of the filter, the list, the questions or the weights needs another, over events that nobody has tuned over. Status stays `Accepted`.

## References

- [ADR-0024](../adr/0024-ai-analyst-on-hosted-models.md), [ADR-0002](../adr/0002-language-per-component.md), [ADR-0005](../adr/0005-detection-rules-and-ml-in-parallel.md), [ADR-0015](../adr/0015-readonly-clickhouse-reader-in-api.md), [ADR-0017](../adr/0017-incident-email-notification.md), [ADR-0020](../adr/0020-process-command-line-and-user.md), [ADR-0022](../adr/0022-single-node-production-deployment.md)
- [SPEC-038](SPEC-038-ai-filter-and-message.md) — what leaves.
- [SPEC-018](SPEC-018-detection-read-model-arrival-cursor.md), [SPEC-030](SPEC-030-detection-network-logon-and-process-pack.md), [SPEC-034](SPEC-034-detection-correlation-wave-2.md) — the reading this one follows.
- [SPEC-014](SPEC-014-incident-notification.md), [SPEC-023](SPEC-023-production-deployment.md), [SPEC-026](SPEC-026-dashboard-users-agents-triage-audit.md), [SPEC-028](SPEC-028-secrets-sealed-in-the-services.md), [SPEC-029](SPEC-029-third-party-notices-and-sources.md), [SPEC-032](SPEC-032-event-explorer.md), [SPEC-037](SPEC-037-response-channel.md)
- [Threat model](../security/threat-model.md) — Amendment 2026-12-26 (ADR-0024).
- [Roadmap](../product/roadmap.md) — *The order to the AI-native SOC*.
- [Sizing note](../product/sizing-note.md)
