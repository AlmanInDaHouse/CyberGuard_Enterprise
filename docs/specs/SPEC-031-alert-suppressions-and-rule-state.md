# SPEC-031: Alert suppressions and per-org rule state

- **ID:** SPEC-031
- **Title:** Alert suppressions and per-org rule state
- **Status:** Accepted
- **Depends on:**
  - Manuel's decisions of 2026-12-15: question 1, the v1 scope, "B ahora, C en v1.1 (Recomendado)",
    which puts alert suppressions in v1 with an expiry, for admins alone, at most 90 days,
    audited, the suppressed alerts stored marked and never dropped; question 3, people data and
    evidence, "a1+b1+c1 (Recomendado)", whose a1 shows a logon's user name to admins and analysts
    and only its uid to a viewer.
  - ADR-0022 §4 and its Amendment 2026-11-20: the api's rights on ingest's tables, a closed list
    that this SPEC extends. The extension is its Amendment 2026-12-15 (SPEC-031), ratified by
    Manuel on 2026-12-16 (*Effect on other documents*).
  - ADR-0012 §5 (the dedup key, unchanged), §6 (the `alerts` table, which gains two columns) and
    its Amendment 2026-06-07 (the production driver); ADR-0005, where a suppression is a
    reversible action.
  - SPEC-006, SPEC-007, SPEC-014, SPEC-016, SPEC-018 and SPEC-022: the cycle, grouping, the
    email, the rule set, the arrival cursor and the playbooks.
  - SPEC-030: the process, network and logon rules of v1, whose events the conditions of §Data
    contracts §2 read; its read of three classes (its §Data contracts §1), to which this SPEC adds
    a logon's `user_uid` and `user_name`, outside the rule vocabulary, as that section states; its
    `dedup_key` per class (its §Data contracts §10); and its §Operational §2, which keeps a user
    name out of every alert row and leaves the matched attributes to this SPEC.
  - SPEC-008, SPEC-009, SPEC-023 and SPEC-026: the roles, the read routes, the runtime grants
    with deploy_ac_004, and the dashboard.
  - This SPEC amends **by scope**:
    - SPEC-016: its *Out of scope* item "Suppression or allow-listing of alerts [post-MVP]" and
      its Open question 3, answered here for v1.
    - SPEC-026: *Out of scope*'s "suppressing ... an alert" (the alerts' assignee, escalation,
      comments and the audit view's export stay out); §Data contracts §3's "the alerts list as
      today"; §4's vocabulary; §Operational §1's table; §9's navigation and pages.
    - SPEC-009: the alerts list's parameters and item, additively.
    - SPEC-007: §Operational §6, where grouping rides every newly persisted alert. It rides every
      newly persisted alert that no suppression marks.
    - SPEC-006: §Operational §1's cycle, which evaluates the loaded rules less the org's
      disabled ones, and persists a match with its suppression and its matched attributes.
    - SPEC-023: §Operational §4's grants and deploy_ac_004.
  - The threat model's Amendment 2026-12-15 (ratified by Manuel on 2026-12-15), whose §4 asks of a suppression
    and of a rule's state the controls this SPEC states, and whose §4 *Information Disclosure* row
    and R19 describe this SPEC's records (*Effect on other documents*).
  - ADR-0015's Amendment 2026-12-15, items 1 and 4, which let an alert's page read the logon its
    alert cites for the user's name, withheld from a viewer (§Data contracts §5).
  - SPEC-033, whose coverage view reads this SPEC's catalog and a rule's state, and whose counts
    read the suppression's mark (§Data contracts §1, §5).
- **Authors:** Manuel (project owner; the decisions of 2026-12-15), Claude Code (proposal and
  implementation)

## Context

1. **Nothing stands between a match and its incident.** The cycle evaluates every loaded rule
   against every event, persists each match as an alert, groups each new alert into an incident,
   and a new incident sends its email and runs its playbooks
   (`services/ingest/src/detect/index.ts:46-114`). A known false positive alerts, groups and
   notifies every time it recurs; the only remedy is to close each alert or incident by hand.
2. **The rule set is the image's.** The driver loads it once, at its start (SPEC-016 Amendment
   2026-10-16; `services/ingest/src/server.ts:106`), from the rules directory in ingest's image
   (R8). No org setting changes what is evaluated. The threat model's §4 says that "runtime rule
   modification is disabled in MVP" (`docs/security/threat-model.md:99`).
3. **Suppression was left out of the MVP.** SPEC-016 deferred it ("Suppression or allow-listing
   of alerts [post-MVP]", its Open question 3: "Reopen with the first field feedback on false
   positives"), and SPEC-026 put "suppressing ... an alert" after the MVP (Manuel's choice of
   2026-11-20, question 16).
4. **Manuel's decisions of 2026-12-15.** Question 1 adds suppressions to v1 (*Depends on*).
   Question 2 adds eleven process rules and single-event network and logon rules (SPEC-030), the
   rule set's first growth since SPEC-016, and with it the false positives that a deployment will
   need to quiet. Question 3's a1 limits who sees a logon's user name.
5. **Where things are.** Ingest owns the `alerts` table (`0002_alerts`); its runtime role inserts
   alerts and changes none; the api changes an alert's status alone, in one transaction with its
   `audit_log` row (SPEC-026 §Operational §6; `services/api/src/triage/service.ts`). The api has
   no copy of the rule set: the rules are in ingest's image (SPEC-023 §Data contracts §2).
6. **The api's rights on ingest's tables are a closed list.** ADR-0022's Amendment 2026-11-20
   enumerates them, and records that a right with which the api changes what ingest honours
   moves the boundary between the two services (ADR-0014 §3), which is Manuel's to move.
7. **No alert has a page of its own.** The dashboard lists alerts (`dashboard/app/alerts/page.tsx`)
   and an incident's alerts; the api has no `GET /v1/alerts/:id`.

## Scope

### In scope

1. **Ingest's migration `0013_detection_controls`** (§Data contracts §1): the rule catalog, the
   org's rule states, the suppressions, two columns of `alerts`, an owner-held history of the
   controls, their triggers, indexes and grants.
2. **The conditions** a suppression matches on, by the rule's class (§Data contracts §2), and the
   **matched attributes** each new alert records (§Data contracts §3).
3. **The cycle's change** (§Operational §2): a disabled rule is not evaluated, and a suppressed
   match is persisted marked, never grouped, never notified, and never runs a playbook.
4. **The rule catalog** that ingest writes at its start (§Operational §3).
5. **The api's routes** (§Data contracts §4, §5): the rules and their state, the suppressions,
   the alerts list's filter, an alert's detail, and the controls' history.
6. **The role of each capability** (§Operational §1), tested by a criterion that blocks CI.
7. **The audit vocabulary** of the new actions (§Data contracts §6).
8. **The dashboard**: a Rules page and a rule's page, an alert's page with its suppression, the
   alerts list's filter, and the history in the audit view (§Operational §7).

### Out of scope

Each item has its destination in brackets.

- A rule's content changed at runtime, or a rule uploaded through the api. The rules stay the
  image's (R8) [no destination: the threat model's §4 Open question, hot reload, stays deferred].
- Conditions on a command line, a process's user, a port, a domain or a host name; wildcards and
  path prefixes in a path condition [*Open questions* 2 and 3].
- Conditions over the wave-2 rules: aggregations and the join of a connection to its process
  (L1 to L3, N1 to N4, N6) [the wave-2 contract, which adds the fields its rules carry].
- A retroactive action: closing the alerts already written that a new suppression would have
  matched [*Open questions* 6].
- Scores or levels changed per org, and the per-org windows of ADR-0012 §8 [roadmap §F].
- The retention of the new tables and of the alerts' matched attributes [roadmap step 9,
  *Open questions* 4].
- The coverage and KPI views of Manuel's question 1, which read the catalog, the rule states and
  the suppression's mark (§Data contracts §1) [SPEC-033].

## Data contracts

### 1. Ingest's migration `0013_detection_controls`

One migration, run as `cg_ingest_owner` in the transaction of every pending migration, numbered
after the last migration on `main` when it lands (`0013` if none lands before it). It is
idempotent: run again, it changes nothing (`CREATE ... IF NOT EXISTS`, `CREATE OR REPLACE
FUNCTION`, `DROP TRIGGER IF EXISTS` before each `CREATE TRIGGER`, grants given again), and the
tests that rerun the latest migrations list it. Its grants act only when the role they name
exists, as `0009_runtime_grants` does.

**`detection_rules`**, the rule catalog, written by ingest at its start (§Operational §3):

| Column | Type | Meaning |
|---|---|---|
| `rule_id` | `text PRIMARY KEY`, `CHECK (rule_id ~ '^rule\.[a-z0-9_]+$')` | The rule's id (SPEC-016 §Data contracts §1). |
| `title`, `level`, `category` | `text NOT NULL` | The rule's title, Sigma level and `logsource.category`. |
| `severity_id` | `smallint NOT NULL` | Its OCSF severity. |
| `class_uid` | `integer NOT NULL` | The CGES class its category evaluates: 1007, 4001 or 3002 (SPEC-015, SPEC-030). |
| `cg_mitre` | `jsonb NOT NULL` | `{ tactics, techniques }`, as the rule declares them. |
| `loaded` | `boolean NOT NULL` | Whether ingest's last start loaded it. |
| `first_loaded_at`, `last_loaded_at` | `timestamptz NOT NULL DEFAULT now()` | The first start that loaded it, and the last. |

A row is never deleted: a rule the bundle no longer carries keeps its row with `loaded = false`,
so that its state and its suppressions keep their rule.

**`rule_states`**, a rule's state in an org; a rule without a row is enabled:

| Column | Type | Meaning |
|---|---|---|
| `org_id` | `text NOT NULL` | The org. |
| `rule_id` | `text NOT NULL REFERENCES detection_rules (rule_id)` | The rule. |
| `enabled` | `boolean NOT NULL` | Whether the org's cycles evaluate it. |
| `reason` | `text NOT NULL`, `CHECK (char_length(reason) BETWEEN 1 AND 500)` | The last change's reason. |
| `changed_at` | `timestamptz NOT NULL` | The last change's time, the database's (trigger below). |
| `changed_by` | `uuid NOT NULL` | The admin who made it, a user of the api's schema. |

Primary key `(org_id, rule_id)`.

**`alert_suppressions`**:

| Column | Type | Meaning |
|---|---|---|
| `suppression_id` | `uuid PRIMARY KEY` | Generated by the api. |
| `org_id` | `text NOT NULL` | The org. |
| `rule_id` | `text NOT NULL REFERENCES detection_rules (rule_id)` | The rule whose alerts it suppresses. |
| `agent_id` | `uuid` | A condition (§2); `NULL` when not set. |
| `image`, `parent_image` | `text`, each `CHECK (char_length BETWEEN 1 AND 1024)` when set | Conditions (§2). |
| `src_ip`, `dst_ip` | `cidr` | Conditions (§2): an address is stored as its /32 or /128 network. |
| `user_name` | `text`, `CHECK (char_length BETWEEN 1 AND 256)` when set | A condition (§2). |
| `reason` | `text NOT NULL`, `CHECK (char_length(reason) BETWEEN 1 AND 500)` | Why the alerts are suppressed. |
| `created_at` | `timestamptz NOT NULL` | The database's time of the insert (trigger below). |
| `created_by` | `uuid NOT NULL` | The admin who created it. |
| `expires_at` | `timestamptz NOT NULL` | When it stops applying. |
| `revoked_at` | `timestamptz` | The database's time of its revocation, set once. |
| `revoked_by` | `uuid` | The admin who revoked it. |

Its constraints, which the database holds whatever the writer, as the threat model's Amendment
2026-12-15 (§4) asks:

- `CHECK (expires_at > created_at AND expires_at <= created_at + interval '90 days')`: a
  suppression lives at most 90 days after its creation, by the database's clock, whatever write
  sets its expiry.
- `reason`'s `NOT NULL` and length above: no suppression without a reason.
- `CHECK ((revoked_at IS NULL) = (revoked_by IS NULL))`.
- No constraint counts the conditions: a suppression with none suppresses every alert of its one
  rule in the org (§2; Decision record 12).

Its indexes: `(org_id, created_at, suppression_id) WHERE revoked_at IS NULL`, the cycle's read;
`(org_id, rule_id, created_at, suppression_id)`, a rule's list.

**`alerts`** gains two columns, both written by ingest at the alert's insert and changed by no
runtime role afterwards:

| Column | Type | Meaning |
|---|---|---|
| `suppression_id` | `uuid REFERENCES alert_suppressions (suppression_id)` | The suppression that marked the alert, or `NULL`. |
| `match_fields` | `jsonb` | The alert's matched attributes (§3); `NULL` on an alert written before this migration. |

Its new indexes: `(org_id, rule_id, created_at)`, for the Rules page's counts; `(suppression_id)
WHERE suppression_id IS NOT NULL`, for a suppression's count. CGES's Alert class is unchanged:
like `status`, both columns are the Postgres row's, not the CGES alert's
(`schemas/cges/v0.1/classes/alert.json`).

**`detection_control_history`**, on the model of SPEC-026's `triage_history`:

| Column | Type | Meaning |
|---|---|---|
| `history_id` | `bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY` | Its order. |
| `org_id` | `text NOT NULL` | The row's org. |
| `object_kind` | `text NOT NULL`, `CHECK (object_kind IN ('rule', 'suppression'))` | |
| `object_id` | `text NOT NULL` | The rule's id, or the suppression's in canonical form. |
| `field` | `text NOT NULL`, `CHECK (field IN ('enabled', 'created', 'expires_at', 'revoked_at'))` | |
| `old_value`, `new_value` | `text` | `true` or `false` for `enabled`; a time in ISO 8601 UTC otherwise; `NULL` for none. |
| `reason` | `text` | The rule state's reason at a change of `enabled`; `NULL` otherwise. |
| `changed_at` | `timestamptz NOT NULL` | The transaction's `now()`. |
| `changed_by_role` | `text NOT NULL` | `session_user`, the role that made the change. |

An index on `(org_id, object_kind, object_id, history_id)`.

**The triggers**, each with a function `cg_ingest_owner` owns:

- `alert_suppressions_guard`, `BEFORE INSERT OR UPDATE` `FOR EACH ROW` on `alert_suppressions`,
  its function's `search_path` `pg_catalog, pg_temp`, as SPEC-028's are:
  - on an insert, it sets `created_at` to `now()`, and `revoked_at` and `revoked_by` to `NULL`;
  - on an update, it refuses (`P0001`) any change to a column other than `expires_at`,
    `revoked_at` and `revoked_by`; any change to a row already revoked; any change to a row whose
    `expires_at` has passed; and an `expires_at` that has passed;
  - on a change of `revoked_at`, it sets `revoked_at` to `now()`.

  Postgres checks `NOT NULL` and `CHECK` after the `BEFORE` triggers, so the `CHECK` on
  `expires_at` reads the `created_at` the trigger set, whatever the insert sent. A revocation
  leaves `expires_at` as it is, which has not passed on an active row, so the guard admits it.
- `rule_states_guard`, `BEFORE INSERT OR UPDATE` `FOR EACH ROW` on `rule_states`: it sets
  `changed_at` to `now()`, and refuses (`P0001`) a change of `org_id` or `rule_id` and an update
  that leaves `enabled` as it was. Every write of a rule state therefore changes `enabled`, and the
  history below keeps each reason a state has had, with its change.
- `detection_control_history_record`, `AFTER INSERT OR UPDATE` `FOR EACH ROW` on `rule_states`
  and on `alert_suppressions`. Its function is `SECURITY DEFINER` with `search_path` `ingest,
  pg_temp`, as `triage_history_record` is (`services/ingest/src/db/migrations/0011_dashboard_rights.ts`).
  It writes one history row:
  - for a rule state's insert, or an update whose `enabled` changed (`IS DISTINCT FROM`);
  - for a suppression's insert, as `created`, its `new_value` the expiry;
  - for each of a suppression's `expires_at` and `revoked_at` whose value changed.
- `detection_control_history_write_once_row`, `BEFORE UPDATE OR DELETE` `FOR EACH ROW`, and
  `detection_control_history_no_truncate`, `BEFORE TRUNCATE` `FOR EACH STATEMENT`, on the
  history: refused with `P0001`, as `triage_history`'s are. They hold against a writer that goes
  through a runtime role, not against the owner, who can drop them.

**The grants.** The api's writes go to `cg_api` directly, and its reads through the existing
`cg_incident_reader`, as SPEC-026 §Data contracts §1 grants them:

| Table | `cg_api` | `cg_ingest` |
|---|---|---|
| `detection_rules` | `SELECT`, through `cg_incident_reader` | `SELECT`, `INSERT`, `UPDATE` |
| `rule_states` | `SELECT`, through `cg_incident_reader`; `INSERT (org_id, rule_id, enabled, reason, changed_by)`; `UPDATE (enabled, reason, changed_by)` | `SELECT` |
| `alert_suppressions` | `SELECT`, through `cg_incident_reader`; `INSERT (suppression_id, org_id, rule_id, agent_id, image, parent_image, src_ip, dst_ip, user_name, reason, created_by, expires_at)`; `UPDATE (expires_at, revoked_at, revoked_by)` | `SELECT` |
| `detection_control_history` | `SELECT`, through `cg_incident_reader` | none |
| `alerts` | unchanged: no `UPDATE` of the new columns | unchanged: `SELECT`, `INSERT` |

No role gets `DELETE` on a new table. Ingest cannot write a rule state or a suppression; the api
cannot write the catalog, the history, or an alert's suppression or matched attributes.

### 2. A suppression's conditions

A suppression names exactly one rule and one org: none matches the alerts of two rules, as the
threat model's Amendment 2026-12-15 (§4) asks. It applies to a match of its rule, in its org, when
every condition it sets holds for the match. With no condition set, it applies to every match of
its rule in its org. A condition
the rule's class does not carry is refused when the suppression is created (§Operational §4); on
the cycle's side such a condition never holds, so the alert is not suppressed.

| Condition | Value | Rule's class | Holds when |
|---|---|---|---|
| `agent_id` | an agent of the org | any | the alert's `agent_id` is that agent |
| `image` | a Win32 path, 1 to 1024 code points | 1007 | the event's `image_file_name` equals it, whole, case-insensitive |
| `parent_image` | a Win32 path, 1 to 1024 code points | 1007 | the parent image the cycle resolved for the event (SPEC-016 §Operational §1) equals it, whole, case-insensitive; an unresolved parent never matches |
| `src_ip` | an address, or a network in CIDR form, IPv4 or IPv6 | 4001, 3002 | the event's `src_ip` is that address or lies in that network |
| `dst_ip` | an address, or a network in CIDR form, IPv4 or IPv6 | 4001 | the event's `dst_ip` is that address or lies in that network |
| `user_name` | 1 to 256 code points | 3002 | the event's `user_name` equals it, whole, case-insensitive; the domain is not compared |

- **Case-insensitive** means both sides lowercased as the evaluator lowercases a rule's values
  (SPEC-015 §Data contracts).
- **A path or a user name** holds no C0 control character and no DEL, and is matched as given:
  no trimming, no wildcard, no prefix.
- **An address condition** is refused when a host bit of its network is set. An IPv4 network
  never matches an IPv6 address, nor the reverse; an empty or unreadable event address matches
  nothing. The events carry an IPv4-mapped address as IPv4 (ADR-0018 §4).
- **When several suppressions apply** to one match, the alert cites the earliest created, by
  `(created_at, suppression_id)`.

### 3. An alert's matched attributes

Each alert the cycle writes from this SPEC on carries `match_fields`, a JSON object of the
attributes of its source event that a condition can read, as the cycle saw them, so that an
alert's page can offer them as conditions. A key is absent when its value is empty or unknown.

| Rule's class | Keys |
|---|---|
| 1007 | `image`, `parent_image` |
| 4001 | `src_ip`, `dst_ip` |
| 3002 | `user_uid`, `src_ip` |

- **No user name.** A logon alert's `match_fields` holds the logon's SID, `user_uid`, and never
  its user name. The cycle reads the name from the event in memory to check a `user_name`
  condition, and does not persist it. No alert row names a user, as SPEC-030 §Operational §2
  states for every alert. An alert's page reads the name from the event while the event is kept
  (§5).
- **Identifiers and addresses.** A logon's SID and source address and a connection's two
  addresses are kept on the alert, which has no period in Postgres, past the event's own retention
  in ClickHouse: the threat model's R19 (*Open questions* 4).
- `agent_id` is the alert's own column. A class a later SPEC adds writes `{}` until a SPEC gives
  it keys.

### 4. The routes

Every route answers JSON, or `204` with no body where it says so, and sets `Cache-Control:
no-store`. Each follows SPEC-008's order of checks as SPEC-026 §Data contracts §3 states it: the
session (`401`), the role (`403`, with its `access.denied` row), the CSRF token on a mutation
(`403`), then the path's id, canonical or `404`, then the body, `.strict()` (`400`). A `:id` is
a canonical UUID; a `:rule_id` matches `^rule\.[a-z0-9_]+$`. A row of another org answers `404`.
A list takes `limit` (default 50, at most 200) and an opaque `cursor`, keyset over the order it
names, and answers `{ items, next_cursor }` (SPEC-009 NFR-009-001). The roles are
§Operational §1's.

#### Rules

| Route | Body or query | Answer |
|---|---|---|
| `GET /v1/rules` | `limit`, `cursor`; order `rule_id` | The loaded rules, each a rule object (§5). |
| `GET /v1/rules/:rule_id` | | The rule object, a rule no longer loaded included; `404` for a rule the catalog does not hold. |
| `POST /v1/rules/:rule_id/state` | `{ enabled, reason }`: `enabled` a boolean, `reason` 1 to 500 code points | `200` with the rule object; `404` for a rule the catalog does not hold; `409 state_unchanged`; `409 rule_not_loaded`. |

#### Suppressions

| Route | Body or query | Answer |
|---|---|---|
| `GET /v1/suppressions` | `rule_id`, `state` (`active`, `expired`, `revoked`), `limit`, `cursor`; order `(created_at, suppression_id)` descending | Suppression objects (§5). |
| `GET /v1/suppressions/:id` | | One suppression object. |
| `POST /v1/suppressions` | `{ rule_id, conditions, days, reason }`: `conditions` an object with any of §2's keys, `.strict()`; `days` an integer from 1 to 90; `reason` 1 to 500 code points | `201` with the suppression object; `400 unknown_rule`; `400 condition_not_applicable`; `400 unknown_agent`; `409 suppression_limit`. |
| `POST /v1/suppressions/:id/expiry` | `{ days }`, an integer from 1 to 90: the new expiry is `now() + days` | `200` with the suppression object; `400 expiry_out_of_range` when the new expiry is more than 90 days after the suppression's creation; `409 suppression_inactive`. |
| `POST /v1/suppressions/:id/revoke` | `{}` | `204`; `409 suppression_inactive`. |

#### Alerts

| Route | Body or query | Answer |
|---|---|---|
| `GET /v1/alerts` | As today, and `suppressed`: `exclude` (the default), `include` or `only`; another value is `400` | As today; each item gains `suppression_id`. |
| `GET /v1/alerts/:id` | | The alert detail object (§5). |

#### The history

| Route | Query | Answer |
|---|---|---|
| `GET /v1/detection-history` | `object_kind` (`rule`, `suppression`), `object_id`, `since`, `until`, `limit`, `cursor`; order `history_id` descending | Each row of the history, `org_id` aside. |

**Backward compatibility.** The alerts list's default leaves out suppressed alerts, of which no
database holds any before this SPEC's code: the list answers the same rows for every existing
database. `suppression_id` in the list's items and in an incident's alerts is additive.

### 5. The objects the routes answer

**A rule object:**

- `rule_id`, `title`, `level`, `severity_id`, `category`, `class_uid`, `cg_mitre`, `loaded`, from
  the catalog;
- `enabled`, the org's state, `true` without a row;
- `state`: `null` without a row, else `{ enabled, reason, changed_at, changed_by_email }`;
- `alerts_30d` and `suppressed_30d`: the org's alerts of the rule whose `created_at` is
  within the last 30 days by the database's clock, without and with a suppression. SPEC-033's
  coverage gives the same counts under the same names (its §Data contracts §5);
- `active_suppressions`: the count of the org's suppressions of the rule that are active.

**A suppression object:**

- `suppression_id`, `rule_id`, `rule_title`;
- `conditions`: the conditions set, keyed as in §2, an address condition as its network in CIDR
  form, `{}` for none;
- `withheld`: `["user_name"]` when the session's role is `viewer` and a `user_name` condition is
  set, whose value then reads `null`; `[]` otherwise;
- `reason`, `created_at`, `created_by_email`, `expires_at`, `revoked_at`, `revoked_by_email`;
- `state`: `revoked` when `revoked_at` is set, else `expired` when `expires_at` has passed by the
  database's clock, else `active`;
- `alerts_suppressed`: the count of alerts that cite it.

**An alert detail object:**

- the fields of the alerts list's item (SPEC-009's alert, with `revision` and `suppression_id`);
- `agent_id` and `source_events`;
- `match_fields` (§3), or `null`;
- `user_name`: for an alert of a rule of class 3002 and an admin's or an analyst's session, the
  user name of the logon event the alert cites, read from `cges_events` through the api's
  ClickHouse reader (ADR-0015's Amendment 2026-12-15) by the org and the event's id, `FINAL`, as
  the drill reads its events (`services/api/src/read/queries.ts`, `eventTimelineOf`), and of class
  3002. It is `null` when the event is no longer kept, for an alert of another class, and for a
  viewer;
- `withheld`: `["user_name"]` when the session's role is `viewer` and the alert's rule is of class
  3002, `[]` otherwise. A viewer reads the logon's SID in `match_fields.user_uid` (Manuel's a1);
- `suppression`: the suppression object it cites, or `null`.

An email is read from the api's `users` when the answer is built, as SPEC-026 §Operational §8
reads its emails; `null` for a user no longer in the org. A store that cannot answer, Postgres or
ClickHouse, answers `503`, as SPEC-009's Amendment 2026-10-14 states.

### 6. The audit vocabulary

Each new row has SPEC-008's columns (Amendment 2026-10-15, item 6). Its `detail` holds strings,
and never a condition's value or a reason's text: paths, addresses and user names are people
data, and a reason is free text (SPEC-026 §Data contracts §4's rule). A suppression's reason is
kept on its row, fixed for its life, and a rule state's reason on its row and in the owner's
history; the audit row names that row by its `target_id`.

| Action | Written by | `target_id` | `detail` |
|---|---|---|---|
| `suppression.create` | `POST /v1/suppressions` | the suppression | `{ rule_id, fields, expires_at }`: `fields` the names of its conditions, sorted, comma-separated, `""` for none |
| `suppression.expiry.change` | `/v1/suppressions/:id/expiry` | the suppression | `{ from, to }`, the two expiries |
| `suppression.revoke` | `/v1/suppressions/:id/revoke` | the suppression | `{ rule_id }` |
| `rule.disable`, `rule.enable` | `/v1/rules/:rule_id/state` | the rule's id | none |
| `audit.read` | `GET /v1/detection-history` | none | `{ view: "detection_history" }` and each filter the request gave, as SPEC-026 §4 writes it |

## Operational

### 1. The role of each capability

SPEC-026 §Operational §1's table gains these rows; its other rows stand:

| Capability | admin | analyst | viewer |
|---|---|---|---|
| Read the rules, their state and counts, and the suppressions | ✅ | ✅ | ✅, a `user_name` condition withheld |
| Read an alert's detail with its matched attributes | ✅ | ✅ | ✅, a user name withheld, its uid shown |
| Filter the alerts list by suppression | ✅ | ✅ | ✅ |
| Create a suppression, change its expiry, revoke it | ✅ | ❌ | ❌ |
| Disable or enable a rule for the org | ✅ | ❌ | ❌ |
| Read the controls' history | ✅ | ❌ | ❌ |

An analyst triages a suppressed alert as any other (SPEC-026 §Operational §6).

### 2. The cycle

`runDetectionCycle` (`services/ingest/src/detect/index.ts`) runs these steps; the ones marked new
are this SPEC's:

1. **The controls' read (new).** Once per cycle, on the service's pool, before the events are
   read, two statements, in `services/ingest/src/detect/controls.ts`
   (`readDetectionControls(config: DetectConfig): Promise<DetectionControls>`):
   - the org's disabled rules: `rule_states` where `org_id` is the cycle's and `enabled` is false;
   - the org's active suppressions: `revoked_at IS NULL AND expires_at > now()`, ordered by
     `(created_at, suppression_id)`, at most 1000. A suppression is active or not by the
     database's clock at that statement, never by an event's time.
2. **The events' read**, SPEC-030's (its §Data contracts §1), whose rows of class 3002 also carry
   `user_uid` and `user_name` for this SPEC (new). Neither enters the rule vocabulary nor a member
   a rule reads (SPEC-030 §Data contracts §2).
3. **The rules evaluated** are the loaded rules less the org's disabled ones (new).
4. **A match** is scored as today. The cycle takes the attributes of its source event that the
   conditions read (§Data contracts §2), a logon's user name among them, held in memory alone,
   and the first suppression of its rule, in the order read, whose conditions all hold
   (`findSuppression(controls: DetectionControls, ruleId: string, agentId: string, attributes:
   EventAttributes): Suppression | null`, new).
5. **The alert** is persisted as today, with `suppression_id` and `match_fields`, the attributes
   of §Data contracts §3 (new; `upsertAlert` gains the two arguments). The dedup key is SPEC-030's
   (its §Data contracts §10, under ADR-0012 §5), which this SPEC does not change.
6. **A new alert that a suppression marks** goes no further (new): it is not grouped, so no
   incident is created or grows, no notification is sent and no playbook runs. A new alert
   without one is grouped, notified and runs its playbooks as today.
7. **The cursor** advances as today.

The cycle's result gains `alertsSuppressed`, the alerts written with a suppression;
`alertsWritten` counts every alert written, suppressed or not. Both count inserted rows: a match
that its `dedup_key` collapses into an alert already written writes nothing (`upsertAlert`
answers `null`, `services/ingest/src/detect/alerts.ts:73`) and counts in neither.

**Failures.** A failure of the controls' read throws out of the cycle before any event is
evaluated: the cursor does not move, the driver logs `detect_driver_pass_error`, and the next pass
reads the same events. A cycle never evaluates without the org's controls. When the read returns
1000 suppressions, the cycle logs `detect_suppressions_capped` with the org, and the suppressions
past the thousandth do not apply in that cycle: their matches alert. Only a writer that bypassed
the api's cap of 500 (§4) reaches it.

**When a change applies.** A suppression, an expiry, a revocation or a rule state applies from
the next cycle that starts after its transaction commits. The driver starts a cycle per org
every `INGEST_DETECT_INTERVAL_MS`, or at once while an org drains (SPEC-018 Amendment
2026-12-07).

**Its cost.** Two statements per cycle per org, each on an index: the state's primary key and
the active suppressions' partial index. In memory, the suppressions are grouped by rule, and each
match is checked against its own rule's list alone. Each condition is a string comparison or a
network test with Node's `net.BlockList`, so no dependency is added. The work added to a cycle is
bounded by its matches times the active suppressions of their rules, under 1000 each. The alert's
insert carries two more values. This is not measured. The implementation measures one cycle of
1000 events, with 500 active suppressions and without, on the development host, and records both
times in its handoff.

### 3. The rule catalog at ingest's start

After its migrations and before its listeners open, ingest writes the catalog in one transaction,
from the rules it loaded (`services/ingest/src/server.ts:106`), in
`services/ingest/src/detect/catalog.ts` (`recordRuleCatalog(pool: pg.Pool, rules: readonly
SigmaRule[]): Promise<void>`):

- each loaded rule is upserted with its fields, `loaded = true` and `last_loaded_at = now()`;
- every other row is set `loaded = false`, its times unchanged.

With the off-switch (`INGEST_DETECT_INTERVAL_MS=0`) no rule is loaded, and every row is set
`loaded = false`. A failure of the write stops the start, as a failure to load the CA does. The
tests' and the marquee's explicit cycles do not write the catalog.

### 4. A suppression's life

- **Creation**, by an admin, in one transaction, under a transaction-level advisory lock keyed
  on the org:
  1. The rule is in the catalog and loaded, else `400 unknown_rule`.
  2. Each condition belongs to the rule's class (§Data contracts §2), else
     `400 condition_not_applicable`.
  3. An `agent_id` names an agent of the org, else `400 unknown_agent`.
  4. The org holds fewer than 500 active suppressions, else `409 suppression_limit`.
  5. The insert, with `expires_at = now() + days`, by the database's clock.
  6. `suppression.create`. A failure of the audit row rolls the insert back and answers `503`,
     as SPEC-026 §Operational §6 does.
- **An expiry change**, by an admin, of an active suppression: `expires_at = now() + days`, no
  later than 90 days after the suppression's creation (`400 expiry_out_of_range`, and the
  `CHECK` refuses it); `suppression.expiry.change`. It shortens a suppression, or lengthens it
  within its 90 days. An expired or revoked suppression is never renewed
  (`409 suppression_inactive`, and the trigger refuses it), and none outlives its 90 days: an
  admin who still needs it creates a new one, with its own reason and record (Decision record 8),
  as the threat model's Amendment 2026-12-15 (§4, *Tampering*) states it.
- **A revocation**, by an admin, of an active suppression: `revoked_at` at the database's time,
  once; `suppression.revoke`. An expired or revoked one answers `409 suppression_inactive`.
- **Conditions and reason are fixed.** To change them, an admin revokes the suppression and
  creates another. The alerts that cite it were suppressed under the conditions it holds.
- **Nothing is retroactive.** A creation changes no alert already written, and an expiry or a
  revocation unmarks none: a suppressed alert keeps its `suppression_id`, and is not grouped
  afterwards.
- **The dedup bucket.** The first match of a 5-minute dedup bucket decides (ADR-0012 §5). A
  suppressed alert holds its key, so a match later in that bucket after a revocation writes
  nothing. An unsuppressed alert holds it in the same way, so a match later in the bucket after a
  creation writes nothing. Either effect lasts at most the rest of one bucket.
- **A suppressed alert is an alert.** It is listed with `suppressed=include` or `only`, triaged
  as any other, and counted apart on the Rules page.

### 5. A rule's state

- An admin disables or enables a rule for the org with a reason, in one transaction with its
  `rule.disable` or `rule.enable` row, under the state row's lock. The same state as the current
  one answers `409 state_unchanged`; a rule the catalog holds but did not load at the last start
  answers `409 rule_not_loaded`. A failure of the audit row answers `503` and changes nothing.
- A rule's state outlives its loading: the state of a rule a later start no longer loads stays as
  it was, no route changes it meanwhile, and it applies again when a start loads the rule, whose
  state an admin can then change.
- **A disabled rule is not evaluated** for the org from the next cycle (§2). No alert is stored
  for what it would have matched.
- The events read while it is disabled are never evaluated by it, even after it is enabled again:
  the cursor does not wait for a rule. This is what sets a disable apart from a suppression
  without conditions, which stores every match. The dashboard says so before a disable.
- A rule's content is unchanged: it comes from the image (R8).

### 6. Notifications and playbooks

SPEC-014's email, the webhook of the v1 notification SPEC (`INGEST_NOTIFY_WEBHOOK_URL`, Manuel's
question 1) and SPEC-022's playbooks fire on an incident's creation. A suppressed alert creates
no incident and joins none, so none of them fires for it. A notifier that a later SPEC fires per
alert skips an alert with a `suppression_id`.

### 7. The dashboard

The pages follow SPEC-026 §Operational §9: a page's server reads forward the session cookie
alone; a mutation is a route handler under `/api/` with the same-origin check, the CSRF cookie
sent as `x-csrf-token`, `X-Forwarded-For` passed through, a 16 KiB body limit and `Cache-Control:
no-store`. The role read from `GET /v1/auth/session` shows or hides a control; the api's checks
decide.

- **The navigation** gains *Rules*, for every role.
- **`/rules`**, for every role (`dashboard/app/rules/page.tsx`). One row per loaded rule: its
  title and id, its level, its category, its ATT&CK tactics and techniques, its state, its two
  30-day counts and its active suppressions. For an admin, each row has a state control. A
  disable asks for a reason and states that detection stops for the rule in the org, and that
  the events received while it is disabled are never evaluated by it.
- **`/rules/[id]`**, for every role (`dashboard/app/rules/[id]/page.tsx`). The rule's fields and
  state, then its suppressions, filtered by state, each with its conditions, reason, author,
  expiry and count. For an admin: each active suppression's expiry and revocation controls, and
  a *New suppression* form that offers the conditions of the rule's class alone.
- **`/alerts/[id]`**, for every role (`dashboard/app/alerts/[id]/page.tsx`). The alert's fields,
  its status control for an admin or an analyst, its matched attributes, and its suppression
  with a link to its rule's page and, for an admin, its revocation. For an admin, on an alert
  without a suppression whose rule is loaded, a *Suppress similar alerts* form:
  - each matched attribute and the agent is a condition, prefilled from the alert and checked;
    an address can be widened to a network. For a logon alert, the user name is prefilled from
    the answer's `user_name`, and typed by the admin when the event is no longer kept;
  - `days` defaults to 30, from 1 to 90, and a reason is required;
  - unchecking every condition asks to confirm that every alert of the rule in the org will be
    suppressed;
  - the form states that the alert shown is unchanged, and that the suppression applies from the
    next detection cycle.
- **`/alerts`** gains the suppression filter: hidden by default, included, or only. A suppressed
  row carries a *Suppressed* badge, and each alert's title links to its page, as do the alerts of
  an incident's page.
- **`/audit`** gains a third view for admins: the controls' history, with its filters and pages.
- **The handlers**: `dashboard/app/api/suppressions/route.ts`,
  `dashboard/app/api/suppressions/[id]/expiry/route.ts`,
  `dashboard/app/api/suppressions/[id]/revoke/route.ts` and
  `dashboard/app/api/rules/[id]/state/route.ts`.

### 8. No new deployment configuration

No environment variable, setting or port is added. The 90 days, the cap of 500 active
suppressions per org, the cycle's read of at most 1000, and the counts' 30 days are constants of
the code. No Valkey key is added.

### 9. The documents

`docs/operations/data-protection.md` changes through the runbooks' branch and pull request, which
`deploy-ci` reads, before the release, as SPEC-026's *Out of scope* routes its runbooks. Its rows
change as follows:

- `ingest.alerts`: the matched attributes, which are image paths, addresses, and a logon's SID,
  never its user name.
- New rows for the new tables: the suppressions with their conditions and reasons, the rule
  states with their reasons, the catalog and the history.
- `cg_ingest`'s and `cg_api`'s rights, and what a user of each role reads.
- The retention row: the new tables are kept without a period, as the other tables are.

No other runbook changes.

## Security considerations

- **Who can blind detection.** An admin alone, through the api, each change in one transaction
  with its `audit_log` row and in the owner's history. A disable stores nothing. A suppression
  stores every match and lasts at most 90 days after its creation, which the database enforces.
- **What a compromised api can now do**, beyond ADR-0022's Amendment 2026-11-20:
  - suppress every rule's alerts in an org, one suppression per rule, each for at most 90 days
    and created again when it ends, so that no incident, notification or playbook follows them;
    the alerts are still stored, listed and counted;
  - disable every rule in an org, so that detection writes nothing for it until a rule is enabled
    again, the events read meanwhile never evaluated by that rule.
  - Each change is kept in the owner's history, with its time and the role that made it, whether
    or not the api writes its `audit_log` row; the admin a change names is the api's to write, on
    the row and in `audit_log`. The api cannot delete a suppression, a rule state or a history
    row, cannot set the time of a creation, a revocation or a change of state, sets no expiry past
    90 days after a creation, and cannot change an alert's suppression or matched attributes.
- **Evasion.** An attacker who learns a suppression can shape activity to fit it. A path
  condition is exact, so it requires the attacker's binary at that path. An `agent_id` condition
  covers the rule on that host, and a suppression without conditions covers the rule on every
  host. The Rules page shows each active suppression's scope, and the suppressed alerts stay
  listed.
- **The server's time decides.** Whether a suppression applies is judged by the database's clock
  at the cycle's read, never by an event's time, which the agent sets (R9).
- **People data** (the threat model's §4 *Information Disclosure* addition and R19, Amendment
  2026-12-15, which name these records):
  - `match_fields` copies image paths, addresses and a logon's SID into Postgres, kept without a
    period as alerts are, past the events' own retention in ClickHouse (*Open questions* 4). It
    holds no user name: an alert's page reads the name from the event while the event is kept.
  - A `user_name` condition holds a name, kept without a period with its suppression, since the
    condition is the name. A viewer never reads it, nor an alert's user name (Manuel's a1).
  - The audit rows hold no condition's value and no reason. A reason is free text an admin
    writes, shown to every role.
  - Authors' emails are shown to every role, as an incident's assignee is (SPEC-026, Manuel's
    choice of 2026-11-20, question 13).
- **The api's reach.** For these routes it reads one logon event per alert page, of class 3002,
  through the reader ADR-0015's Amendment 2026-12-15 widens, and no other ClickHouse row. No grant
  reaches `ca`.

## Acceptance criteria

The ingest criteria are vitest tests of `services/ingest` (testcontainers), named
`suppress_ac_NNN` in files `suppress-ac-NNN-<slug>.test.ts`; the api's are vitest tests of
`services/api`, named `suppressapi_ac_NNN` in files `suppressapi-ac-NNN-<slug>.test.ts`; the
grants' are the api's deploy_ac_004 test (SPEC-023); the dashboard's are its vitest tests, named
`suppressdash_ac_NNN` in files `dashboard/test/suppressdash-ac-NNN-<slug>.test.ts(x)`, a prefix
of their own so that another v1 SPEC's dashboard criteria do not collide with them.

- **suppress_ac_001 (a suppressed match goes no further;
  `services/ingest/test/suppress-ac-001-suppressed-alert.test.ts`).** Org O holds an active
  suppression of rule R with `agent_id` A. A cycle reads an event of A and one of agent B, both
  matching R. Afterwards:
  - two alerts exist; A's carries the suppression's id and its matched attributes, and B's carries
    `NULL` and its own;
  - for a logon rule's match suppressed by a `user_name` condition, the alert's `match_fields`
    holds the SID and no user name;
  - one incident exists, holding B's alert alone;
  - the notifier and the playbook runner were called once each, for B's incident;
  - the result reads `alertsWritten` 2 and `alertsSuppressed` 1, and the cursor is past both
    events.
- **suppress_ac_002 (the conditions; `suppress-ac-002-matcher.test.ts`).** `findSuppression`,
  over a table of cases, finds the suppression for:
  - an image equal but for case;
  - a source address inside an IPv4 /24 and inside an IPv6 /64;
  - a user name equal but for case;
  - a suppression of two conditions that both hold;
  - a suppression without conditions, for every match of its rule.

  It finds none for:
  - the same file name in another directory;
  - an unresolved parent;
  - an address outside the network, an IPv4 network against an IPv6 address, and an empty
    address;
  - a `dst_ip` condition against a logon's event;
  - one of two conditions false;
  - another rule's suppression.

  Of two that apply, it returns the earliest created.
- **suppress_ac_003 (activity is the server's, and nothing is retroactive;
  `suppress-ac-003-activity.test.ts`).**
  - An expired, a revoked and another org's suppression do not apply. An event timed before a
    suppression's creation and read after it is suppressed, and an event timed within a revoked
    suppression's life and read after its revocation is not.
  - A suppression created between two cycles applies from the second.
  - A revocation unmarks no alert, and an alert written before a creation stays unmarked and in
    its incident.
- **suppress_ac_004 (a disabled rule; `suppress-ac-004-rule-state.test.ts`).** Rules R and S are
  loaded, and R is disabled for org O.
  - A cycle of O over events that match both writes S's alert alone; a cycle of org P over the
    same writes both.
  - After R is enabled for O, the next cycle writes R's alerts for the events it reads, and none
    for the events read while R was disabled.
- **suppress_ac_005 (the controls' read; `suppress-ac-005-controls-read.test.ts`).**
  - A cycle runs exactly two statements on the controls.
  - When that read fails, the cycle throws before evaluating any event, and the cursor is
    unchanged.
  - With 1001 active suppressions, the cycle applies the earliest 1000 and logs
    `detect_suppressions_capped`.
- **suppress_ac_006 (the catalog; `suppress-ac-006-rule-catalog.test.ts`).**
  - A start with N rules leaves N rows loaded, each with its title, level, severity, category,
    class and `cg_mitre`.
  - A second start without one of them leaves that row `loaded = false` with its
    `last_loaded_at` unchanged, and advances the others'.
  - A start with the off-switch leaves no row loaded.
  - A failure of the catalog's write stops the start.
- **suppress_ac_007 (the migration; `services/ingest/test/migration-0013-detection-controls.test.ts`).**
  - An expiry more than 90 days after the creation is refused, at the insert and at an update,
    and so is a suppression without a reason.
  - The times are the database's, whatever an insert or an update sends: an insert that sends a
    `created_at` 100 days back with an expiry 30 days ahead is stored with the database's
    `created_at`.
  - A revocation is set once, and a revocation that leaves `expires_at` untouched passes on an
    active suppression.
  - An expiry change or a revocation of an expired or revoked suppression is refused, and so is an
    update that sets an `expires_at` already passed, and a change of a condition, of the reason or
    of the rule.
  - An update of a rule state that leaves `enabled` as it was is refused, and so is a change of
    its `org_id` or `rule_id`.
  - Each change writes its history row, with its `changed_by_role`, and the history refuses an
    update, a delete and a truncate.
  - The migration run twice changes nothing.
- **suppressapi_ac_001 (the roles; blocks CI; `suppressapi-ac-001-roles.test.ts`).** For each
  route of §Data contracts §4 and each of the three roles, a request with a valid session and
  CSRF token answers as §Operational §1 says. A capability the role lacks answers `403`, writes
  an `access.denied` row and changes nothing; each route answers `401` without a session, and
  each mutation `403` without the CSRF token.
- **suppressapi_ac_002 (a creation; `suppressapi-ac-002-create.test.ts`).**
  - A creation answers `201`, with `expires_at` equal to the database's time plus `days`.
  - `days` 0 or 91, an unknown key, an address with a host bit set, and a path with a control
    character answer `400`.
  - A condition of another class answers `400 condition_not_applicable`; a rule not loaded,
    `400 unknown_rule`; another org's agent, `400 unknown_agent`; the org's 501st active
    suppression, `409 suppression_limit`.
  - `suppression.create` holds the rule, the fields' names and the expiry, and no condition's
    value and no reason. When that row cannot be written, the answer is `503` and no suppression
    exists.
- **suppressapi_ac_003 (an expiry change and a revocation;
  `suppressapi-ac-003-expiry-revoke.test.ts`).**
  - An expiry change answers `200` with the new expiry and its row `{ from, to }`; one whose new
    expiry falls more than 90 days after the creation answers `400 expiry_out_of_range`, the
    suppression unchanged.
  - A revocation answers `204`, stores the database's time, and writes `suppression.revoke`.
  - Each of them, on an expired or a revoked suppression, answers `409 suppression_inactive`.
- **suppressapi_ac_004 (the suppressions read; `suppressapi-ac-004-suppressions-read.test.ts`).**
  - The list filters by rule and by state, and pages 205 suppressions as 200 and 5.
  - Each object carries its state, its authors' emails and its count of alerts.
  - A viewer reads a `user_name` condition as `null`, with `withheld` `["user_name"]`, and an
    analyst reads its value.
- **suppressapi_ac_005 (the rules; `suppressapi-ac-005-rules.test.ts`).**
  - The list holds the loaded rules alone, each with the catalog's fields.
  - The 30-day counts leave out an alert created 31 days ago and count a suppressed alert apart.
    `active_suppressions` leaves out an expired and a revoked one.
  - An admin's disable answers `200` and writes `rule.disable` and a history row; the same state
    again answers `409 state_unchanged`; a rule not loaded, `409 rule_not_loaded`; an unknown
    one, `404`.
- **suppressapi_ac_006 (the alerts; `suppressapi-ac-006-alerts.test.ts`).**
  - The list leaves out a suppressed alert by default; `include` holds both, and `only` the
    suppressed one; `suppressed=yes` answers `400`.
  - Each item carries `suppression_id`.
  - `GET /v1/alerts/:id` answers the alert's matched attributes and its suppression. For a logon
    alert, an analyst reads `user_name` from the event, and `null` once the event is deleted; a
    viewer reads `user_uid`, `user_name` `null` and `withheld` `["user_name"]`. Another org's
    alert answers `404`.
- **suppressapi_ac_007 (the history; `suppressapi-ac-007-detection-history.test.ts`).**
  - The history answers an admin alone, filters by object, and pages.
  - Each request writes `audit.read` with its filters before it answers; when that row cannot be
    written, the answer is `503` with no rows.
- **deploy_ac_004, its rows for this SPEC (`services/api/test/deploy-ac-004-005-postgres.test.ts`).**
  - As `cg_api`, the rights of §Data contracts §1 are allowed, and refused beyond them: an
    `UPDATE` of a suppression's `image`, `reason` or `rule_id`; an `UPDATE` of a rule state's
    `org_id`; a write of the catalog or of the history; an `UPDATE` of an alert's
    `suppression_id` or `match_fields`; a `DELETE` of any new table's row.
  - As `cg_ingest`, `SELECT` on the suppressions and the rule states is allowed, and their
    `INSERT` and `UPDATE` refused.
  - A suppression created as `cg_api` writes a history row whose `changed_by_role` is `cg_api`.
  - Each new table is owned by `cg_ingest_owner`.
- **suppressdash_ac_001 (the Rules page; `suppressdash-ac-001-rules.test.tsx`).**
  - Every role's navigation shows *Rules*. `/rules` shows each rule's title, id, level, tactics,
    techniques, state, counts and active suppressions.
  - The state control is an admin's alone, and a disable asks for a reason and shows its warning.
- **suppressdash_ac_002 (a rule's page; `suppressdash-ac-002-rule-page.test.tsx`).**
  - It lists the rule's suppressions with their conditions, reason, author, expiry and count.
  - An admin has the expiry and revocation controls and the form, which offers the rule's class's
    conditions alone; an analyst and a viewer have none.
  - A viewer sees a `user_name` condition as withheld.
- **suppressdash_ac_003 (an alert's page and the list;
  `suppressdash-ac-003-alert-page.test.tsx`).**
  - The page shows the matched attributes and the suppression.
  - An admin's form is prefilled with every matched attribute and the agent, checked; with none
    checked, it asks for the confirmation. No other role sees the form, and a viewer sees no user
    name.
  - `/alerts` hides a suppressed alert by default, and its filter shows it with its badge.
- **suppressdash_ac_004 (the mutations' path; `suppressdash-ac-004-mutations.test.ts`).** Each of
  §Operational §7's four handlers refuses a cross-site request, forwards the CSRF cookie as
  `x-csrf-token` and `X-Forwarded-For`, and answers `no-store`, as dash_ac_009 asks of SPEC-026's.
- **suppressdash_ac_005 (the history view; `suppressdash-ac-005-history.test.tsx`).** `/audit`
  shows the controls' history to an admin, with its filters and pages, and no other role reaches
  it.

All run in `ts-ci`. Before the code, each criterion's test is run against the tree without it and
seen failing for the missing behaviour (CLAUDE.md compensating control 1). The change that lands
suppress_ac_001 to suppress_ac_007 changes `services/ingest/src/detect/` and the `alerts` schema,
so it passes the elevated gate (CLAUDE.md compensating control 4).

## Test scenarios

- **SC-031-001, a noisy administration tool.** An admin opens an alert of a process rule raised
  by an IT tool on one host. They suppress similar alerts for 30 days, by the tool's path and the
  host. The next runs of the tool are stored as suppressed alerts, open no incident and send no
  email, and the Rules page counts them apart. Realised by suppress_ac_001, suppressapi_ac_002 and
  suppressdash_ac_003.
- **SC-031-002, the suppression ends.** The admin revokes it; the tool's next alert opens an
  incident and notifies. Realised by suppress_ac_003 and suppressapi_ac_003.
- **SC-031-003, a rule that does not fit the org.** An admin disables a logon rule with a reason;
  the Rules page shows it disabled, and the history records the change and its role. Realised by
  suppress_ac_004 and suppressapi_ac_005.
- **SC-031-004, who muted it.** An admin reads the controls' history and the audit log, and the
  read is recorded. Realised by suppressapi_ac_007.

## Risks

| Risk | Mitigation |
|---|---|
| A suppression too broad hides an attack | One rule per suppression; the narrowest suppression is the default of the alert's form; a suppression without conditions needs a confirmation; every suppressed alert is stored, listed and counted; 90 days at most after its creation |
| A disable leaves a rule blind with nothing stored | The admin's alone, with a reason, audited, in the owner's history, shown on the Rules page with its warning; a suppression without conditions is the stored alternative (*Open questions* 1) |
| A compromised api blinds detection | Bounded by the database's triggers and grants; recorded in the owner's history; accepted by Manuel's ratification of ADR-0022's amendment on 2026-12-16 (*Effect on other documents*) |
| The rest of a 5-minute bucket after a revocation writes nothing | At most one bucket; the suppressed alert of that bucket is listed (§Operational §4) |
| An org piles up suppressions | 500 active per org; the cycle reads at most 1000 and logs beyond |
| People data copied into Postgres | No user name in an alert's row; viewer withholding; no values in audit rows; retention at roadmap step 9 (*Open questions* 4; the threat model's R19) |
| The new indexes on `alerts` lock writes while the migration builds them | In the bundle the `ingest-migrate` one-shot runs it before ingest and the api start (`deploy/docker/docker-compose.yml`, `depends_on`), and at an upgrade with both stopped (`docs/operations/upgrade.md`, *Run the migrations with the writers stopped*). Where `INGEST_RUN_MIGRATIONS` is `true`, ingest runs it at its start before its driver, and an api left running waits behind the builds to change an alert's status. `CREATE INDEX CONCURRENTLY` cannot run in the migrations' transaction |

## Open questions

1. **A disable bounded in time, or storing its matches.** As specified, a disable has no expiry and
   stores nothing, where a suppression lasts at most 90 days and stores every match. It is the
   security posture, so the choice is Manuel's. Recommendation: keep it as specified, for a rule
   that does not apply to the org, with the Rules page's warning, the reason and the history; a
   temporary mute is a suppression without conditions. Reopen: Manuel's reading of this SPEC, or a
   buyer's security lead asking for bounded disables.
2. **Wildcards or a directory prefix in a path condition.** Exact paths do not cover an install
   directory that carries a version. Reopen: field feedback that they do not suffice.
3. **A logon's domain.** `user_name` matches in any domain. Reopen: a deployment where two
   domains share an account name.
4. **The retention of the matched attributes, the suppressions, the rule states and the
   history.** Kept without a period, as `audit_log` and the alerts are; a period would be a
   setting of the deployment, which is Manuel's. Reopen: roadmap step 9's retention and erasure
   position, or a buyer's requirement.
5. **Conditions over the wave-2 rules.** The aggregations and the join of a connection to its
   process carry other fields, the connection's image among them. Reopen: the wave-2 contract.
6. **A retroactive action.** Closing, in one step, the alerts already written that a new
   suppression would have matched. Reopen: analysts' feedback after v1.

## Decision record

Proposed by Claude Code on 2026-12-15, on Manuel's decisions of that day. Each entry names what
was chosen, and the alternative discarded with its reason.

1. **The tables in ingest's schema, written by the api through column grants.** Discarded: tables
   in the api's schema that ingest reads. An alert references its suppression, and no foreign key
   crosses the schemas (SPEC-026 Decision record 10). Discarded: Valkey, which is neither backed
   up nor restored.
2. **A suppressed alert marked by `suppression_id`, its status unchanged.** Discarded: a status
   `suppressed`, which would mix a detection outcome with the triage state, its transitions
   (SPEC-026 §Operational §6) and its history.
3. **The check after scoring and before the persist, skipping grouping and what follows it.**
   Discarded: dropping the match, which Manuel excluded. Discarded: checking at grouping, which
   would leave the alert unmarked.
4. **The controls read once per cycle.** Discarded: a read per match, a statement per alert.
   Discarded: a cache in the process, which needs an invalidation channel from the api that does
   not exist.
5. **Activity judged by the database's clock at the cycle's read.** Discarded: the event's time,
   which the agent sets (R9), so that a compromised agent could time its events into a
   suppression's life.
6. **Path conditions exact.** Discarded: `endswith` on a file name, which a binary of the same
   name in a directory the attacker writes would meet.
7. **Conditions and reason fixed; only the expiry changes.** Discarded: editable conditions, which
   would falsify what the alerts that cite a suppression were suppressed under.
8. **At most 90 days after the creation, enforced by a `CHECK` on the database's time of the
   insert.** That is Manuel's "max 90 days" read literally: an admin who still needs one creates
   it again, with a fresh reason and its own record. Discarded: 90 days from each write,
   renewable, under which one suppression could last without end on the reason it was created
   with. Discarded: a check in the api alone, which a compromised api would skip.
9. **A rule's disable per org, without an expiry, storing nothing**, proposed with the v1
   controls for a rule that does not apply to an org. Whether it is bounded instead is Manuel's
   (*Open questions* 1).
10. **An owner-held history of the controls**, on the model of ADR-0022's Amendment 2026-11-20,
    item 3. Discarded: `audit_log` alone, which a compromised api can leave unwritten.
11. **The catalog written by ingest at its start.** Discarded: the api parsing the rules itself,
    a second parser that can drift from ingest's. Discarded: an internal route from the api to
    ingest, a new channel.
12. **A suppression without conditions allowed**, behind a confirmation. Discarded: at least one
    condition, which would leave a disable, which stores nothing, as the only way to quiet a whole
    rule.
13. **The matched attributes stored on the alert, a logon's user name excepted.** Discarded:
    reading them all from ClickHouse at the alert's page. That read would resolve the parent
    again, and fails once the event's retention has passed. Discarded: storing the user name too,
    which would keep a name in Postgres past its logon's retention (the threat model's R19). The
    name alone is read from the event, while it is kept.
14. **The dedup key unchanged**: SPEC-030's per class (its §Data contracts §10, under ADR-0012
    §5). Discarded: a key of its own for a suppressed alert, which changes an ADR's decision for a
    residual of at most 5 minutes.
15. **500 active suppressions per org, and a cycle's read of at most 1000.** Discarded: no cap,
    which leaves the cycle's memory and work to the writer.
16. **A viewer reads no user name** (Manuel's a1), in a condition or in an alert's attributes.
    Authors' emails reach every role, as an incident's assignee does (SPEC-026). Discarded:
    withholding emails from viewers, a rule no decision asks for.
17. **The dashboard's criteria under a prefix of their own.** Discarded: SPEC-026's `dash_ac_`
    numbering, which the other v1 SPECs extend at the same time.

## Effect on other documents

**Ratified by Manuel**, each on the date it gives, before this SPEC's code lands:

- **ADR-0022, Amendment 2026-12-15 (SPEC-031): the api's rights for the detection
  controls**, ratified on 2026-12-16 ("sí a los dos, ratifico ADR-0022 y la variable"). The list of the Amendment 2026-11-20 gains an item 5:
  - On ingest's `alert_suppressions`: `SELECT`; `INSERT` of its columns but its creation time and
    its revocation (`created_at`, `revoked_at`, `revoked_by`); `UPDATE` of its expiry and its
    revocation alone. On `rule_states`: `SELECT`; `INSERT` and `UPDATE` of a rule's state for an
    org, with its reason and author. Triggers held by ingest's owner role set the time of each
    creation, revocation and change of state, refuse any other change, and record each change in
    a history the api reads and cannot change; constraints the database holds whatever the writer
    require a reason and bound a suppression's expiry to 90 days after its creation.
  - `SELECT` on ingest's catalog of loaded rules and on that history.
  - With them an admin suppresses a rule's alerts, stored and not grouped, and disables a rule
    for the org. Each change commits with its `audit_log` row.

  Its *What a compromised api can now do* gains this SPEC's §Security considerations' two items.
- **The threat model's Amendment 2026-12-15**, ratified on 2026-12-15 ("sí, ratifico todo,
  adelante con el código"). Its text is not
  this SPEC's to change. This SPEC meets, as they are written, its §3 *Repudiation* and
  *Elevation of Privilege* additions (each change's audit row holds no condition's value and no
  reason, §Data contracts §6; the routes are an admin's, §Operational §1), its §4 *Tampering*
  additions (the reason and the 90 days are constraints the database holds, §Data contracts §1;
  one rule per suppression, §2; the mark withholds the incident, the notification and the
  playbooks, §Operational §2, §6; a rule's state, with a reason, recorded and shown, §Operational
  §5), its R3 line and its *What a compromised api adds*:
  - the life of a suppression: at most 90 days after its creation, which no change of expiry
    passes and no expired or revoked one renews, another created when it ends, without end, each
    with its own reason and record (§Operational §4, Decision record 8);
  - its §4 *Information Disclosure* addition and R19: an alert keeps a logon's SID and source
    address, a connection's addresses and a process's image paths, and no user name (§Data
    contracts §3), which an alert's page reads from the event, for an admin and an analyst alone
    (§Data contracts §5).

**The other v1 drafts of this review**, Claude Code's, which this SPEC meets as they are written:

- **SPEC-030**, whose §Data contracts §1 and §2, §Operational §2 and §Security considerations
  state what this SPEC adds to the cycle's read, a logon's `user_uid` and `user_name` outside the
  rule vocabulary, and to an alert, its matched attributes and never a name.
- **SPEC-033**, which reads this SPEC's catalog, rule states and mark (its §Data contracts §5),
  its counts named as this SPEC's rule object names them (§Data contracts §5).

**Claude Code's, with this SPEC's code:** the amendments by scope of *Depends on*, each summarised
in the SPEC catalog. SPEC-014 and SPEC-022 are unchanged: their trigger is an incident's creation.

## Amendment 2026-12-16: a creation serialized by its isolation

**What surfaced it.** The code of §Operational §4. A creation "under a transaction-level advisory
lock keyed on the org" runs as `cg_api`, and no runtime role takes an advisory lock: SPEC-023's
Amendment 2026-10-25, item 2, revokes from `PUBLIC` the `EXECUTE` privilege on the sixteen
advisory-lock functions that take a lock and grants it to the owner roles alone (debt #122), and
deploy_ac_004 asserts that neither runtime role takes one
(`services/api/test/deploy-ac-004-005-postgres.test.ts`, "neither runtime role takes an advisory
lock; the owner roles do"). Granting `cg_api` a lock function again would give it every advisory
key, the migrations' among them, which that amendment took away.

**The amendment.** §Operational §4's creation runs in one transaction at the `SERIALIZABLE`
isolation level, in place of the advisory lock; its checks, their order and their answers are
unchanged.

- Two creations of one org that both read its count of active suppressions and both insert cannot
  both commit: Postgres fails one of them with SQLSTATE `40001`, and it changes nothing.
- The api runs a creation that fails so again, in a transaction of its own that reads the count
  again, three times in all, and answers `503` when the third fails so.
- The cap of 500 active suppressions holds for every creation that commits, as it does under the
  lock. What differs is that a creation is never kept waiting by another: under contention it can
  answer `503`, an admin's request that the dashboard reports as the service's unavailability.

**Effect.** §Operational §4's *Creation* reads with this isolation. §Data contracts §1's grants,
§4 and §6 are unchanged, no right is added, and SPEC-023's revocation stands. suppressapi_ac_002
gains a case: five creations sent at once for an org holding 499 active suppressions answer one
`201` and four `409 suppression_limit`, and the org then holds 500
(`services/api/test/suppressapi-ac-002-create.test.ts`). Backward-compatible: no route, body or
answer changes.

## References

- [ADR-0022](../adr/0022-single-node-production-deployment.md): §4, its Amendment 2026-11-20.
- [ADR-0012](../adr/0012-normalize-before-correlate-pipeline.md): §5, §6, its Amendment 2026-06-07.
- [ADR-0015](../adr/0015-readonly-clickhouse-reader-in-api.md): its Amendment 2026-12-15, items 1 and 4.
- [ADR-0005](../adr/0005-detection-rules-and-ml-in-parallel.md), [ADR-0018](../adr/0018-cges-network-activity-v0-1.md), [ADR-0019](../adr/0019-cges-authentication-v0-1.md).
- [SPEC-006](SPEC-006-detection-mvp.md), [SPEC-007](SPEC-007-incident-grouping-mvp.md), [SPEC-009](SPEC-009-read-slice.md), [SPEC-014](SPEC-014-incident-notification.md), [SPEC-015](SPEC-015-detection-evaluator-generalization.md), [SPEC-016](SPEC-016-detection-rule-set-v1.md), [SPEC-018](SPEC-018-detection-read-model-arrival-cursor.md), [SPEC-022](SPEC-022-soar-mvp-playbooks.md), [SPEC-023](SPEC-023-production-deployment.md), [SPEC-026](SPEC-026-dashboard-users-agents-triage-audit.md).
- [SPEC-030](SPEC-030-detection-network-logon-and-process-pack.md), [SPEC-033](SPEC-033-soc-overview-coverage-kpis-report.md).
- [Threat model](../security/threat-model.md): §4, R3, R8, R9, and its Amendment 2026-12-15 with R19.
