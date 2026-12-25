# SPEC-033: The SOC overview — ATT&CK coverage, KPIs, playbook executions and the period report

- **ID:** SPEC-033
- **Title:** The SOC overview — ATT&CK coverage, KPIs, playbook executions and the period report
- **Status:** Accepted
- **Depends on:**
  - Manuel's decisions of 2026-12-15: (1) the scope of v1, "B ahora, C en v1.1 (Recomendado)",
    which puts the MITRE coverage and KPI views in v1; (2) the rules, "P1-P11 + red/logon
    (Recomendado)", which the coverage view lists as they land; (3) the data about people, "a1+b1+c1
    (Recomendado)", which this SPEC does not reach (§Security considerations).
  - SPEC-031 — the rule catalog `detection_rules`, which ingest writes at each start from the rules
    it loaded, and the org's rule states `rule_states`, a rule without a row enabled (its §Data
    contracts §1, §Operational §3); the mark of a suppressed alert, `alerts.suppression_id`, set
    at the alert's insert and never changed (Manuel's decision (1): suppressed alerts stored
    marked, never dropped); and the api's `SELECT` on them through `cg_incident_reader`.
  - SPEC-026 — the triage history (`triage_history`, ingest's migration `0011_dashboard_rights`),
    the agents' columns the api reads, the role matrix (§Operational §1), the dashboard's shell,
    navigation and download handlers (§Operational §9).
  - SPEC-022 — the execution records (`playbook_executions`). Its *Out of scope* "A dashboard view
    of executions" (`docs/specs/SPEC-022-soar-mvp-playbooks.md:51`), which SPEC-026 narrowed to an
    incident's records, is delivered whole here, with the top-level list route its Decision record
    7 set aside while no view needed it (`:325`).
  - SPEC-013 — the PDF builder (`@react-pdf/renderer`, programmatic, no HTML, no browser engine),
    which the period report reuses.
  - SPEC-016 — its fourteen ATT&CK tactics (`services/ingest/src/detect/engine.ts:77`), to which
    its loader holds each rule's tactics, as it holds its techniques to `TECHNIQUE_RE` (`:95`).
  - SPEC-009 and its Amendment 2026-10-14 — the read routes' errors; "all three roles read".
  - SPEC-024 §Data contracts §1 — the release version `X.Y.Z` that an agent reports and the images
    are labelled with.
  - This SPEC amends **by scope** SPEC-023 §Data contracts §2, the api image's contents, which gain
    the release version file of this SPEC's §Data contracts §1; and SPEC-026 §Operational §1 and §9
    (four rows of the role matrix, three navigation entries). No ADR is amended.
- **Authors:** Manuel (project owner; the decisions of 2026-12-15), Claude Code (proposal and
  implementation)

## Context

1. **What the dashboard answers today.** The incidents and alerts queues, an incident's detail with
   its events and playbook records, the agents and tokens, the users and the audit view (SPEC-026
   §Operational §9). No page answers what a buyer's security lead asks first: which techniques the
   product detects, how the SOC is keeping up, what the playbooks did across incidents, and what to
   hand on for a period. The blueprint lists the pages that answer them, *SOAR Playbooks*
   (executions, successes, failures) and *Reports* (trends, MTTR, top threats), and an executive
   mode of KPIs and charts (`docs/product/blueprint.md:562`, `:564`, `:571`).
2. **The rules live in ingest's image; SPEC-031 puts their catalog in Postgres.** Ingest loads them
   at its start from `<cwd>/rules/windows`, which its image bundles
   (`services/ingest/src/config.ts:206-210`, `services/ingest/Dockerfile:82`), or from the
   directory `INGEST_DETECT_RULES_DIR` names (`docs/operations/configuration.md:443`), through
   SPEC-016's loader (`loadRules`, `services/ingest/src/detect/engine.ts:441`), which keeps of each
   rule its id, title, level, logsource category, severity and `cg_mitre`
   (`services/ingest/src/detect/types.ts:101-111`). SPEC-031 has ingest write what it loaded into
   `detection_rules` at each start, a rule no longer loaded kept with `loaded = false`, and gives
   the api `SELECT` on it. The api has neither the rule files nor a YAML parser, and needs neither.
3. **The figures are in Postgres already.** `alerts` and `incidents` carry the server's
   `created_at`; `triage_history` records each change of an incident's or alert's status with the
   transaction's time (SPEC-026 §Data contracts §1); `agents` carries `last_seen` and
   `agent_version` from each accepted heartbeat (SPEC-025); `playbook_executions` carries each
   run's status and times (SPEC-022). The api reads all of them through its grants (SPEC-026,
   SPEC-023 §Operational §4). No ClickHouse read is needed.
4. **The executions have only a per-incident route** (`GET /v1/incidents/:id/playbook-executions`,
   `services/api/src/read/routes.ts:169-181`), which SPEC-026's incident page shows. A run that
   died after its claim stays `running` for good (SPEC-022 §Operational §3), and no page lists such
   runs across incidents.
5. **The release version.** A release builds the images with `CG_VERSION=X.Y.Z`
   (`services/api/Dockerfile:39`, `:48`) and the agent with the same version, which it reports at
   enrollment and in each heartbeat (`agent/cg-agent/src/version.rs:18-25`). The api's process does
   not read its own version today: it is an image label only.

## Scope

### In scope

1. **The release version file** (§Data contracts §1): written at the api image's build, read by
   the api at its start.
2. **Ingest's migration `<next>_overview_indexes`** (§Data contracts §2), the indexes the
   aggregates read by.
3. **Four api routes** (§Data contracts §3 to §7): the overview's KPIs, the ATT&CK coverage, the
   org's playbook executions, and the period report as a PDF.
4. **The definitions of each figure** (§Operational §2): the time axis, the days, the suppressed
   alerts, the time to acknowledge and to close, the agents' silence and version, a stalled run.
5. **One audit action**, `report.period` (§Data contracts §8).
6. **The dashboard's pages** (§Operational §4): `/overview`, `/coverage`, `/playbooks`, and the
   report's download handler.
7. **The PDF builder shared with SPEC-013's report**: the styles and helpers of
   `services/api/src/forensic/report.ts:34-55` move to a module both reports import; the forensic
   report's document is unchanged.

### Out of scope

- **Scheduled reports, and their delivery by email or webhook.** A schedule, a recipient and a
  channel are the deployment contract, which is Manuel's (*Open questions* 2). The report is
  produced on request, for a user who downloads it.
- **Custom dashboards**: views, widgets or saved filters a user arranges.
- **Enabling or disabling a rule, and suppressing alerts.** SPEC-031 writes them; this SPEC reads
  their state.
- **ATT&CK's names and descriptions.** The views show the tactic names and technique ids the rules
  write; the ATT&CK dataset is not bundled (Decision record 9).
- **The playbooks loaded**, their names and triggers: ingest loads them, and the api knows a
  playbook by the id and version its records carry.
- **Figures per person**: no KPI per analyst or per assignee, which would be processing of data
  about the client's employees beyond the triage itself.
- **Figures from ClickHouse**: events per day, ingest rates, the system's health (the blueprint's
  *System Health* page).
- **Other figures**: the alerts' time to acknowledge, an incident's time to contain, comparisons
  with an earlier period, an export of the figures as CSV.
- **The landing page.** `/` still leads to `/incidents`, the analysts' queue (SPEC-009's second
  Amendment 2026-10-15, item 7).
- **Days in another time zone than UTC** (*Open questions* 1).

## Data contracts

### 1. The release version file

**Its file.** `/app/release-version` in the api image: the build's `CG_VERSION` and one newline,
`X.Y.Z` in a release, `dev` in a local build, `0.0.0-ci` in `deploy-ci`
(`.github/workflows/deploy-ci.yml:108`). The build stage of `services/api/Dockerfile` writes it
from the `ARG CG_VERSION` it already declares (`:39`), and the runtime stage copies it, owned by
root and not writable by uid 1000. Nothing else of the image changes, its notices included.

**Its load** (§Operational §3): the api reads `<cwd>/release-version` once, at its start, before it
migrates or opens a client. A file over 65 bytes, or whose content, its one final newline removed,
is not 1 to 64 characters of `[0-9A-Za-z.+-]`, stops the start. The version is part of the api's
wired services (`Services`), so a test passes its own.

### 2. Ingest's migration `<next>_overview_indexes`

The next ingest migration free when it lands, after SPEC-031's, run as `cg_ingest_owner`,
idempotent (`CREATE INDEX IF NOT EXISTS`), and listed in the tests that rerun the last migrations
(deploy_ac_004, `migrate-lock-wait`):

| Index | On |
|---|---|
| `alerts_org_created` | `alerts (org_id, created_at)` |
| `incidents_org_created` | `incidents (org_id, created_at)` |
| `playbook_executions_org_started` | `playbook_executions (org_id, started_at, execution_id)` |

No grant, column or constraint changes. The per-rule counts read by SPEC-031's index on
`alerts (org_id, rule_id, created_at)`. `triage_history` keeps its index on
`(org_id, object_kind, object_id, history_id)`
(`services/ingest/src/db/migrations/0011_dashboard_rights.ts:41-44`).

### 3. The routes

Every route is a `GET` behind SPEC-008's session preHandler, org-scoped to the session's org, open
to the three roles (§Operational §1), answers `Cache-Control: no-store`, and takes no CSRF token.
Its parameters are checked before any store is read: a malformed one answers
`400 { error: "bad_request" }`; a store that cannot answer, `503 { error: "unavailable" }`, as
SPEC-009's Amendment 2026-10-14 states. A repeated parameter is malformed.

| Route | Query | Answer |
|---|---|---|
| `GET /v1/overview` | `from`, `to`, `stale_minutes` | §4, JSON. |
| `GET /v1/overview/coverage` | none | §5, JSON. |
| `GET /v1/playbook-executions` | `status`, `playbook_id`, `since`, `until`, `limit`, `cursor` | §6, JSON. |
| `GET /v1/reports/period` | `from`, `to`, `stale_minutes` | §7, `application/pdf`, with its `audit_log` row. No `HEAD` form, which would record a document it does not send: a `HEAD` request answers `404`. |

- **`from`, `to`**: dates `YYYY-MM-DD`, calendar dates from `1970-01-01` to `9999-12-30`, so that
  the period's end is a date of four digits; both or neither; `from` not after `to`; at most 366
  days, both included. Neither: the 30 days that end on the current UTC date of the api's clock.
  The period runs from `from` at 00:00 UTC to the day after `to` at 00:00 UTC, that instant
  excluded.
- **`stale_minutes`**: an integer from 2 to 10080; 15 when absent (thirty heartbeats at the agent's
  default interval of 30 seconds, `docs/specs/SPEC-001-agent-heartbeat.md:50`).
- **`status`**: `running`, `completed` or `failed`. **`playbook_id`**: `^pb_[a-z0-9_]{1,60}$`
  (SPEC-022 §Data contracts §1). **`since`, `until`**: timestamps as `toISOString()` writes them,
  on `started_at`, `since` included and `until` excluded. **`limit`, `cursor`**: as SPEC-026's lists
  (default 50, at most 200; an opaque keyset cursor over the order).

### 4. The overview's answer

| Field | Meaning |
|---|---|
| `period` | `{ from, to, days }`, the dates as answered; and `generated_at`, the database's time of the read. |
| `alerts.total`, `alerts.suppressed` | The org's alerts created in the period, not suppressed; and those suppressed. |
| `alerts.per_day` | One entry per day of the period, in order, a day with none included: `{ day, count, suppressed }`. |
| `alerts.by_severity` | Seven entries, `severity_id` 0 to 6: `{ severity_id, count }`, not suppressed. |
| `incidents.opened` | The org's incidents created in the period. |
| `incidents.by_severity` | Seven entries, 0 to 6, over those incidents, by their current `severity_id`. |
| `incidents.by_status` | Six entries, one per status of `incidents.status`, over those incidents, by their current status. |
| `incidents.backlog` | Four entries, `open`, `acknowledged`, `investigating`, `contained`: every incident of the org now in that status, whatever its creation. |
| `incidents.time_to_acknowledge` | `{ incidents, mean_seconds, median_seconds, pending, unrecorded }` (§Operational §2). |
| `incidents.time_to_close` | The same shape (§Operational §2). |
| `top_rules` | At most 10: `{ rule_id, title, alerts, suppressed, last_alert_at }`, by `alerts` descending, then `rule_id`; `title` from the catalog, a rule no longer loaded included, `null` for a rule it does not hold. |
| `agents` | `{ active, silent, stale_minutes, release_version, versions }`: `release_version` the api's (§1), `null` when its file is absent; `versions` is `{ current, older, newer, unknown }`, or `null` when `release_version` is `null` or not `X.Y.Z` (§Operational §2). |
| `playbooks` | `{ started, completed, failed, running, stalled }`, over the executions started in the period. |

Times are ISO 8601 UTC with milliseconds; seconds are whole numbers, rounded to the nearest; a mean
or a median over no incident is `null`. An alert without a `rule_id`, which an `ml` alert may be
(`services/ingest/src/db/migrations/0002_alerts.ts:32`, `:46`), counts in `alerts` and in no rule's
figure: not in `top_rules`, nor in the coverage.

### 5. The coverage's answer

| Field | Meaning |
|---|---|
| `catalog` | `{ rules, loaded_at }`: the count of the catalog's loaded rules, and the latest `last_loaded_at` among them; `null` when no rule is loaded (ingest not yet started, or its detection off, SPEC-031 §Operational §3). |
| `window_days` | `30`: the window of `alerts_30d`, `suppressed_30d` and `fired`, ending at the database's time of the read. |
| `rules` | One entry per loaded rule of the catalog, ordered by `rule_id`: `rule_id`, `title`, `level`, `severity_id`, `category`, `class_uid`, and `tactics` and `techniques` from its `cg_mitre`; with `enabled`, `alerts_30d`, `suppressed_30d` and `last_alert_at` (`null` for none). |
| `tactics` | Fourteen entries, SPEC-016's tactics in ATT&CK's order (`reconnaissance` to `impact`): `{ tactic, rule_ids, covered, fired }`. |
| `techniques` | One entry per technique a loaded rule names, ordered by id: `{ technique, rule_ids, covered, fired }`. |
| `not_loaded` | One entry per `rule_id` of the org's alerts in the window that is not a loaded rule, ordered by `rule_id`: `{ rule_id, title, alerts_30d, suppressed_30d, last_alert_at }`; `title` the catalog's for a rule it holds no longer loaded, `null` for one it does not hold. |
| `summary` | `{ tactics_covered, techniques_covered, rules, rules_enabled, rules_fired }`. |

- The catalog is the installation's; `enabled` and the counts are the org's. A rule's `enabled` is
  its `rule_states` row's for the org, `true` without a row (SPEC-031 §Data contracts §1).
- `alerts_30d` and `suppressed_30d` count as SPEC-031's rule object counts them (its §Data
  contracts §5): the org's alerts of the rule created within the window, without and with a
  suppression.
- A tactic or a technique is **covered** when an enabled loaded rule names it, and **fired** when a
  loaded rule that names it has an alert in the window, suppressed or not.
- A technique is listed apart from the tactics: a rule names its tactics and its techniques, not
  which technique serves which tactic, and this SPEC does not supply that mapping (Decision record
  9). A tactic outside SPEC-016's fourteen, which the loader never loads, counts in no entry of
  `tactics`.

### 6. The playbook executions' answer

`{ items, next_cursor }`, ordered by `(started_at, execution_id)` descending. Each item carries
`execution_id`, `incident_id`, `agent_id`, `playbook_id`, `playbook_version`, `status`,
`started_at`, `finished_at` or `null`, `chain_head` or `null`, its `steps` as stored (SPEC-022
§Data contracts §2), and `stalled` (§Operational §2). The per-incident route is unchanged.

### 7. The period report

A PDF built as SPEC-013's report is: `@react-pdf/renderer`'s `renderToBuffer`, React elements
created without JSX, the built-in Helvetica and Courier faces, A4, no HTML and no browser engine.
Its sections, from the same reads as §4 and §5 for the period:

1. **Header**: "CyberGuard period report", the period's dates (UTC), `generated_at`, the api's
   release version (§1) or `unknown` when it has none, and the note of item 9.
2. **Alerts**: the totals, the table of days, and the counts by severity.
3. **Incidents**: opened, by severity, by status, the backlog, and the times to acknowledge and to
   close with their counts, pending and unrecorded.
4. **Top rules**: §4's ten, with their titles.
5. **High-severity incidents**: the incidents created in the period with `severity_id` 4 or more,
   newest first, each with its id, creation time, title, severity and status; at most 500, then a
   line "and N more".
6. **Coverage**: the loaded rules by tactic, each with its level, its techniques, whether it is
   enabled for the org, and its alerts in the period (not the coverage view's 30 days).
7. **Agents**: §4's counts, as they stand when the report is generated, whatever the period.
8. **Playbook executions**: the executions started in the period, by playbook id and version and by
   status, with the stalled ones.
9. **The note**, rendered in the PDF: "This report summarises the period as the stores held it when
   it was generated. It is not evidence and carries no seal: an incident's evidence is its forensic
   export and report. A status can change after generation. A technique listed under coverage means
   a rule names it, not that every procedure of it is detected."

The PDF names no person: no requester, no assignee, no email, no user name and no host name. Its
file name, through the dashboard, is `cyberguard-period-report-<from>-to-<to>.pdf`.

### 8. The audit vocabulary

| Action | Written by | `target_id` | `detail` |
|---|---|---|---|
| `report.period` | `GET /v1/reports/period` | none | `{ from, to, report_sha256 }`: the period's dates and the SHA-256 of the PDF sent, lowercase hex |

The row has SPEC-008's columns (its first Amendment 2026-10-15, item 6), with the request's source
address and id, outcome `ok`. It is written once the PDF is built and before it is sent; when it
cannot be written, no document is sent: `503` for a store that cannot write it, `500` otherwise, as
the forensic report's row (SPEC-009's third Amendment 2026-10-15, item 3). A request refused at the
session or at a parameter writes no row. The other three routes write none, as SPEC-009's reads.
The audit view lists and filters the action as any other: its filter takes an action of lower
case, digits, `_` and `.`, not a closed list (`services/api/src/triage/service.ts:483-487`).

## Operational

### 1. The roles

SPEC-026 §Operational §1's matrix gains these rows:

| Capability | admin | analyst | viewer |
|---|---|---|---|
| The overview's KPIs, the agents' counts among them (`GET /v1/overview`) | ✅ | ✅ | ✅ |
| The ATT&CK coverage (`GET /v1/overview/coverage`) | ✅ | ✅ | ✅ |
| The org's playbook executions (`GET /v1/playbook-executions`) | ✅ | ✅ | ✅ |
| The period report (`GET /v1/reports/period`) | ✅ | ✅ | ✅ |

The agents' inventory stays an admin's and an analyst's (SPEC-026,
`docs/specs/SPEC-026-dashboard-users-agents-triage-audit.md:208`): a viewer reads the counts of
§Data contracts §4, never an agent's id, host name or version.

### 2. The figures

- **The time axis** is the server's `created_at` of an alert or an incident, the time the SOC
  received it, and `started_at` of an execution. An alert's `event_time` comes from the agent's
  clock and is not used.
- **The days** are UTC days (§Data contracts §3).
- **A suppressed alert** is one whose `suppression_id` is set (SPEC-031). It is counted apart, in
  `suppressed`, and never dropped from the figures.
- **Time to acknowledge**, over the incidents created in the period: for each, the `changed_at` of
  its first `triage_history` row with `object_kind = 'incident'`, `field = 'status'` and
  `old_value = 'open'`, less its `created_at`. The first status change away from `open` counts,
  whatever its new value: an incident closed straight from `open` was handled, and counts as
  acknowledged when it was closed. `incidents` counts those that have such a row; `pending`, those
  without one still `open`; `unrecorded`, those without one no longer `open`, changed before the
  history existed (migration `0011_dashboard_rights` records from its run on and writes no earlier
  row).
- **Time to close**, over the incidents created in the period that are now `resolved` or
  `false_positive`: the `changed_at` of the latest history row of the incident whose `field` is
  `status` and whose `new_value` is one of the two, less its `created_at`. A reopened incident
  counts by its latest close. `pending` counts the incidents of the period not closed now;
  `unrecorded`, those closed now without such a row.
- **Mean and median** are computed by Postgres over the seconds of the incidents `incidents` counts
  (`avg`, `percentile_cont(0.5)`), then rounded.
- **Active agents** are the org's agents with no `revoked_at`. **Silent** ones are the active agents
  whose `last_seen` is `NULL` or older than `stale_minutes` before the database's time of the read.
- **Versions**, over the active agents, when `release_version` is `X.Y.Z`: `current` when
  `agent_version` equals it; `older` or `newer` when `agent_version` is `X.Y.Z` and lower or higher,
  compared component by component as numbers; `unknown` for a `NULL`, a `-dev` build or any other
  text.
- **A stalled execution** is one still `running` whose `started_at` is more than 120 seconds before
  the database's time of the read: four times the run's bound of 30 seconds (SPEC-022
  §Operational §6), so its process most likely ended after its claim.
- **Consistency.** Each route reads its figures in one transaction at `REPEATABLE READ`, on the
  api's one pool as `cg_api`, which holds `cg_incident_reader`
  (`services/ingest/src/db/migrations/0009_runtime_grants.ts:14`), so its parts agree with one
  another; the report reads in one such transaction too.

### 3. The release version at the api's start

`startApi` reads the release version file before it migrates or builds a client, so a refusal
leaves nothing open (the class of debt #19).

- **Present and valid**: loaded; the api logs `release_version` at `info` with the version.
- **Present and refused** (§Data contracts §1): the start stops with
  `cg-api: fatal: release version: <reason>` and exit 1.
- **Absent**: the api starts with no version, logs `release_version_absent` at `warn`; the
  overview answers `release_version: null` and `versions: null`, and the report's header reads
  `unknown`. This is the api run from source, which no build step gives the file; the image always
  has one (overview_ac_002).

### 4. The dashboard

Each page's server reads forward the session cookie alone (SPEC-009's second Amendment 2026-10-15,
item 6). The pages follow the dashboard's visual design (`dashboard/README.md`, *Visual design*):
dense tables, tabular numbers, the warm ramp for severities alone, `translate="no"` on machine data
(rule ids, tactic names, technique ids, times, ids).

- **The navigation** gains *Overview*, *Coverage* and *Playbooks*, for every role, after *Alerts*
  and in that order (`navEntries`, `dashboard/src/components/app-nav.tsx:14`).
- **`/overview`** (`dashboard/app/overview/page.tsx`): a period chosen as the last 7, 30 or 90 days
  or two dates, and a silence threshold of 15 minutes, an hour or a day; the KPIs of §Data
  contracts §4; the alerts per day as a bar chart and the incidents by severity as bars, each drawn
  as inline SVG with its figures also in a table; the period report's download for the period
  shown.
- **`/coverage`** (`dashboard/app/coverage/page.tsx`): the summary; fourteen tactic columns, each
  listing the loaded rules that name it with their level and techniques; the techniques table; the
  rules table with `enabled`, the alerts in 30 days and the last alert; the alerts of rules not
  loaded; and the note of §Data contracts §7, item 9's last sentence. A disabled rule and a rule
  fired in the window say so in words, not by colour alone. With `catalog: null`, the page says
  that ingest loaded no rule at its last start.
- **`/playbooks`** (`dashboard/app/playbooks/page.tsx`): the executions with filters by status and
  playbook, pages, each execution's steps with their outcome and detail, its incident as a link,
  and a stalled run marked in words.
- **The report's download**: `GET /api/reports/period?from=&to=`, a route handler
  (`dashboard/app/api/reports/period/route.ts`) that checks the session cookie (`401`) and the two
  dates (`400`, without calling the api), then calls the api's route with the session cookie alone
  and the request's `X-Forwarded-For`, as the forensic downloads do
  (`dashboard/src/lib/api/downloads.ts`), and streams its `200` as an attachment under §Data
  contracts §7's file name. The api's `400`, `401`, `503` pass through; another answer is `502`,
  and no answer `503`.

### 5. No new configuration, no new dependency

No environment variable, setting or port is added. The bounds (366 days, 2 to 10080 minutes, 10
top rules, 500 incidents, 64 characters of version, 120 seconds) are constants of the code. No
package is added to any workspace: the PDF builder is SPEC-013's, `unpdf` already extracts PDF text
in the api's tests, and the charts are drawn as SVG by the dashboard's own components.

### 6. The order of the work

Each commit true and green at its own SHA (CLAUDE.md, *Integration path*):

1. The api image's release version file and overview_ac_002; the api's read of it and
   overview_ac_001.
2. Ingest's index migration; the four routes, with the shared PDF module; overview_ac_003 to
   overview_ac_012. The migration changes `alerts`, so this change runs the elevated gate
   (CLAUDE.md, compensating control 4).
3. The dashboard's pages and handler; overview_ac_013 to overview_ac_017; and the navigation test
   of dash_ac_010 (`dashboard/test/dash-ac-010-navigation.test.tsx`), whose exact lists of each
   role's entries gain the three.

The code lands after SPEC-031's, whose catalog, rule states and mark it reads.

## Security considerations

- **No new write but an audit row.** The four routes read; the report writes its `report.period`
  row before it sends the PDF, so no report leaves unrecorded (threat model §7, Repudiation). No
  grant changes: the api reads SPEC-031's tables through the grants SPEC-031 gives.
- **No person in the figures, the coverage or the report.** None reads `cges_events`, so no user
  name, command line, address or host name reaches them; Manuel's decision (3), a1, on who sees a
  logon's `user_name`, is not reached. The report names no requester and no assignee; the audit row
  records who requested it. The executions list carries the steps' details as SPEC-022 stores them,
  which the per-incident route already answers to every role.
- **What a viewer learns that it did not**: how many agents the org has, how many are silent, and
  how many run an older or unknown version. It never learns which (§Operational §1). This is a read
  of the privilege model, which is Manuel's: stated here for his reading of this branch.
- **The report is unsigned.** It is a summary that a user takes out of the product; its note says
  it is not evidence. The forensic key signs nothing for it, so the reason the forensic report is
  an admin's and an analyst's (SPEC-009's third Amendment 2026-10-15) does not apply.
- **The catalog and the version.** The catalog is SPEC-031's, which ingest writes and the api reads
  and cannot write; the release version file is root's in the image and not writable by the api's
  process. A compromised api can answer any figures it likes, as it can answer any incident: the
  figures are not evidence.
- **Load.** Each aggregate runs under the api's statement timeout of 5 seconds
  (`services/api/src/services.ts:44`) and answers `503` past it; the period is capped at 366 days
  and every list is capped. A report renders in the api's process; many concurrent requests slow
  the api, each recorded (*Risks*).

## Non-functional requirements

- **NFR-033-001 (latency).** With 90 days holding 100 000 alerts, 10 000 incidents and 20 000
  history rows in one org, `GET /v1/overview` and `GET /v1/overview/coverage` answer in under 2
  seconds on the development host (`docs/product/blueprint.md:572`), measured at implementation and
  recorded in the handoff; in CI the same seed answers `200` (overview_ac_012).
- **NFR-033-002 (bounded answers).** Every list and every section of the report has the cap
  §Operational §5 names.
- **NFR-033-003 (no person).** No email, user name, host name or network address appears in the
  answers of `GET /v1/overview` and `GET /v1/overview/coverage`, nor in the period report.

## Acceptance criteria

All CI-able. The api's are vitest tests of `services/api` against its test containers, in
`services/api/test/overview-ac-NNN-<slug>.test.ts`, with SPEC-031's tables migrated; the
dashboard's are its vitest tests, in `dashboard/test/overview-ac-NNN-<slug>.test.ts(x)`; they run in
`ts-ci`. overview_ac_002 runs in `deploy-ci`, whose filter includes `services/**`.

- **overview_ac_001 (the release version at the start).**
  `overview-ac-001-release-version.test.ts`. A file holding `1.2.3` and its newline is loaded and
  logged; a file over 65 bytes, an empty one, one holding a space and one of two lines each stop
  `startApi` with `release version: <reason>` before any client is built; an absent file starts
  the api, logs `release_version_absent` at `warn`, and the overview answers
  `release_version: null` and `versions: null`.
- **overview_ac_002 (the image's version).** `deploy/docker/test/images.test.mjs`, *the api image's
  release version*. `/app/release-version` in the api image is owned by root, is not writable by
  uid 1000, and holds the build's version and one newline.
- **overview_ac_003 (the catalog's states).** `overview-ac-003-catalog-states.test.ts`. With
  SPEC-031's `detection_rules` holding a loaded rule and a rule no longer loaded, and alerts of
  both, of a rule it does not hold, and of `ml` with no `rule_id`: the coverage lists the loaded
  rule alone; the second and third under `not_loaded`, with the catalog's title and `null`; the
  `ml` alert in neither, and in the overview's `alerts.total`. With no row loaded, `catalog` is
  `null` and `rules` is empty.
- **overview_ac_004 (the roles; blocks CI).** `overview-ac-004-roles.test.ts`. Each of the four
  routes answers `200` to an admin, an analyst and a viewer, with `Cache-Control: no-store`, and
  `401` without a session; a `HEAD` on the report answers `404` and writes no row. Each malformed
  parameter of §Data contracts §3 (a date that is no calendar date, `from` after `to`, 367 days,
  one of the two dates alone, a `to` of `9999-12-31`, `stale_minutes` 1 or 10081, an unknown
  `status`, a malformed `playbook_id`, `since`, `until` or `cursor`, a repeated parameter) answers
  `400` before any store is read, and a period of `9999-12-30` alone answers `200`; a Postgres
  that cannot answer gives `503`. Rows of a second org are never counted or listed.
- **overview_ac_005 (coverage).** `overview-ac-005-coverage.test.ts`, with four loaded rules in
  SPEC-031's catalog, one disabled for the org in its `rule_states` and enabled for another org:
  each rule's `enabled`, `alerts_30d`, `suppressed_30d` and `last_alert_at`; an alert
  created 31 days ago is not counted; a tactic named only by the disabled rule is not covered, and
  is fired when that rule alerted; the other org reads that tactic covered; the fourteen tactics in
  order; the techniques; the summary's counts.
- **overview_ac_006 (alerts and incidents).** `overview-ac-006-alerts-incidents.test.ts`. Over a
  period of three days: one entry per day, a day with none at zero; alerts created at 23:59:59.999
  and 00:00:00.000 UTC fall on their two days; an alert with a `suppression_id` in `suppressed`,
  not in `count`, `total` or `by_severity`; an alert whose `event_time` is in the period but
  `created_at` outside is not counted; the incidents' severities and statuses, seven and six
  entries; the backlog counts an incident created before the period.
- **overview_ac_007 (time to acknowledge and close).** `overview-ac-007-triage-times.test.ts`.
  Incidents seeded with known creation and history times give the exact mean and median; an
  incident acknowledged then closed counts once in each; one reopened then closed again counts its
  latest close; one never triaged is pending in both; one closed with no history row is
  `unrecorded` in both and pending in neither; an incident created outside the period is in
  neither; with no incident, the means and medians are `null`.
- **overview_ac_008 (top rules).** `overview-ac-008-top-rules.test.ts`. Twelve rules alerting: ten
  answered, by count then `rule_id`; suppressed alerts counted apart and not ranked; a title from
  the catalog, `null` for a rule it does not hold.
- **overview_ac_009 (agents).** `overview-ac-009-agents.test.ts`. With `stale_minutes` 15: an agent
  seen 14 minutes ago is not silent, one seen 16 minutes ago is, one never seen is, a revoked one is
  not active. With the release version `1.2.3`, agents at `1.2.3`, `1.2.2`, `1.10.0`, `0.9.0-dev`
  and `NULL` are current, older, newer (a numeric comparison, not a textual one), unknown and
  unknown; with `dev`, `versions` is `null`. No answer holds a host name.
- **overview_ac_010 (playbook executions).** `overview-ac-010-playbook-executions.test.ts`. 205
  executions page as 200 and 5, in order; the filters by status, playbook and time hold; a `running`
  row started 121 seconds ago is stalled, one started 10 seconds ago is not; another org's rows are
  never listed; the per-incident route answers as before.
- **overview_ac_011 (the period report).** `overview-ac-011-period-report.test.ts`. The PDF, read
  with `unpdf`, holds each section of §Data contracts §7 with the figures `GET /v1/overview`
  answers for the same period and stores, the release version, and the note's text; with an
  incident assigned to a user, that user's email is nowhere in it. 501 high-severity incidents list
  500 and "and 1 more". One `report.period` row is written, with the session's user and org, the
  request's source address, and the dates and the SHA-256 of the bytes sent; when that row cannot
  be written, the answer is `503` and no PDF.
- **overview_ac_012 (volume).** `overview-ac-012-volume.test.ts`. With NFR-033-001's seed,
  `GET /v1/overview` for 90 days and `GET /v1/overview/coverage` answer `200`.
- **overview_ac_013 (navigation).** `dashboard/test/overview-ac-013-navigation.test.tsx`. Each role
  has the *Overview*, *Coverage* and *Playbooks* entries, after *Alerts* and in that order.
- **overview_ac_014 (the overview page).** `overview-ac-014-overview-page.test.tsx`. From a fixture:
  each KPI shown; each chart's figures also in its table; the period choices request their dates;
  the report's link carries the period shown; rule ids and times carry `translate="no"`.
- **overview_ac_015 (the coverage page).** `overview-ac-015-coverage-page.test.tsx`. Fourteen
  tactic columns in order; a disabled rule reads "Disabled" and a fired one "Fired", in words; the
  alerts of rules not loaded; the note; with `catalog: null`, the page says that ingest loaded no
  rule at its last start.
- **overview_ac_016 (the playbooks page).** `overview-ac-016-playbooks-page.test.tsx`. The list, its
  filters and pages, each execution's steps, its incident's link, and a stalled run marked in words.
- **overview_ac_017 (the report's download).** `overview-ac-017-report-download.test.ts`. Without a
  session cookie, `401`; malformed dates, `400` without calling the api; the api is called with the
  session cookie alone and the request's `X-Forwarded-For`; its PDF is streamed as an attachment
  under its file name; its `503` passes through, no answer is `503`.

SPEC-013's report_ac_001 to report_ac_006 pass unchanged over the shared PDF module.

## Test scenarios

- **SC-OV-001, what do we detect.** The security lead opens the coverage, sees the tactics no
  enabled rule names, and which rules fired this month. overview_ac_003, 005, 015.
- **SC-OV-002, how is the SOC doing.** The overview shows alerts per day, the incidents by severity
  and status, and the times to acknowledge and close. overview_ac_006, 007, 008, 014.
- **SC-OV-003, the fleet.** Silent agents and agents on an older version than the server's are
  counted for every role, listed for none but on the agents page. overview_ac_001, 009.
- **SC-OV-004, what SOAR did.** A run whose process died after its claim shows as stalled.
  overview_ac_010, 016.
- **SC-OV-005, the month's report.** A viewer downloads the report for a month; the audit view shows
  the request with the PDF's hash. overview_ac_011, 017.

## Risks

| Risk | Mitigation |
|---|---|
| An image ships without its version file, and the versions read `null` | overview_ac_002 in `deploy-ci` and the release's dry run; the api logs `release_version_absent` at `warn` |
| The coverage lists rules ingest no longer runs | Ingest writes the catalog at each start, before its listeners open (SPEC-031 §Operational §3); `catalog.loaded_at` shows when |
| The figures read as more than they are: a technique named is not a technique detected | The note in the coverage page and the report (§Data contracts §7, item 9) |
| A mean skewed by one old incident | The median beside it, and the counts it is over |
| Aggregates over a large org slow the api | The indexes; NFR-033-001; the 5-second statement timeout answers `503` |
| Concurrent report renders load the api's process | Capped sections; each request recorded; a limit per user if measured necessary |
| The index migration locks `alerts` and `incidents` while it builds | No release has shipped; at the sizing note's volume the build takes seconds |
| A viewer counts the fleet | Counts only (§Security considerations), for Manuel's reading |

## Open questions

1. **Days in UTC.** A buyer in another time zone sees days cut at UTC midnight. A time zone per
   installation or per user would be a setting. Reopened by a buyer's requirement.
2. **Scheduled reports.** A schedule and a channel, email or the webhook of
   `INGEST_NOTIFY_WEBHOOK_URL`, are the deployment contract and Manuel's; the report is on request
   until he decides it. Reopened by his decision or a buyer's requirement.
3. **The figures after retention.** `alerts`, `incidents` and `triage_history` are kept without a
   period (SPEC-026 *Open questions* 1); a period older than a future retention would report less.
   Reopened with roadmap step 9's retention position.

## Decision record

Claude Code's decisions inside the accepted ADRs and Manuel's decisions of 2026-12-15, each with
what it discards:

1. **The catalog read from SPEC-031's `detection_rules`**, which ingest writes at each start from
   the rules it loaded, an operator's rule set included. Discarded: a catalog generated at the api
   image's build by ingest's loader (this SPEC's first draft), which lists the release's rules and
   not an operator's set, and builds ingest inside the api's image; a second parser in the api,
   which would need a YAML dependency and could list a rule ingest refuses.
2. **An absent version file starts the api; a refused one stops it.** The api run from source has
   no build step that makes one, and overview_ac_002 holds the image's. Discarded: refusing an
   absent one, which makes every source run and test boot write it.
3. **The release version as a file of the api image.** Discarded: a new environment variable,
   which a deployment reads (Manuel's list); the image's label, which the process cannot read; the
   highest version among the org's agents, which names no release.
4. **The server's `created_at` as the time axis.** Discarded: an alert's `event_time`, from the
   agent's clock, which an attacker on the endpoint can set and a delayed agent shifts.
5. **UTC days.** Discarded: a time-zone setting (*Open questions* 1).
6. **Time to acknowledge from the first status change away from `open`, time to close to the latest
   close; mean and median.** Discarded: the first close, which a reopening makes optimistic; the
   mean alone, which one stale incident dominates.
7. **The agents' health as counts to every role.** Discarded: the counts for admins and analysts
   only, which leaves a viewer, the role a buyer's manager or auditor holds, without the fleet's
   state; per-agent rows to every role, which widens the inventory SPEC-026 keeps from viewers.
8. **"Older" against the release version.** Discarded: a configured minimum version, a setting.
9. **ATT&CK ids and names as the rules write them, no technique-to-tactic mapping.** Discarded:
   bundling ATT&CK's dataset, third-party data with its own terms and its own update cadence.
10. **The report unsigned, recorded, and open to every role.** Discarded: signing it with the
    forensic key, which would open a signing to viewers over figures that a later triage changes;
    admins and analysts only, as the forensic report, whose reason is the key.
11. **The report names no person.** Discarded: the requester's or the assignees' emails, which the
    audit row and the dashboard already hold, and which a document passed on would carry outside.
12. **SPEC-013's builder, its helpers shared.** Discarded: a second PDF library; HTML to PDF, which
    SPEC-013 excluded.
13. **Charts as inline SVG with their tables.** Discarded: a chart library, a new dependency and
    client-side code.
14. **A top-level route for the org's executions**, which SPEC-022's Decision record 7 set aside
    while no view needed it. Discarded: reading every incident's route from the page.
15. **Stalled after 120 seconds.** Four times the run's bound. Discarded: no mark, which leaves a
    dead run reading `running` for good.
16. **Figures computed per request, with indexes.** Discarded: a summary table that ingest
    refreshes, a new writer and a staleness to explain, before a measurement asks for it.
17. **An incident triaged before the history counted as `unrecorded`.** Discarded: counting it
    pending, which reads a closed incident as open; leaving it out of every count, which hides it.

## Effect on other documents

Each lands with this SPEC's implementation, through its pull request:

- **SPEC-022**: its *Out of scope* "A dashboard view of executions" is delivered; its Decision
  record 7 stands as a record.
- **SPEC-023 §Data contracts §2**, by scope: the api image keeps `/app/release-version`, owned by
  root and not writable by uid 1000.
- **SPEC-026**: its §Operational §1 gains the four rows of this SPEC's §Operational §1; its
  §Operational §9's navigation gains the three entries; the navigation test of dash_ac_010
  (`dashboard/test/dash-ac-010-navigation.test.tsx`), which asserts each role's exact entries,
  gains them.
- **The threat model**, Manuel's: its record of the system as built (§3, the reads that write a row;
  §7, the reports) gains the period report and its `report.period` row; the handoff lists the
  change for his audit.
- **`docs/operations/data-protection.md`**: the period report among the documents a user takes out
  of the product, holding no person's data. `deploy-ci` reads that directory, so the change goes
  through the implementation's pull request.
- **`dashboard/README.md`**, *Visual design*: the charts.

## Amendment 2026-12-16: what a viewer reads of an agent

**What surfaced it.** The review of this SPEC's code. §Operational §1 says that a viewer reads "the
counts of §Data contracts §4, never an agent's id, host name or version", while §Data contracts §6
gives every role the org's playbook executions, each with its `agent_id`. Read alone, the first
sentence forbids what the second grants.

**The amendment.** §Operational §1's sentence speaks of the overview's agents: of the agents'
inventory, a viewer reads the counts of §Data contracts §4 alone, never an agent's id, host name or
version. An agent's id reaches a viewer where a record already names the agent it concerns: an
incident and an alert, as SPEC-009's and SPEC-026's lists give them to every role
(`services/api/src/read/types.ts:20`, `:34`), and an execution of §Data contracts §6, which names
the agent of its incident.

**Effect.** No route, field or right changes: the code of §Data contracts §6 already answers an
execution's `agent_id` to every role, and the agents' inventory stays an admin's and an analyst's.

## Amendment 2026-12-18: a built-in rule's alerts in the coverage

**What surfaced it.** SPEC-036 and ADR-0012's Amendment 2026-12-18, proposed on 2026-12-18 and ratified by Manuel on 2026-12-25. A built-in rule, `^cg[.][a-z0-9_]+$`, raises alerts from ingest's own code. The first is `cg.agent_silent`, an agent that stopped reporting. It is never in SPEC-031's catalog, whose check admits `rule.` ids alone (`services/ingest/src/db/migrations/0013_detection_controls.ts:36`). §Data contracts §5's `not_loaded` holds "one entry per `rule_id` of the org's alerts in the window that is not a loaded rule", so it would list `cg.agent_silent` as a rule not loaded, with the title `null`. That is false: the rule is loaded with ingest's code and is not a detection asset of the catalog.

**The amendment.** In §Data contracts §5, `not_loaded` holds one entry per `rule_id` of the org's alerts in the window that is not a loaded rule and does not match `^cg[.][a-z0-9_]+$`. A built-in rule's alerts still count in the overview's `alerts` figures and in its `top_rules`, unchanged. They count in no figure of the coverage. overview_ac_003 adds an alert of `cg.agent_silent` to its alerts and asserts that `not_loaded` does not list it, and that `alerts.total` counts it.

**Effect.** It takes effect with SPEC-036's code, in `readCoverage` (`services/api/src/overview/queries.ts`), which builds `not_loaded`. No route, field or right changes.

## References

- [SPEC-009](SPEC-009-read-slice.md), [SPEC-013](SPEC-013-forensic-report-render.md),
  [SPEC-016](SPEC-016-detection-rule-set-v1.md), [SPEC-022](SPEC-022-soar-mvp-playbooks.md),
  [SPEC-023](SPEC-023-production-deployment.md), [SPEC-024](SPEC-024-agent-installer-service.md),
  [SPEC-025](SPEC-025-agent-certificate-renewal-revocation.md),
  [SPEC-026](SPEC-026-dashboard-users-agents-triage-audit.md),
  [SPEC-031](SPEC-031-alert-suppressions-and-rule-state.md).
- [Blueprint](../product/blueprint.md) — §13, the dashboard's pages and its UX principles
  (`:562`, `:564`, `:571`, `:572`, `:573`).
- [Threat model](../security/threat-model.md) — §7, report generation logged with its hash.
- `services/api/src/read/`, `services/api/src/forensic/report.ts`, `services/api/Dockerfile`,
  `dashboard/src/components/app-nav.tsx`, `dashboard/src/lib/api/downloads.ts` — where the code
  attaches.
- [MITRE ATT&CK Enterprise tactics](https://attack.mitre.org/tactics/enterprise/).
