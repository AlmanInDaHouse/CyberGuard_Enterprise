# SPEC-036: A silent agent raises an alert

- **ID:** SPEC-036
- **Title:** A silent agent raises an alert: the built-in rule `cg.agent_silent`, its incident and its notification
- **Status:** Accepted (its ADR-0012 and threat model amendments ratified by Manuel on 2026-12-25: "Si a A2"; its Amendment 2026-12-25 changes what raises an alert)
- **Depends on:**
  - ADR-0012's Amendment 2026-12-18 (a built-in rule's alert without a source event) and the threat model's Amendment 2026-12-18, both proposed on 2026-12-18 and ratified by Manuel on 2026-12-25.
  - The Amendments 2026-12-25 for this SPEC of ADR-0004, ADR-0017 and ADR-0022, and the threat model's second of that date.
  - ADR-0012 §4, §5 and §6; ADR-0013 §1; ADR-0017 and its Amendment 2026-12-15; ADR-0022 §4 (`docs/adr/0022-single-node-production-deployment.md:48`); SPEC-007 §Data contracts §4; SPEC-014 and its Amendment 2026-12-15; SPEC-022; SPEC-031; SPEC-033 §Operational §2.
  - It delivers SPEC-017's *Out of scope* item "Server-side offline detection (ADR-0004 §Heartbeat and degraded mode) [a later agent-health SPEC]" (`docs/specs/SPEC-017-agent-capture-normal-run-path.md:47`). It amends **by scope** SPEC-007, SPEC-014, SPEC-031, SPEC-033 and SPEC-023 (*Effect on other documents*).
- **Authors:** Claude Code (drafts), Manuel (owner)

## Context

The overview counts an org's silent agents: the active agents whose `last_seen` is `NULL` or older than `stale_minutes` before the database's time of the read (`docs/specs/SPEC-033-soc-overview-coverage-kpis-report.md:305-306`; `services/api/src/overview/queries.ts:385-386`). Nobody is told when an agent goes silent. An attacker who stops or kills the agent on a host, or cuts the host off, stays invisible until someone opens the overview.

The analyst's channels exist already. Alerts and incidents are triaged on the dashboard (SPEC-026). An incident's creation sends the email and the webhook (`services/ingest/src/notify/index.ts:169`; SPEC-014 and its Amendment 2026-12-15), then runs the matching playbooks (`services/ingest/src/soar/run.ts:291`). ADR-0017 fires a notification on an incident's creation alone (`docs/adr/0017-incident-email-notification.md:76`), so a silence reaches the analyst only as an alert that creates an incident. An alert used to require a source event (ADR-0012 §6, `docs/adr/0012-normalize-before-correlate-pipeline.md:140`). ADR-0012's Amendment 2026-12-18 admits a built-in rule's alert without one, and this SPEC creates the first built-in rule.

The agent's `last_seen` is set to the database's `now()` by each accepted heartbeat (`services/ingest/src/routes/heartbeat.ts:359`), in Postgres's `agents` (`services/ingest/src/db/migrations/0001_initial.ts:28`). An agent is revoked when its `revoked_at` is set (`services/ingest/src/db/migrations/0010_agent_certificates.ts:50`).

## Scope

### In scope

1. The built-in rule `cg.agent_silent` and its alert (§Data contracts §1, §2).
2. The `alerts` constraint of ADR-0012's Amendment 2026-12-18 item 4, and `alert.json`'s change of its item 7 (§Data contracts §6).
3. The table `agent_silences`, which records each silence and the agent's return (§Data contracts §3).
4. The silence's incident, with a grouping key of its own (§Data contracts §4).
5. The notification and the playbooks of that incident, through the existing seams (§Data contracts §5).
6. The scan in ingest that finds silent agents and records returns (§Operational).

### Out of scope

- **A notification when the agent reports again.** ADR-0017 notifies on an incident's creation alone. The return is recorded in `agent_silences` and logged. A notification for it needs an ADR-0017 amendment (Manuel's).
- **A dashboard view of `agent_silences`.** The api gets no grant on the table here (ADR-0022 §4: a later route's SPEC grants it). The analyst triages the alert and the incident; the overview keeps its silent count.
- **A threshold set by the operator or per org.** It would be a deployment variable (Open question 1).
- **One incident for many agents silent together**, a site outage (*Risks*).
- **Silencing or disabling the built-in rule.** No suppression, no rule state (§Operational §6).
- **An agent that never reported** (`last_seen` `NULL`). The overview counts it as silent; it raises nothing here.
- **Agent-side health signals**: the agent's dropped events, which SPEC-017 Open question 2 keeps for the agent-health surface, and a capture blinded while the heartbeat flows (the threat model's Amendment 2026-12-18).

## Data contracts

### §1 The built-in rule `cg.agent_silent`

| Field | Value |
|---|---|
| `rule_id` | `cg.agent_silent`, a built-in id (ADR-0012 Amendment 2026-12-18 item 1) |
| Reads | `agents`: `agent_id`, `org_id`, `last_seen`, `revoked_at`, in Postgres; nothing in ClickHouse |
| Condition | `revoked_at IS NULL AND last_seen IS NOT NULL AND last_seen < now() - interval '15 minutes'`, `now()` being the database's, and ingest's health guard at least 15 minutes old (§Operational §2) |
| Threshold | `SILENCE_THRESHOLD_MINUTES = 15`, a constant of ingest's code (Open question 1) |
| Title | `Agent stopped reporting` |
| `severity_id` | 3 (Medium) |
| `heuristic_score` | 0.6, so `final_score` is 0.6 (ADR-0012 §4) |
| `cg_mitre` | `{ "tactics": ["defense-evasion"], "techniques": ["T1562.001"] }` (Impair Defenses: Disable or Modify Tools) |
| `cg_detection_source` | `rule` (ADR-0012 Amendment 2026-12-18 item 3) |

The 15 minutes equal SPEC-033's default `stale_minutes`: thirty heartbeats at the agent's default interval of 30 s (`docs/specs/SPEC-033-soc-overview-coverage-kpis-report.md:162-163`). With the defaults, an agent the overview counts as silent, and not never seen, is the agent this rule alerts on, once the health guard allows it (§Operational §2). The constant is ingest's own: the api's `DEFAULT_STALE_MINUTES` (`services/api/src/overview/params.ts:18`) is a request default, and the overview's `stale_minutes` can be anything from 2 to 10080.

### §2 The alert

One row of `alerts` per silence, with:

| Column | Value |
|---|---|
| `alert_id` | a new UUIDv7 |
| `org_id`, `agent_id` | the agent row's |
| `title`, `severity_id`, `rule_id`, `cg_mitre`, `heuristic_score`, `final_score` | §1's |
| `cg_detection_source` | `rule` |
| `source_events` | `'{}'`, the empty array |
| `event_time` | the agent's `last_seen`, exactly, from the row the scan locked (§Operational §1): the silence's start, the last time the agent was heard (ADR-0013 §1) |
| `dedup_key` | `<agent_id>::cg.agent_silent::silence/<ms>::<bucket_5min>`, where `<ms>` is `floor(extract(epoch FROM last_seen) * 1000)`, whole milliseconds since the epoch in decimal, and `bucket_5min` is `floor(<ms> / 300000)`, both computed in SQL (ADR-0012 §5; the Amendment 2026-12-18 item 6) |
| `suppression_id` | `NULL` |
| `match_fields` | `{}` |
| `status`, `created_at`, `updated_at` and the CGES base fields | the column defaults |

The subject `silence/<ms>` makes the key unique per silence: two silences of one agent have two `last_seen` values, even within one five-minute bucket. Two values of `last_seen` within one millisecond would give one key. A heartbeat cannot follow the last one that closely, and `agent_silences`' primary key, at full precision, still tells them apart. It holds no address, account, SID, domain or host name.

### §3 `agent_silences`

A new migration of ingest, with the next free number:

```sql
CREATE TABLE IF NOT EXISTS agent_silences (
  agent_id     uuid        NOT NULL REFERENCES agents (agent_id),
  silent_since timestamptz NOT NULL,   -- the agent's last_seen when the scan found it silent
  org_id       text        NOT NULL,   -- the agent row's
  detected_at  timestamptz NOT NULL DEFAULT now(),
  alert_id     uuid        NOT NULL REFERENCES alerts (alert_id),
  incident_id  uuid        NOT NULL REFERENCES incidents (incident_id),
  resumed_at   timestamptz,            -- NULL while the silence lasts
  PRIMARY KEY (agent_id, silent_since),
  CONSTRAINT agent_silences_resumed_after CHECK (resumed_at IS NULL OR resumed_at > silent_since)
);
CREATE INDEX IF NOT EXISTS agent_silences_open
  ON agent_silences (agent_id) WHERE resumed_at IS NULL;
```

`silent_since` is the exact value of `agents.last_seen`, microseconds included. The insert selects it from the locked row, and every comparison with `last_seen` is made in SQL. No value of it passes through JavaScript, whose `Date` would cut it to milliseconds. `resumed_at` is the agent's `last_seen` as read by the first scan that finds it later than `silent_since`. The agent reported again at or before that time, at most one scan period and one heartbeat interval after its first heartbeat back (§Operational §2). The table keeps no data about a person and has no retention, as `alerts` has none.

Grants, in the same migration, as `0009_runtime_grants` grants ingest's tables (`services/ingest/src/db/migrations/0009_runtime_grants.ts:17`): `cg_ingest` gets `SELECT`, `INSERT` and `UPDATE`, and `cg_incident_reader` gets nothing. The migration is idempotent and can run again; the tests that name ingest's last migration (`services/api/test/deploy-ac-004-005-postgres.test.ts`, `services/api/test/overview-ac-012-volume.test.ts`) name it.

### §4 The incident

The silence's alert creates an incident of its own:

```text
grouping_key = "<org_id>::<agent_id>::silence/<ms>::<window_bucket>"
window_bucket = floor(unix_seconds(alert.event_time) / INCIDENT_CORRELATION_WINDOW_SECONDS)
```

`<ms>` is §2's. The `<window_bucket>` adds nothing to `silence/<ms>`'s uniqueness. It is kept so that the key stays on ADR-0013 §1's event-time basis, in SPEC-007's form. ADR-0013 §2's window, which joins distinct correlated alerts, does not apply: no other alert ever shares a silence's key. A tactic never holds a `/`, so this key never equals SPEC-007's `<canonical_tactics>` key, and no alert of a rule file joins the silence's incident, nor the silence an incident of theirs. The window bucket is taken from the alert's event time, as ADR-0013 §1 requires (`docs/adr/0013-incident-correlation-windowing.md:81`). ADR-0013 fixes that basis and the window, not the key's other components, which are SPEC-007's (§Data contracts §4, `docs/specs/SPEC-007-incident-grouping-mvp.md:102-112`), amended here by scope.

Its other fields: `title` `Agent <agent_id> stopped reporting`; `status` `open`; `severity_id` 3; `cg_mitre` the alert's; `alert_ids` `[alert_id]`; `window_start` the bucket's start; `org_id` and `agent_id` the agent row's. The insert uses SPEC-007's statement, `ON CONFLICT (grouping_key) WHERE status NOT IN ('resolved', 'false_positive') DO UPDATE` (`services/ingest/src/detect/incidents.ts:111-135`), which here always inserts.

### §5 The notification and the playbooks

After the transaction of §Operational §1 commits, and only for an incident it created:

- `notifyIncidentCreated` (`services/ingest/src/notify/index.ts:169`), with the incident's id, org, title and severity, the agent's id, `ruleId` `cg.agent_silent` and `eventTime` the alert's `event_time`. The email and the webhook's bodies keep their shape (SPEC-014 and its Amendment 2026-12-15 §3): `kind` `incident.created`, `rule_ids` `["cg.agent_silent"]`, `first_seen` the silence's start, `title` as above. Only values change, so the wire format does not.
- `runPlaybooks` (`services/ingest/src/soar/run.ts:291`), with `detectionSource` `rule`. A playbook runs when it trusts `rule` and the incident's severity reaches its `severity_id_gte` (`services/ingest/src/soar/run.ts:38-44`). The shipped playbook asks for 4 (`playbooks/pb_high_severity_containment.yml:16`), so it does not run on a silence (Decision record 5).

Neither call throws (ADR-0017 §2). A failed send is logged with its channel and code, and the scan goes on.

### §6 The `alerts` constraint and `alert.json`

The migration of §3 also replaces `alerts_source_events_nonempty` with the form of ADR-0012's Amendment 2026-12-18 item 4, in one transaction: drop, then add. Existing rows all hold at least one source event and no `cg.` id, so they satisfy it. `schemas/cges/v0.1/classes/alert.json` changes as that amendment's item 7 states.

## Operational

### §1 A scan

A scan first checks the health guard (§2). While ingest has been healthy for less than 15 minutes, the scan raises nothing and records only the returns (below).

Otherwise it reads the candidates, by the database's clock:

```sql
SELECT agent_id
  FROM agents
 WHERE revoked_at IS NULL
   AND last_seen IS NOT NULL
   AND last_seen < now() - make_interval(mins => 15)
   AND NOT EXISTS (SELECT 1 FROM agent_silences s
                    WHERE s.agent_id = agents.agent_id AND s.silent_since = agents.last_seen)
 ORDER BY last_seen DESC, agent_id
 LIMIT 100
```

For each `agent_id`, in that order, in one Postgres transaction:

1. **The re-check.** `SELECT org_id FROM agents WHERE agent_id = $1 AND revoked_at IS NULL AND last_seen IS NOT NULL AND last_seen < now() - make_interval(mins => 15) FOR UPDATE`. No row means the agent reported, or was revoked, since the read: roll back and go to the next agent. The row stays locked until the commit, so neither a heartbeat nor a revocation can change it in between. A heartbeat's update of that row waits for the commit, at most this transaction's three inserts.
2. **The alert.** Insert §Data contracts §2's alert with `INSERT … SELECT … FROM agents WHERE agent_id = $1`. `event_time`, the `<ms>` and the bucket of its `dedup_key` are computed there from the locked row's `last_seen`, with `ON CONFLICT (dedup_key) DO NOTHING`. If no row is inserted, another scan recorded this silence: roll back and go to the next agent.
3. **The incident.** Insert §Data contracts §4's incident, its key and `window_start` computed in SQL from the same `last_seen`.
4. **The silence.** Insert the `agent_silences` row with `silent_since` selected from the same locked row (§Data contracts §3), and the alert's and the incident's ids.
5. **Commit.** Then §Data contracts §5, awaited.

`last_seen` never passes through the service: every value derived from it is computed in SQL from the locked row (§Data contracts §3). The three rows exist together or not at all.

A failure in the transaction rolls it back, logs `silence_scan_agent_failed` with the agent's id and the error's code, and the scan goes on to the next agent. An agent whose transaction has failed in three consecutive scans, for the same `last_seen`, is skipped until ingest restarts. The skip is logged once, as `silence_scan_agent_skipped`, with the agent's id. The count lives in the process and resets when the agent's `last_seen` changes or its transaction succeeds. A per-agent failure is not a failed scan (§2).

Then the scan records the returns in one statement:

```sql
UPDATE agent_silences s
   SET resumed_at = a.last_seen
  FROM agents a
 WHERE s.agent_id = a.agent_id
   AND s.resumed_at IS NULL
   AND a.last_seen > s.silent_since
```

It logs `agent_silence_resumed` for each row updated, with the agent's id, the org, `silent_since` and `resumed_at`. A revoked agent's open silence stays open: a revoked agent's heartbeat is refused, so its `last_seen` does not move.

### §2 When scans run, and the health guard

- **The off-switch.** The scan runs only when the detection driver runs: `INGEST_DETECT_INTERVAL_MS` above 0 (`services/ingest/src/detect/driver.ts:92-98`). No new variable is added.
- **The period.** The first scan starts when the detection driver starts, once the listeners are bound (`services/ingest/src/server.ts:204-213`). Each later scan starts 60 s after the previous one ends (`SILENCE_SCAN_INTERVAL_MS = 60_000`), on a self-rescheduling timer. Scans never overlap.
- **The health guard.** A store outage keeps every agent's `last_seen` from moving, so at recovery every agent would look silent. Ingest therefore keeps, in its process, `healthy_since`: the start of the current stretch in which its heartbeat route could record a heartbeat. It is set to the process's start. It is reset to the present on each of these events:
  - a heartbeat answered `503` because a store was unavailable: Postgres reading the agent (`services/ingest/src/agent-request.ts:222-224`), Redis's nonce (`:275-277`), ClickHouse's `heartbeats` insert (`services/ingest/src/routes/heartbeat.ts:240-245`), or ClickHouse's state refusing `cges_events` (`:321-326`);
  - a heartbeat answered `500` because its `cges_events` could not be stored (`services/ingest/src/routes/heartbeat.ts:327-331`), whatever the cause: an error outside the connectivity, state and data codes (an unknown table, an access or authentication refusal, a read-only server after a faulty migration or grant), both halves of a split failing (`services/ingest/src/routes/isolate.ts:115-117`), the bound of inserts reached (`:87-89`), a refused row with nothing stored (`:131-134`), or the route's own catch (`services/ingest/src/routes/heartbeat.ts:279-281`);
  - a failed update of the agent's row, which the route logs and answers `200` (`services/ingest/src/routes/heartbeat.ts:375-377`);
  - a failed scan;
  - a gap between scans (below).

  No `500` of the route is attributed to one element. An element that isolation attributes, with a data error or beside stored rows, is kept apart (`services/ingest/src/routes/isolate.ts:131-135`), and the POST goes on to write `last_seen` and answer `200` (`services/ingest/src/routes/heartbeat.ts:282-320`). Every `500` therefore resets the guard, so a faulty store or grant that refuses every agent's events is not read as every agent's silence. It is not reset on a `4xx` refusing a client's request, nor on a promotion the database did not record (`:379-387`), a race of one client's certificates.

  A scan raises silences only when `healthy_since` is at least 15 minutes old. Together with the condition on `last_seen`, an agent is raised only when both `last_seen` and `healthy_since` are at least 15 minutes old: `now - max(last_seen, healthy_since) >= 15 minutes`.
- **A gap between scans.** The monotonic clock does not advance while the host or its virtual machine is suspended, so a resume would find agents whose `last_seen` is old only because the server slept. Each scan reads ingest's wall clock (`Date.now()`) when it starts. When that is more than 120 s, twice the period, after the previous scan's end, read the same way, the scan resets `healthy_since` and raises nothing. A forward step of the wall clock causes the same reset, which only delays. A backward step can hide a suspend (*Risks*).
- **The guard's clocks.** `healthy_since` is measured on ingest's monotonic clock (`performance.now()`), and the guard compares a duration, the time since `healthy_since`, with 15 minutes. A step of either wall clock does not move it, and it needs no store, which may be the one that failed. `last_seen` is compared with the database's `now()` (§4). Each condition is read on one clock, and the two are never subtracted from each other.
- **What the guard covers.** After a start, nothing is raised for 15 minutes, so every live agent has reported. After a store outage of any length, nothing is raised until the route has worked for 15 minutes. An agent that went silent before or during the outage is raised once that has passed.
- **The cap.** A scan raises at most 100 silences, the most recent first. The others wait for the next scans.
- **A failed scan**, the candidates' read or the returns' update failing (Postgres unreachable, for example), logs `silence_scan_failed` with the error's code, resets `healthy_since`, and waits the period.
- **Stopping.** Ingest's close stops the scanner first, as it stops the detection driver (`services/ingest/src/server.ts:262-265`), and with the same bound (`services/ingest/src/detect/driver.ts:72-76`). The stop flag is checked between agents. The agent in flight finishes its transaction and, if it committed, its notification and playbooks, each within its own limit: 15 s for the sends, the run's bound for the playbooks (SPEC-022 §Operational §6). No send for an agent not yet reached starts, and the close waits for nothing more. An incident committed just before a stop keeps its rows and loses nothing else; a commit that the stop leaves without a notification loses it, as ADR-0017 §2 accepts.

The return is recorded within one scan period, plus up to one heartbeat interval, of the agent's first heartbeat back. While the guard holds, a silence is raised from 15 minutes to 15 minutes plus one scan after the last heartbeat; a backlog over the cap waits longer.

### §3 Idempotence, restarts and more than one ingest

Each silence is recorded once, by two keys: the alert's `dedup_key` and `agent_silences`' primary key, both taken from `last_seen`. A scan repeated, or run again after a restart, finds the silence recorded and raises nothing. Two ingest processes scanning together are serialised by step 1's row lock. The second then finds the silence recorded in step 2's unique key, and does nothing. `healthy_since` belongs to one process, so it guards only against that process's view of the stores. ADR-0022 deploys one ingest.

A crash after the commit and before the notification loses that notification, as ADR-0017 §2 accepts; the alert and the incident stand.

A silence ends when `last_seen` moves past `silent_since`. If the agent goes silent again, its new `last_seen` gives a new silence, a new alert and a new incident.

### §4 Clocks

Every comparison with `last_seen` uses the database's `now()`, which also wrote `last_seen` (`services/ingest/src/routes/heartbeat.ts:359`). Ingest's monotonic clock times the scans and the health guard (§2). A step of ingest's wall clock changes nothing a scan finds.

### §5 Orgs

A scan reads every org's agents. Every row it writes carries the agent row's `org_id`: the alert, the incident and the silence. The api serves alerts and incidents scoped by that column (SPEC-009), so an org's analyst sees its own agents' silences alone. Nothing here reads ClickHouse, so ADR-0015's row policies are not involved.

### §6 Controls

`cg.agent_silent` is not in the rule catalog: the catalog's check admits `rule.` ids alone (`services/ingest/src/db/migrations/0013_detection_controls.ts:36`). Therefore:

- no suppression can name it, and no rule state can disable it (SPEC-031);
- the coverage view does not list it: not among its rules, nor under `not_loaded`, from which SPEC-033's Amendment 2026-12-18 leaves built-in ids out;
- the overview's `top_rules` lists it, if it is among the ten, with the title `null` that SPEC-033 gives a rule the catalog does not hold.

The threat model's Amendment 2026-12-18 accepts that no one can mute the signal in v1.

### §7 Logs

`silence_scan_failed`, `silence_scan_agent_failed`, `silence_scan_agent_skipped` and `agent_silence_resumed` carry agent ids, org ids, times and error codes. None carries a host name or the webhook's URL.

### §8 Landing and gates

The migration changes the `alerts` constraint, and the incident's key and title need a change in `services/ingest/src/detect/incidents.ts` or a statement of the silence module's own. The health guard needs the heartbeat route to report its store failures to the scanner, in the process and with no write: a change to `services/ingest/src/routes/heartbeat.ts` and `services/ingest/src/agent-request.ts`. The `alerts` constraint and `detect/` are on the paths of CLAUDE.md *Developer-local SPEC-006 marquee validation* §6, and `heartbeat.ts` on those of *Developer-local SPEC-005 marquee validation* §5, so the code lands after a green elevated run on its branch's head. The code also touches:

- a new module, `services/ingest/src/silence/`;
- `services/ingest/src/server.ts` (start and stop);
- the migration;
- `schemas/cges/v0.1/classes/alert.json` and its validation tests;
- `services/api/test/deploy-ac-004-005-postgres.test.ts` (the grants).

The review takes a fresh-context reviewer: the change touches a wire format (`alert.json`) and forensic evidence (an alert without events in the sealed unit).

## Acceptance criteria

Tests under `services/ingest/test/` unless named, each seen failing first against the tree without the code (compensating control 1). Times are set relative to the database's `now()`.

- **silent_ac_001 (the threshold and the alert;** `silent-ac-001-threshold.test.ts`). One scan, four agents:
  - seen 14 minutes ago: no alert;
  - seen 16 minutes ago: exactly one alert, with each value of §Data contracts §2, `source_events` empty, its `dedup_key` exactly as specified;
  - never seen: none;
  - revoked and seen 16 minutes ago: none.
- **silent_ac_002 (once per silence;** `silent-ac-002-once.test.ts`). Three scans, then a new scanner on the same database: one alert, one incident, one `agent_silences` row. Two scanners started together over the same silent agent: still one of each.
- **silent_ac_003 (the incident and the notification;** `silent-ac-003-incident-notify.test.ts`). The incident has §Data contracts §4's key, title, severity, `cg_mitre` and org. An open incident of a rule file with tactic `defense-evasion`, on the same agent and in the same window, does not take the silence's alert. Fake email and webhook senders each receive one send. The webhook's generic body has `kind` `incident.created`, `rule_ids` `["cg.agent_silent"]` and `first_seen` equal to `last_seen` as `toISOString()` writes it. A sender that fails is logged with its code, and the scan goes on to the next agent. A playbook with `severity_id_gte: 4` does not run; one with `3` that trusts `rule` does.
- **silent_ac_004 (the return and a second silence;** `silent-ac-004-resume.test.ts`). The agent's `last_seen` is set 16 minutes back with a sub-millisecond part (`.123456` seconds). The scan's `silent_since` equals it to the microsecond, and a scan run again raises nothing. Then `last_seen` is set to now with a sub-millisecond part: the next scan sets `resumed_at` to that exact value, logs `agent_silence_resumed`, and raises nothing. Then `last_seen` is set 16 minutes back: the next scan raises a second alert and a second incident, and opens a second row.
- **silent_ac_005 (orgs;** `silent-ac-005-orgs.test.ts`). Silent agents in orgs `a` and `b`: each alert, incident and silence row carries its agent's org, and a read of org `a`'s alerts and incidents, as the api reads them, holds none of org `b`'s.
- **silent_ac_006 (timing and the cap;** `silent-ac-006-timing.test.ts`), with fake timers:
  - scans run from the start, every 60 s, and never overlap;
  - an agent silent at the start is not raised before 15 minutes after the start, and is raised by the first scan after that;
  - with `INGEST_DETECT_INTERVAL_MS` 0, no scan ever runs;
  - 120 silent agents, the guard satisfied: one scan raises the 100 most recent and the next the other 20;
  - ingest's clock set 30 minutes ahead of the database's changes nothing a scan finds;
  - Postgres refusing a scan logs `silence_scan_failed`, and the next scan runs;
  - an agent whose transaction fails (a fault injected for that agent) in three consecutive scans is skipped from then on, `silence_scan_agent_skipped` logged once, while the other agents are raised; a new scanner tries it again;
  - a stop during a scan of 100 agents returns once the agent in flight is done, and no send starts for the agents not reached.
- **silent_ac_007 (the constraint and the schema;** `silent-ac-007-constraint.test.ts`, and the CGES schema's validation test). The migration runs twice without error. These inserts are accepted:
  - `cg.agent_silent` with `rule` and no source event;
  - `rule.x` with one source event;
  - an `ml` alert with no `rule_id` and one source event.

  These are refused:
  - `cg.agent_silent` with one source event;
  - `cg.agent_silent` with `ml` or `hybrid`;
  - `rule.x` with no source event;
  - an `ml` alert with no `rule_id` and no source event.

  `alert.json` accepts and refuses the same documents.

- **silent_ac_008 (the health guard;** `silent-ac-008-health-guard.test.ts`), with fake timers and faults injected into the heartbeat route's stores alone. Ingest has run for an hour. Agent A stops reporting 5 minutes before the outage; agents B and C report every 30 s. Then the heartbeat route's Postgres reads fail for 30 minutes, so no `last_seen` moves.
  - When the faults end, B and C report again. No scan raises anything until 15 minutes after the route's last failure.
  - The first scan after those 15 minutes raises A once, and neither B nor C.
  - The same holds when the failing store is ClickHouse's `heartbeats` insert, Redis, or the agent row's update (answered `200`), and when the failure is the scan's own read.
  - The same holds when every POST with events is answered `500` for 30 minutes, the `heartbeats` insert succeeding: an `INSERT` into `cges_events` refused with code 497 (access denied), so that `last_seen` stops moving.
  - A POST whose one refused element is kept apart, answered `200`, leaves `healthy_since` as it was, and so do a client's `4xx` and a promotion not recorded.
  - Ingest's wall clock moved 10 minutes ahead between two scans, the monotonic clock not: the second scan resets `healthy_since` and raises nothing.
- **silent_ac_009 (the re-check;** `silent-ac-009-recheck.test.ts`). Through a seam of the scanner's between the candidates' read and an agent's transaction, the agent reports in that interval: no alert, no incident and no silence row. The same with the agent revoked in that interval. While the transaction holds the agent's row, a heartbeat's update of it waits, then succeeds.

## Test scenarios

`harness/scenarios/` replays events, and a silence has none. ADR-0012's Amendment 2026-12-18 lets this SPEC's acceptance tests stand in for a scenario (its *Effect on other sections*, ADR-0005). The lab's plan (`docs/product/validation-plan.md`) can add a manual check: stop the agent's service on a lab host and wait 16 minutes.

## Risks

- **Normal shutdowns raise incidents.** Laptops at night, long reboots, suspended virtual machines and retired hosts that were never revoked all raise one. Accepted by the threat model's Amendment 2026-12-18. The lab measures the rate (Open question 1).
- **An isolation ordered through the product raises none** (SPEC-037): it keeps the agent's own path to the server, and one that cuts that path is undone after 5 minutes, before the 15 of a silence.
- **A site outage raises one incident per agent**, each notified. The cap of 100 per scan bounds each scan's sends, but not their total. Grouping is out of scope.
- **The first scan after the code lands** raises the agents already silent (Open question 2).
- **An enrolled agent can postpone every silence.** A client that drives ClickHouse into a state error (too many parts, the memory limit) makes the route answer `503` and resets `healthy_since`, so nothing is raised for the next 15 minutes, for every org. It needs a valid agent identity and a load the rate limits allow. Accepted with the threat model's Amendment 2026-12-18.
- **Restarts and clones blind the signal.** An ingest restarted more often than every 15 minutes never raises a silence, each start resetting `healthy_since`. A cloned identity that keeps reporting keeps `last_seen` fresh and masks the real host's silence; only its `duplicate_signal` (`services/ingest/src/db/migrations/0010_agent_certificates.ts:58`) shows it.
- **A running agent whose POSTs are refused.** An element isolation attributes is kept apart and answered `200`, so its agent's `last_seen` moves and it is not raised. A `500` (`services/ingest/src/routes/heartbeat.ts:327-331`) returns before `last_seen` is written, and the agent resends the same batch, but it resets the guard, so that agent is not raised either. Its silence alert would be a true positive of an agent that is not delivering, and the guard trades it for not reading a store's fault as every agent's silence. The logs of the `500` show it.
- **An enrolled agent that can cause an unattributed `500` postpones every silence.** Each `500` resets the guard, for every org, for 15 minutes. Repeated within each 15 minutes, it holds the signal off for as long as it goes on. It needs a valid agent identity and an element that ClickHouse refuses outside the data codes; each `500` is logged as `cges_events insert failed`. Accepted with the threat model's Amendment 2026-12-18. A per-agent mark, by which a `500` exempts its own agent alone, would remove this residual, at the cost of a fault that refuses every agent's events then exempting each in turn; it is not chosen here.
- **A suspend hidden by a backward step of the wall clock.** A host suspended and resumed while ingest's wall clock steps back can escape the gap check, and the scan can raise agents that had no time to report.
- **The dashboard links a rule id to its page.** `/rules/cg.agent_silent` (`dashboard/src/components/alert-detail.tsx:139`) leads to a page not found, the catalog not holding the id. A dashboard follow-up (*Effect on other documents*).
- **A slow receiver slows the scan.** Each notification takes up to 15 s (`services/ingest/src/notify/index.ts:18`), so a scan of 100 can take 25 minutes. The scan has its own timer and does not delay detection, but the next scan waits.

## Open questions

1. **The threshold.** Decided for now: ingest's constant, 15 minutes, with no variable. ADR-0004 calls an agent offline after about 90 s (`docs/adr/0004-agent-server-protocol.md:85`), which would raise an incident for every reboot. A threshold per deployment or per org would be a deployment variable or an operator surface, both Manuel's. Reopen when the lab measures the rate of silence alerts from normal shutdowns.
2. **Agents already silent when the code lands.** Decided: the first scans raise one alert for each, the most recent first, under the cap. The alternative, raising only silences that begin after the scanner first runs, is recorded in Decision record 8. Reopen if the lab finds the first scan's burst unacceptable.
3. **Merging into an open incident** would leave the silence without a notification, under ADR-0017's create-only rule. Resolved here: the silence's incident has a key of its own (§Data contracts §4; Decision record 6).

## Decision record

Claude Code's, inside the accepted ADRs and ADR-0012's Amendment 2026-12-18, with what it discarded.

1. **The scan runs in ingest, on its own timer.** Discarded: a job in the api, whose runtime role cannot write `alerts` or `incidents` (ADR-0022 §4) and has no notification; a step of `runDetectionCycle`, which is per org and paced by the events' cursor and its drain cap, and whose tests would all change.
2. **It reads Postgres's `last_seen`.** Discarded: ClickHouse's `heartbeats`. `last_seen` is what the overview counts by, and it is written by the same database clock the scan compares with.
3. **Once per silence, keyed on `last_seen`**, in the dedup key and the silence's primary key. Discarded: a flag on `agents`, which the heartbeat route would have to clear on its hot path, an elevated-gate path; the five-minute bucket alone, which merges two silences of one agent within five minutes.
4. **The return is recorded by the scan.** Discarded: the heartbeat route writing `resumed_at`, a second write on every heartbeat, on an elevated-gate path.
5. **Medium (3).** Discarded: High (4). It would run the shipped containment playbook, which records an isolation that no channel could carry to a host that is not reporting, and sends a second notification. A silence is also, often, a normal shutdown.
6. **An incident of its own.** Discarded: SPEC-007's tactic key. An open `defense-evasion` incident of the same agent in the window would take the alert, and no notification would follow.
7. **Outside the catalog and the controls.** Discarded: a catalog row, which the catalog's id check refuses (it would need a `class_uid` the silence does not have), and which would let an admin disable the signal for every host.
8. **Agents already silent alert once.** Discarded: only silences that begin after the scanner first runs. That needs a persisted start mark, and it misses a host an attacker silenced just before the upgrade.
9. **A health guard, `healthy_since`, 15 minutes old before anything is raised** (§Operational §2). Discarded: a fixed delay after the start alone, which covers a restart of ingest but not a store outage while ingest runs (review round 1); scanning at once, which would read either outage as the silence of every agent; `healthy_since` on the database's clock, which cannot be read when the failing store is Postgres; leaving the `500` of `cges_events` out of the resets, which a faulty store or grant would turn into every agent's silence (review round 2); a per-agent mark (*Risks*).
10. **It follows detection's off-switch.** Discarded: always on, which would raise alerts in a deployment that turned detection off; a variable of its own, which is Manuel's.
11. **At most 100 per scan, most recent first.** Discarded: no cap, under which a site outage could hold a scan for hours; oldest first, which would put a fresh silence behind a backlog of retired hosts.
12. **The agent's row re-checked and locked inside the transaction, and `last_seen` kept in SQL.** Discarded: trusting the candidates' read, under which a heartbeat or a revocation between the read and the insert would still raise; carrying `last_seen` through the service, whose `Date` cuts microseconds, so that `silent_since` would differ from the column it is compared with.
13. **An agent that fails three scans in a row is skipped until a restart.** Discarded: retrying forever, under which one poisoned row fails every scan's transaction and fills the log; stopping the scan, which would block every other agent.

## Effect on other documents

Amended **by scope**, with this SPEC's code:

- **SPEC-007 §Data contracts §4.** A silence's incident takes §Data contracts §4's key and title.
- **SPEC-014 Amendment 2026-12-15 §3**, the `rule_ids` row: "as `rules/windows/` writes it, or a built-in id (ADR-0012 Amendment 2026-12-18)".
- **SPEC-031.** The built-in rule is outside the catalog, the rule states and the suppressions (§Operational §6).
- **SPEC-033.** Its Amendment 2026-12-18, written in that SPEC, leaves built-in ids out of the coverage's `not_loaded`, with overview_ac_003 extended. `top_rules` may list `cg.agent_silent` with the title `null`. The silent count is unchanged and independent of this rule.
- **The dashboard, a follow-up.** A built-in id's link to `/rules/<id>` (`dashboard/src/components/alert-detail.tsx:139`) shows the id without a link, or a page that says the rule is built in; SPEC-026's pages, amended by scope with that change.
- **SPEC-023.** deploy_ac_004 asserts `agent_silences`' grants.
- **SPEC-006 and ADR-0012 §6** change through ADR-0012's Amendment 2026-12-18.

## Amendment 2026-12-25: a computer that is off is not a silent agent

**Status.** Proposed by Claude Code on 2026-12-25, with ADR-0004's, ADR-0017's and ADR-0022's Amendments of the same date for this SPEC and the threat model's. Ratified by Manuel the same day ("si a las 5").

**What surfaced it.** Manuel, on 2026-12-25, of a rule that alerts on every laptop shut down at night: "Es una mala decisión, es una mala práctica". An alert that comes every evening is one nobody reads. No code of this SPEC was written. A review of how other products do it found the same answer in the ones that alert at all: the agent says goodbye, and a silence is judged by whether it was announced and by what kind of computer it is. He agreed the same day ("me parece bien") to three cases: an alert and an email for a server silent without a goodbye for 15 minutes; a High alert for an agent stopped for 5 while Windows goes on; and a laptop silent without a goodbye in the dashboard alone, with a daily summary by email. The rest of this text is Claude Code's.

**What stays.** The built-in rule without a source event, the silence's own incident and key, the scan and its period, the health guard, the cap for silences raised one by one, idempotence, clocks, orgs, the off-switch, the logs, and §Operational §6 for both built-in rules: neither is in the catalog, no suppression names it and no rule state turns it off. What follows replaces §Data contracts §1's condition, §3's table and grants, §Operational §1's statement of the returns, and what the *Out of scope*, *Risks*, *Open questions* and Decision records 5, 7 and 8 say of the same points.

### 1. What the agent says

On Windows, the body of every heartbeat of the secure path gains an optional member, `host_state`, read afresh at each attempt, as `sent_at` is:

| Member | Value | Read from |
|---|---|---|
| `kind` | `server` or `workstation` | Windows' product type; a domain controller is a `server` |
| `windows_seconds` | whole seconds since Windows started, the time asleep or hibernating included | Windows' tick count |
| `agent_seconds` | whole seconds since the agent's process started, on the same count | the same |
| `leaving` | `stop`, `shutdown` or `suspend`; absent while the agent goes on | below |

- **`stop`**: the service was told to stop, or ends itself because its log fails; from a console, Ctrl+C. It goes in the final `going_offline` request.
- **`shutdown`**: Windows is shutting down or restarting (`PRESHUTDOWN` or `SHUTDOWN`). It goes in the same final request. Windows alone sends a service those controls.
- **`suspend`**: the computer is going to sleep or to hibernate. The service accepts Windows' power events. When a suspend is announced it makes one request at once, with the batch that is due if there is one, `status` `online`, and holds Windows back at most 1.5 seconds for it: a request, a retry's wait or a certificate's renewal under way is let go for it, and tried again after. On a computer with Modern Standby, the state begins when the console's display turns off, which asks for one request too, without letting go of what is under way, and every request made while it is off carries `suspend`: any of them can be the last. The member goes away when Windows resumes, or the display turns on.

With fast startup, the default of client computers, "Shut down" hibernates the services instead of stopping them (SPEC-024's Amendment 2026-12-25). Developers report that a service is then told of a suspend, and that Modern Standby announces none. Microsoft documents neither, so E16 reads both (§6). **That a laptop shut down at night raises no alert does not depend on them:** §2 raises none for a workstation that said nothing.

Nothing else is sent: not the time asleep, not who is at the computer, not the lid or the battery. The agent's own log has a line for each suspend and each resume that Windows announces, and none for a display, which would write down when someone is at the computer. An older server drops the member, whose signature still verifies. A member of another form is logged at `warn` and taken as absent; the request goes on.

A goodbye is one attempt, and one the server answers with a `5xx` is lost. A computer that loses its battery, its power or its network says none, and no silence is called an attack for the lack of it.

### 2. What raises an alert

A **silence** begins at the agent's `last_seen`. It is *announced* when the last request accepted said `shutdown` or `suspend`. A computer is **always on** when an admin said so (§5), and otherwise when its `kind` is `server`. An agent that never sent a `kind` is not. Each silence raises at most one alert, by the first of these lines that applies. One that has none is judged again at each scan while it lasts, so an admin's mark or a late alert counts:

| | The agent | Alert | When |
|---|---|---|---|
| 1 | said `stop`, and has not come back | `cg.agent_stopped`, High (4); one for all when several did together (below) | after 5 minutes, on any computer |
| 2 | said `shutdown` or `suspend`, and is away | none | |
| 3 | said nothing, together with others (below) | one `cg.agent_silent`, Medium (3), for all | after 15 minutes |
| 4 | said nothing, on an always-on computer | `cg.agent_silent`, Medium (3) | after 15 minutes |
| 5 | said nothing, on any computer with an alert of a rule file, Medium or higher and not suppressed, in the hour before the silence | `cg.agent_silent`, Medium (3) | after 15 minutes |
| 6 | said nothing, on any other computer | none: the dashboard and the daily summary (§4) | |
| 7 | comes back after 5 minutes or more, its silence has no alert, and the return reads `agent_started` (§3), whatever it had said | `cg.agent_stopped`, High (4) | on its return |

- **`cg.agent_stopped`** is the second built-in rule: title `Agent stopped while the computer was on`, `heuristic_score` 0.8, the same `cg_mitre`, detection source, empty `source_events`, dedup form and incident key as `cg.agent_silent`, with its own id. An incident of either rule takes its alert's title and severity. An upgrade stops the service for less than 5 minutes and raises nothing. An uninstallation raises it, unless the agent was revoked before. At High, the shipped playbook runs on it, so its notice comes with the playbook's own.
- **Together.** When at least 5 agents of an org, and at least a tenth of those it heard from in the last 24 hours, fell silent within 2 minutes of the first of them, all without a goodbye or all with a `stop`, one alert and one incident stand for all: `cg.agent_silent` with the title `<n> agents stopped reporting at once`, or `cg.agent_stopped` with `<n> agents were stopped at once`. Agents report every 30 seconds, so an outage's last requests are that close. When the first reaches its line's time the others are at most 2 minutes short of it, and are taken with it. The cap does not apply: the group is taken whole, in one transaction that locks its agents' rows and leaves out those that reported or were revoked meanwhile; if what is left is no longer enough, the other lines judge each. The alert and the incident carry one agent, the always-on one silent the longest or, with none, the one silent the longest, and take their time and keys from it; every agent has its row in `agent_silences` with the same ids; one notification goes out. A site that lost its network and an attacker who kills every agent of a domain look alike from here, and both are told.
- **The health guard** (§Operational §2) holds for each line, and must be as old as the line's time: 5 minutes for line 1, 15 for 3 to 5. Line 7 needs none: a process that is not the one that went silent is not a store's fault. The guard also resets on the `503` the heartbeat route answers when it cannot record an agent's response state (SPEC-037 §Operational §3).

### 3. How a silence ended

When a request is accepted 5 minutes or more after the previous one, the server knows how long the silence was, by the database's clock. It compares that length with the two counts of the request, so no clock of the endpoint is trusted:

| The counts | Reading |
|---|---|
| Windows' is shorter than the silence | `windows_started`: the computer was off, or restarted |
| Windows' is not, and the agent's is shorter than the silence by more than a minute | `agent_started`: the agent that came back is not the one that went silent, and Windows never stopped |
| neither | `reached_again`: the same process all along, asleep or without a network |
| no `host_state` | `unknown` |

The minute covers a request slow on its way. The reading, with the silence's two ends and the goodbye before it, is written on the agent's row by the statement that writes `last_seen`, and the scan takes it from there before it raises anything, setting the row's `resumed_at` and `ended` together; the heartbeat route makes no other write. If scans failed for so long that a second reading arrives before the first was taken, an `agent_started` is the one kept, and the silence whose reading was lost ends `unknown`.

A new migration gives `agents` the columns for `host_state`'s `kind` and `leaving`, the last reading, the admin's mark (§5) and, for each part of the summary, the silence last listed (§4). `agent_silences` gains `leaving` (what the agent had said, or `NULL`), `after_alert` (whether line 5's alert came before it) and `ended` (the reading, `NULL` while the silence lasts), and its `alert_id` and `incident_id` become optional. It holds a row for each silence without a goodbye of 15 minutes, each one after a `stop` of 5, and each one that ended `agent_started`. **No other announced absence gets a row:** when a person shuts their computer down or closes it is not the product's to keep. A row without an alert is deleted 30 days after its silence ended or its agent was revoked.

**A network's alert closes itself.** When every agent of a `cg.agent_silent` incident has come back, every one ended `reached_again` and none had line 5's alert before it, whatever the line that raised it, and the incident is still `open` with no one assigned, the scan sets it to `resolved`, and its alert if that is still `new`. An incident someone took is left to them. One whose computer restarted stays open, with that reading beside it: an always-on computer that restarts without a goodbye lost its power, crashed, or had its agent killed first. So does one that followed another alert, and every `cg.agent_stopped`.

Ingest's role keeps no right to change a status nor to delete a row: two functions of the database, which it may call, do the closing and the deletion above and nothing else. The history shows ingest's role as who closed.

### 4. The daily summary

Once a day, at the first scan after 06:00 UTC, ingest sends one email per org that has something to list, when the email is set:

1. computers that are not always on, silent for an hour or more without a goodbye, and still silent;
2. always-on computers that said `shutdown` or `suspend` an hour ago or more, and are still away;
3. computers not heard from for 7 days, whatever they said.

Each silence is listed once in each part, in the first summary it meets; the summary says how many older ones go on. A line has the computer's name, its agent id, since when, and what it said. A part lists 50 at most and says how many more. A name is the agent's to write, so it is cut to 64 characters and anything but printable text is replaced; the subject holds none. The webhook does not carry the summary.

A table, `silence_summaries`, holds one row per org and day, written before the send, so that neither a restart nor a second ingest sends twice, and its outcome after it. A failed send is logged and not tried again: a silence is marked as listed only once an email with it was accepted, so the next day's lists those that still go on.

### 5. The mark an admin sets

`POST /v1/agents/:id/always-on`, body `{ "always_on": true | false | null }`, admins alone, with the CSRF token, answers `204`; `null` goes back to the `kind`. It writes `agent.always_on` in the audit log with `from` and `to`, in the same transaction, and `409 agent_revoked` for a revoked agent. It is for a client Windows that works as a server, and for a server that is turned off on purpose. It asks for no fresh code, as a suppression asks for none: it takes away line 4 alone.

`GET /v1/agents` and `/v1/agents/:id` gain `presence` (`reporting`, `asleep`, `shut_down`, `stopped`, `silent` or `never`), `host_kind` and `always_on`. An agent is `reporting` when it was heard in the last 5 minutes and said no goodbye. `/v1/agents/:id` gains its last 20 rows of `agent_silences`. The overview's silent figure keeps its definition and gains, beside it, how many of those announced it.

The dashboard shows the presence in words in the list and on the agent's page, with the silences and how each ended, and the admin's mark there. An alert of a built-in rule shows its rule without a link and says that it has no source event because the server raised it; the incident of a group lists its agents.

### 6. Acceptance criteria

silent_ac_001 to 009 stand, on always-on agents that do not fall silent together (§2), 006's 100 and 120 included. 007 makes its inserts with `cg.agent_stopped` too. 004's returns are made through the heartbeat route. Each criterion below is seen failing first.

- **silent_ac_010 (each line of §2's table;** ingest). For each line, an agent a minute before its time raises nothing, and at its time what the line says, with the rule, severity, title and key; a goodbye of each kind on a server and on a workstation; a `kind` never sent; an admin's `true` on a workstation and `false` on a server; a recent alert that is Low, suppressed, of a built-in rule or 61 minutes old raises nothing; a silence that two lines fit has one alert.
- **silent_ac_011 (together;** ingest). 5 of 40 agents: one alert, one incident, five rows, one email. 4 of 40, and 5 of 60: none for the workstations. 8 that fell silent within 2 minutes: one incident with the 8; a ninth, 3 minutes later, is judged apart. 150 at once: one incident with the 150. One of 5 that reports between the read and the transaction: no group. 6 that said `stop` within 2 minutes: one `cg.agent_stopped`; 3 that did and 3 that said nothing: no group. Two orgs: one each.
- **silent_ac_012 (the end of a silence;** ingest). Requests through the route after silences of 4 and 6 minutes and 10 hours, with each reading of §3 on each side of its limit. An agent killed and started again while the server could not be reached, and heard an hour later, reads `agent_started`. The endpoint's clock an hour wrong changes none. `agent_started` raises once, right after ingest's start too, and not when the silence had an alert. A second reading before the scan took the first.
- **silent_ac_013 (closing;** ingest, as the runtime role). Closed on `reached_again`; not on the other three, nor with a person assigned or a status changed, nor in a group with one agent still away or ended otherwise, nor when any of its agents had line 5's alert before, a server among them; an alert someone triaged keeps its status. The role can change no other status and delete no row but §3's.
- **silent_ac_014 (the summary;** ingest). The three parts, once each, and not again the next day, an announced absence among them; nothing to list, no email; a send refused, and the same lines the next day; a name with a line break, 300 characters or a bidirectional control; the 51st line; 05:59 and 06:00 UTC; a restart before and after the send, and two ingests.
- **silent_ac_015 (rows and their life;** ingest). An announced absence leaves no row, but for one that ended `agent_started`; a row without an alert goes 30 days after its end, one with an alert stays, and so does one whose silence goes on.
- **silent_ac_016 (the wire;** agent). `host_state` in every body; `leaving` for `STOP`, `SHUTDOWN`, `PRESHUTDOWN` and a failing log; a suspend makes a request at once with a batch waiting, while a request is in flight, and while the server does not answer, and never holds more than 1.5 seconds; Modern Standby's display off and on; the member gone after a resume; the counts of a request retried. The counts and the kind read from Windows on rust-ci's Windows job, and `RUNNING` with the power events, read from the SCM.
- **silent_ac_017 (the wire;** ingest). An old agent's body and one with a member of another form are accepted as before; the schema before this one accepts the new body.
- **silentapi_ac_001, silentdash_ac_001.** §5's route by role, org and state, with its audit row; the presences, each side of 5 minutes; the forms and the words.
- **silent_ac_018 (a real agent,** in the elevated gate). The agent from a console, ended with Ctrl+C: its goodbye, its row, and `cg.agent_stopped` once its `last_seen` is set 6 minutes back.
- **E16 (on the lab's computer,** by Manuel). What each of these really sends and what the server reads on return: Start's "Shut down" with fast startup on and off, restart, sleep, the lid, hibernation, Modern Standby where the computer has it, the power cut, the network unplugged, `sc stop`, the process killed, an upgrade. The code lands before E16 and the release waits for it.

### 7. Risks

- **What a workstation's silence can hide.** Whoever kills the agent on a workstation without stopping the service, with no alert in the hour before, and never lets it start again or restarts Windows before it does, is in the dashboard and, while it lasts, in the summary, and in no alert. This is the price of not alerting on every laptop that loses its Wi-Fi.
- **E16 finds that a goodbye does not leave** at a shutdown with fast startup or at a suspend. Then laptops are silent without a goodbye every evening: no alert still, but the summary fills with them. Its first part would then wait longer than an hour, by an amendment of this one.
- **A computer shut down right after an alert** raises nothing for it: line 5 is for a silence that no one announced.
- **A laptop with Modern Standby whose display is off** has announced its absence. An agent killed then raises nothing until it comes back, on a workstation marked as always on too, which the summary lists.
- **A goodbye can be forged** by someone who already is SYSTEM on the host and takes the agent's key. They can also keep the agent alive and blind (the threat model's Amendment 2026-12-18).
- **An agent killed and back within a minute of its last request,** just as the network fails, reads `reached_again`.
- **A restart of the agent while it could not reach the server,** by a crash or an upgrade, reads `agent_started` and raises one High alert that is true and harmless.
- **An agent without the member** (older than this change) has no `kind` and no goodbye: only lines 3 and 5 raise for it, or 4 with an admin's mark, until it is upgraded.
- **A slow upgrade**, over 5 minutes, raises one `cg.agent_stopped`, and so does the third crash in a day, after which Windows waits 300 seconds to restart the service.

### 8. Decisions

Claude Code's, with what was discarded. The three cases of the opening, with their times, their High and their summary, are Manuel's.

1. **The goodbye's reason in a member of its own.** Discarded: new values of `status`, which an older server refuses with a `400`.
2. **Counts, not times, to read a return.** Discarded: the time Windows started, which moves with every correction of the endpoint's clock.
3. **The agent's count against the whole silence.** Discarded: a return within 2 minutes of the agent's start, which whoever kills the agent passes by keeping the network cut a little longer (review round 1).
4. **Modern Standby by the display.** Discarded: leaving it out. Those laptops, the newest ones, would be silent without a goodbye every evening and fill the summary.
5. **Announced absences are not stored.** Discarded: a row for each, which would be a record of when people work.
6. **5 minutes for a stop.** Discarded: at once, which every upgrade would raise.
7. **A server is always on unless an admin says otherwise.** Discarded: a list of critical computers to fill in, empty on the day it is needed.
8. **06:00 UTC, fixed.** Discarded: a deployment variable, which is Manuel's. Reopen when a client asks for another hour.
9. **High, against Decision record 5.** Its first reason, an isolation recorded that no channel could carry, is a line of a dry run whose text sends the reader to the dashboard; its second, that a silence is often a normal shutdown, does not hold for an agent that was stopped.

**Effect.** SPEC-001's and SPEC-017's bodies gain `host_state`, which is new data about the computer. §Test scenarios' manual check, a service stopped, raises after 5 minutes and not 16. SPEC-024's Amendment 2026-12-25 point 1 and install_ac_020 gain the power events among what `RUNNING` accepts, which that SPEC leaves to Manuel. SPEC-007's silence key serves both built-in rules. SPEC-014 gains the summary, beside the incident's email. SPEC-023's deploy_ac_004 asserts the grants ADR-0022's amendment lists. SPEC-026 gains §5's route and the words. SPEC-033's overview gains the announced figure, and its Amendment 2026-12-18 already leaves both built-in ids out of `not_loaded`. The lines this SPEC cites are those of 2026-12-18 and are corrected with its code. The code lands after a green elevated run. Status stays `Accepted`.

## Amendment 2026-12-25 (second): what the implementation settled

**Status.** Claude Code's, inside the first amendment of this date and its ADRs. It closes what that text left open or said in two ways.

1. **Titles.** An incident of either built-in rule takes its alert's title and severity (the first amendment, §2). §Data contracts §4's `Agent <agent_id> stopped reporting` is withdrawn, in silent_ac_003 too.
2. **The recent alert of line 5** is one whose `event_time` is from an hour before the silence's start to 5 minutes after it: the endpoint's clock writes that time, and the route already allows it 5 minutes.
3. **Together.** The tenth is of the agents heard from in the last 24 hours that are not revoked. A silence is judged as part of a group once: one that raised nothing with the others then, and has its row, is not grouped at a later scan, when fewer agents are left to compare with. Without that, laptops that drop together on a Friday would raise an alert on the Saturday. A group whose transaction fails is tried again whole in the next two scans, while the first of them is away; after the third failure its agents are judged one by one for as long as they are away. The group forms around the earliest silence, so a laptop that drops up to 2 minutes before an outage can split it in two.
4. **An upgrade of many computers at once.** When the first of 5 or more passes its 5 minutes, those stopped up to 2 minutes later are counted with it, though their upgrade may be about to end. One High alert, true for the first (*Risks*).
5. **The cap** of 100 is shared by the single alerts of lines 1, 4, 5 and 7, line 7's first, and counts transactions tried.
6. **The guard.** It also resets when a store fails the check of a request that a certificate's renewal shares with the heartbeat, and on a `500` the route did not foresee. A failure to close an incident, to delete an old row or to write line 6's row is logged with its step and does not reset it: a missing grant would otherwise mute every alert.
7. **Returns.** A silence that ended before a scan could judge it, while the guard held or under the cap, leaves no row, but for one that ended `agent_started`. Of two readings not taken that both say `agent_started`, the later is kept. An agent revoked before its return is read raises nothing and leaves its row. With detection off no scan takes the readings, and turning it on raises what they hold. A group's incident says that an agent is still silent until a scan reads its return, a minute later when no scan is slow.
8. **What closes itself.** An incident of a network's failure closes 15 minutes after its last agent came back, and not before: an agent that was cut off delivers what it kept when it returns, and detection reads it some seconds later. It stays open when an alert of a rule file, Medium or higher and not suppressed, is dated from an hour before the silence until the agent's return, and not only until 5 minutes after it began: something was detected on the computer while it could not be heard. The first amendment's §3 reads so. Nor does it close when the same silence has a `cg.agent_stopped` alert. An agent whose delivery takes longer than the 15 minutes can still see its incident closed first; what detection then finds raises an incident of its own. Ingest's role may change how a silence ended, not when it began, and a silence's alert, once written, is not changed; of a summary it may change its outcome alone. ADR-0022's `UPDATE` on the two tables is of those columns. Whatever ingest writes, the deletion's function takes no silence that raised an alert and none of the last 30 days.
9. **The summary** waits until the guard is 15 minutes old, or an outage at 06:00 would list every computer. A `stop` is a goodbye: it has its alert, and part 3 after 7 days. Part 1 also lists a silence that raised an alert. The latest silences come first; one that does not fit in the 50 lines is counted, not marked, and is for a later day. A day with older silences alone sends nothing. When the relay takes more than one send's limit, the orgs left wait for the next scan, so that the next alerts wait for a send or two and not for one of each org. `silence_summaries` keeps `sent`, `failed` or `nothing`, and no outcome when ingest ended during the send.
10. **A computer's name in the summary** is whatever its agent sent. After the cut and the replacement, `.` is written `[.]`, and `/`, `:`, `@` and a backslash are replaced, so that a mail program does not take for a link what a compromised endpoint wrote.
11. **The agents of a group.** `GET /v1/incidents/:id/silences`, for an admin and an analyst, as the agents' inventory is: at most 200, those still away first, with the count of all. A viewer reads the incident's title with the number.
12. **Presence.** A revoked agent has none on the dashboard. A laptop with Modern Standby whose display is off keeps reporting and reads `asleep` since its last heartbeat, which moves. A mark set to the value it has answers `204` and leaves its audit row.
13. **On the agent.** A resume ends a suspend; a display that is off goes on saying `suspend` until it turns on or dims, also when Windows woke by itself. The handler waits 1.4 seconds, inside the 1.5. A request let go for a suspend is sent again at once with its number and its events, as SPEC-017's retry is, and may reach the server twice, whose store keeps one row of each event once it has merged them. A certificate's renewal let go is tried again an hour later.
14. **Logs.** §Operational §7 gains `agent_silence_incident_resolved`, `agent_silences_expired` and `silence summary send failed`, with ids, counts and codes, and the route's `host state dropped`.
15. **The executables' imports**, which SPEC-024's Amendment 2026-11-19, point 11, holds to what every supported Windows ships, and whose lists are the tests': the agent's gains `user32.dll` and `powrprof.dll`, both of every supported Windows. The setup's is the agent's without `powrprof.dll` and with `version.dll`.
16. **The lines this SPEC cites** stay those of 2026-12-18, as a record: the first amendment's sentence that its code corrects them is withdrawn.

**Risks**, add: **a wave of upgrades.** When 5 computers or more, a tenth of those heard from in the day, are still stopped as the first of them passes its 5 minutes, one High alert counts them all, those about to end their upgrade among them.

**Effect.** The criteria from silent_ac_003 to 016, silentapi_ac_001 and silentdash_ac_001 assert these points where they are theirs. §Effect on other documents' SPEC-007 takes §Data contracts §4's key and, for the title, point 1. SPEC-024's Amendment 2026-11-19 is read by point 15, which its own tests assert. Status stays `Accepted`.

## References

- ADR-0004 §Heartbeat and degraded mode; ADR-0005; ADR-0012 and its Amendment 2026-12-18; ADR-0013; ADR-0017 and its Amendment 2026-12-15; ADR-0022.
- SPEC-001 (the heartbeat's interval); SPEC-007; SPEC-010 (an incident with no event, `docs/specs/SPEC-010-forensic-event-drill.md:48`); SPEC-012 (`chain_0 = SHA-256("")`, `docs/specs/SPEC-012-forensic-evidence-hashchain.md:49-53`, the root of an incident with no event, `:58`); SPEC-014; SPEC-017; SPEC-022; SPEC-025 (revocation); SPEC-031; SPEC-033.
- `docs/security/threat-model.md`, Amendment 2026-12-18.
