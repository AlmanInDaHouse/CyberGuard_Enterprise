# SPEC-010: Forensic event drill (step 1) — raw-event timeline per incident

- **ID:** SPEC-010
- **Title:** Forensic event drill — incident → raw `cges_events` timeline
- **Status:** Accepted
- **Depends on:** ADR-0015 (the read-only ClickHouse reader in `services/api` this SPEC implements), SPEC-009 (the read-slice this extends — its session preHandler `makeRequireSession`, org-scope, route pattern, and the `getIncidentDetail` incident→alerts resolution; `:34` deferred this drill as "a read-depth increment"), SPEC-007 (`incidents` + `alert_ids`), SPEC-006 (`alerts.source_events`), SPEC-005 (`cges_events` shape), ADR-0003 (events → ClickHouse), ADR-0014 (the human-auth model the read runs under), ADR-0012 §4 (`event_id IN source_events` is version-agnostic).
- **Authors:** Manuel (project owner), Claude (architecture advisor), Claude Code (implementation)

## Context

The forensic-report promise (*"… an exportable forensic report on the first incident"*, `docs/product/blueprint.md:33`) starts with a **drill**: from a grouped incident down to the **raw events** that produced its alerts. SPEC-009 shipped the read-slice (incidents list / incident detail / alerts) but **cut the drill** with a named destination — *"The alert→source-event drill (incident detail → the raw `cges_events`). Data-unblocked … but cut by UI cost + it would add the first ClickHouse client to `services/api`. Destination: a read-depth increment."* (`docs/specs/SPEC-009-read-slice.md:34`). ADR-0015 settled the boundary (a read-only ClickHouse reader in `services/api`, a singleton on `Services`, the request-path pattern). **This SPEC is that read-depth increment** — step 1 of the forensic report: the event timeline.

The data is already wired (the SPEC-009 audit + the ADR-0015 audit): `alerts.source_events uuid[]` holds `cges_events.event_id` values (`0002_alerts.ts:34`), and `cges_events.event_id` is `UUID` (`migrate.ts:137`). No schema change is required (mirroring SPEC-009 §Data contracts: *"the reads project the existing … tables; no schema change"*).

## Scope

### In scope

1. **`GET /v1/incidents/:id/events`** on `services/api` — a nested read endpoint behind SPEC-008's session preHandler, returning the raw-event timeline for one incident, org-scoped.
2. **The read-only ClickHouse reader** in `services/api` (per ADR-0015): a `ch: ClickHouseClient` singleton on `Services`, built from `API_CH_*` config, closed in `Services.close()`.
3. **The cross-store resolution + query:** resolve the incident → alerts → `source_events` in Postgres (reusing the `getIncidentDetail` resolution, `services/api/src/read/queries.ts:216-245`), flatten + dedup the event ids in TS, and read `cges_events` by `event_id` in ClickHouse (`WHERE … toString(event_id) IN (…)`, `FINAL`, `ORDER BY time ASC`).
4. **The `TimelineEvent` read-model** and the `{ incident_id, events: TimelineEvent[] }` response shape.
5. **Acceptance criteria** (§AC) as integration tests against the real route + real backends.

### Out of scope

Each with a named destination:

- **Hash-chain / evidence integrity** over the returned events — the `evidence_n.hash`/`chain_n`/`root_signature` design (`docs/product/blueprint.md:527-535`). No integrity primitive over stored events exists today (audit); a later forensic-integrity phase.
- **MinIO artifact persistence** of the timeline/report — ADR-0003 homes forensic artifacts in MinIO; no MinIO consumer code exists today. A later phase.
- **PDF / HTML render** of the report — greenfield (no render dependency in any manifest). The forensic-render SPEC.
- **Severity / score aggregation per incident** — `incidents` stores `cg_mitre` but no severity/score (`0005_incidents.ts`); those live per-alert (`0002_alerts.ts:29,38`). A future read/scoring increment.
- **Empty-in-v0.1 CGES fields.** `process_command_line` and `subject_user_sid` are `DEFAULT ''` and structurally empty in CGES v0.1 (`services/ingest/src/detect/read-model.ts:114-115`); the timeline does **not** project them. They return when a richer ETW capture populates them.
- **WebSocket / real-time push** of the timeline — already deferred by SPEC-009 §Out of scope; request/refetch only.
- **Parent-image resolution** (the self-join `read-model.ts` does for detection) — the timeline returns `process_parent_pid` (raw), not a resolved parent image; resolving lineage for the report is a later enrichment.

## Data contracts

The read projects the existing tables; **no schema change** (`alerts` `0002`+`0004`, `incidents` `0005`, ClickHouse `cges_events`). Read-models are response shapes; all reads are **scoped to the session's `org_id`**.

### 1. `GET /v1/incidents/:id/events` — the event timeline

- **Path param:** `:id` — the incident id (UUID).
- **Response:** `{ incident_id: string, events: TimelineEvent[] }`. `events` is ordered by event time ascending (`time ASC`).
- **`TimelineEvent`** (only the **populated** v0.1 columns of `cges_events`, `services/ingest/src/db/migrate.ts:134-153`):
  - `event_id` (string, the `UUID` join key), `agent_id` (string), `activity_id` (number), `process_pid` (number), `process_uid` (string), `process_name` (string), `image_file_name` (string), `process_parent_pid` (number | null), `event_time` (string — the `cges_events.time` `DateTime64(9)`, projected as `toString(time) AS event_time`, mirroring `read-model.ts`).
- **Not found / cross-org:** a generic `404 { error: "not_found" }` (no cross-org existence oracle — §Operational §1, mirroring `services/api/src/read/routes.ts:85-93`).
- **Empty:** an incident that exists but resolves to **no** `source_events` returns `200 { incident_id, events: [] }` — **not** a `404` (the incident exists; it simply has no resolvable raw events).

### 2. `source_events` projection (the enabling change)

`source_events uuid[]` is added to `ALERT_COLS` and to the `AlertRow` row type (`services/api/src/read/queries.ts:213-214`, `:185-198`) so the shared incident→alerts resolution carries it. It is **node-postgres-typed as `string[]`** — the precedent is `IncidentDetailRow.alert_ids: string[]` (`queries.ts:183`). `source_events` is **NOT** added to `ResolvedAlert` / `IncidentDetail`: the drill consumes it internally to gather event ids; the SPEC-009 `IncidentDetail` contract the dashboard depends on stays **byte-for-byte unchanged** (`services/api/src/read/types.ts:29-42`; `dashboard/src/lib/api/types.ts:34-47`).

## Operational

### 1. The route — nested, session-guarded, org-scoped

`GET /v1/incidents/:id/events` registers on the existing Fastify read surface (`services/api/src/read/routes.ts`).

- **Nesting:** `/v1/incidents/:id/events` — a nested resource path. The precedent for `/v1/<resource>/:id/<sub>` in the api is `services/api/src/auth/routes.ts:92-93` (`POST /v1/users/:id/role`); the read-slice was flat until now.
- **Auth:** the same `makeRequireSession` preHandler the three SPEC-009 reads use (`routes.ts:38-39`). Role + `org_id` come from the session, never the request. **No `makeRequireRole` gate** (all three roles read in the MVP, SPEC-009 §Operational §2) and **no CSRF** (read-only, SPEC-009 `:117` / NFR-009-004).
- **Errors:** a malformed `:id` (not a UUID) or a non-existent / cross-org incident → `404 { error: "not_found" }`, mirroring the incident-detail handler (`routes.ts:85-93`). *(A transient ClickHouse outage currently surfaces through the same mirror as `404`; distinguishing store-failure from not-found is the named §Open questions item below.)*

### 2. The logic — Postgres resolution + cross-store ClickHouse read

In `getIncidentEventTimeline(pool, ch, orgId, id)` (`services/api/src/read/queries.ts`):

1. **Resolve the incident in Postgres**, org-scoped: `SELECT alert_ids FROM incidents WHERE incident_id = $1 AND org_id = $2`. No row → return `null` → the route answers `404` (no cross-org existence oracle; the malformed-UUID case throws on the `$1` cast and is caught → `404`, mirroring `getIncidentDetail`).
2. **Resolve the grouped alerts** org-scoped, reusing the `getIncidentDetail` set-membership shape: `SELECT ${ALERT_COLS} FROM alerts WHERE alert_id = ANY($1::uuid[]) AND org_id = $2`. Collect every row's `source_events`.
3. **Flatten + deduplicate** the `source_events` arrays in TS — `[...new Set(rows.flatMap(r => r.source_events))]`. This follows the repo's canonical array handling (project the `uuid[]` per row as `string[]` + manipulate in TS, like `alert_ids` at `queries.ts:239`); there is **no** `array_agg`/`unnest` precedent in the repo to reuse. An empty set → return `{ incident_id, events: [] }` (no ClickHouse call).
4. **Read ClickHouse** by event id (the cross-store join), reusing the parameterised array-membership pattern of `read-model.ts:210-226`:

   ```sql
   SELECT toString(event_id) AS event_id, toString(agent_id) AS agent_id, activity_id,
          process_pid, process_uid, process_name, image_file_name,
          process_parent_pid, toString(time) AS event_time
   FROM cges_events FINAL
   WHERE org_id = {org:String}
     AND toString(event_id) IN ({ids:Array(String)})
   ORDER BY time ASC
   ```

   `query_params: { org: orgId, ids: eventIds }`, `format: "JSONEachRow"`. `FINAL` collapses the `ReplacingMergeTree` at-least-once duplicates (ADR-0012 §2); `toString(event_id) IN (Array(String))` mirrors how `read-model.ts` matches `UUID` columns against a string array (`toString(agent_id) IN ({agents:Array(String)})`). The result rows map 1:1 to `TimelineEvent`.

### 3. The ClickHouse reader lifecycle (per ADR-0015)

- **Build:** `buildServices` (`services/api/src/services.ts`) constructs `ch = createClient({ url: API_CH_URL, username: API_CH_USER, password: API_CH_PASSWORD, database: API_CH_DB })` — a 1:1 mirror of `services/ingest/src/services.ts:46-51` — and exposes it as `Services.ch`.
- **Lazy:** `createClient` does not connect until the first query; api boot and the three Postgres routes do not depend on ClickHouse availability (ADR-0015 §Compliance).
- **Close:** `Services.close()` migrates to `Promise.allSettled([pool.end(), redis.quit(), ch.close()])` — the style ratified by the architect, aligning with `services/ingest/src/services.ts:74` and ensuring one rejected close does not prevent the others.

## Acceptance criteria

Each AC maps 1:1 to a test under `services/api/test/` (`drill_ac_NNN`). The drill ACs need **Postgres + Redis + ClickHouse** via testcontainers; ClickHouse-via-testcontainers is the same CI-able pattern `services/ingest` already uses on Linux (`services/ingest/test/helpers/backends.ts:41-50`).

- **drill_ac_001 (the marquee — real cross-store join Postgres → ClickHouse).** Seed real `cges_events` rows in ClickHouse + an incident with alerts whose `source_events` point at those event ids. An authenticated `GET /v1/incidents/:id/events` returns `200` with the events **in `time` ASC order**, org-scoped, each carrying the `TimelineEvent` fields. Proves the end-to-end cross-store join.
- **drill_ac_002 (session + org — SECURITY).** A request with **no/invalid** `cgsess` → `401` **before** the handler (`makeRequireSession`); an incident in **another org** → `404` (no cross-org leak, no existence oracle).
- **drill_ac_003 (empty vs absent).** An existing incident whose alerts resolve to **no** `source_events` → `200 { events: [] }`; a **non-existent** incident **or** a non-UUID `:id` → `404`.

## Test scenarios

Per ADR-0005 §Harness obligation.

- **SC-DRILL-001 — the forensic drill path.** Open an incident → fetch its raw-event timeline → events in time order. Realised by drill_ac_001.
- **SC-DRILL-002 — authz boundary.** Unauthenticated drill → `401`; cross-org `:id` → `404`. Realised by drill_ac_002.
- **SC-DRILL-003 — empty vs absent.** Existing-but-no-events → `200 {events:[]}`; absent/malformed → `404`. Realised by drill_ac_003.

## Risks

| Risk | Mitigation |
| --- | --- |
| The api's first ClickHouse client adds a store dependency | Read-only, lazy client (ADR-0015); the three Postgres routes never touch `ch` and do not degrade if ClickHouse is down |
| Cross-store join has no DB-enforced referential integrity | The join is value-match by `event_id` (version-agnostic, ADR-0012 §4); a dangling `source_events` id simply yields no matching event row — the timeline is the events that exist, never an error |
| Test harness adds ClickHouse to the api suite (was Postgres+Redis only) | Mirrors ingest's CI-able testcontainers ClickHouse (`ingest/test/helpers/backends.ts:41-50`); `cges_events` is materialised in the api test ClickHouse (see §Open questions 1) |
| `:id/events` nesting is new to the read-slice | Precedent exists in the api (`auth/routes.ts:92-93`, `/v1/users/:id/role`) |
| Output-shape change could break the dashboard | `IncidentDetail` is unchanged; `source_events` is added only to the internal `AlertRow`/`ALERT_COLS`, never to `ResolvedAlert`/`IncidentDetail` (§Data contracts §2). dash_ac_001 binds the contract and would surface any drift |

## Open questions

1. **`cges_events` materialisation in the api test ClickHouse.** The api test harness applies ingest's **Postgres** migrations in-workspace (`read-schema.ts`), but `cges_events`'s DDL lives in ingest's **private** `bootstrapClickHouse` (`migrate.ts:86-155`), not a migration file. **Recommendation (this SPEC):** a scoped test-only DDL helper in the api harness (`services/api/test/helpers/events-schema.ts`) that creates `cges_events` from the verbatim DDL + an `insertCgesEvent` seed (mirroring `ingest/test/helpers/db.ts:431-473`). **Named debt → trigger:** replace with a shared ClickHouse-schema module (or an exported `bootstrapClickHouse`) when a second api↔ingest ClickHouse table is shared, or on the first un-caught DDL drift. *(Most needs architect review.)*
2. **`API_CH_URL` required vs optional in `EnvSchema`.** **Recommendation:** required `z.string().url()` (mirroring `INGEST_CH_URL`); the lazy client keeps the Postgres routes resilient to a down ClickHouse, so "required config" does not mean "required-at-boot connectivity".
3. **ClickHouse outage on `GET /v1/incidents/:id/events` — `404` vs `503`.** A transient ClickHouse failure on the drill currently returns `404` (mirroring `services/api/src/read/routes.ts:36-49`), conflating *evidence-inaccessible* with *evidence-absent*. Refine to `503` to distinguish a store failure from not-found. Deferred from step 1; revisit when planning the next forensic step.

## Ratification record

Load-bearing decisions for Manuel's gate (recommended-default-and-rationale pattern per SPEC-005..009).

1. **Drill served by the api reading ClickHouse directly** (ADR-0015 Option A), not an ingest endpoint + proxy (Option A1 rejected: first inter-service hop + session-auth replication across the agent boundary).
2. **Singleton CH client on `Services`** (request-path pattern, `heartbeat.ts:55`), not factory-per-call.
3. **`source_events` added to `ALERT_COLS`/`AlertRow` only; `IncidentDetail` untouched** — the dashboard contract does not change.
4. **No schema change, no migration** — the data is already wired; the api adds a reader.
5. **`Services.close()` → `Promise.allSettled`** (ratified style change, aligns with ingest).
6. **`cges_events` test materialisation = scoped DDL helper in the api harness** (§Open questions 1), with named debt + trigger.

## Amendment 2026-06-06: drill order becomes a total order `(time, event_id)`

**What surfaced this.** ADR-0016 (forensic evidence hash-chain — escalón 3) hashes the **canonicalized drill output** as its unit of evidence and accumulates a per-event SHA-256 chain. A reproducible chain requires a **total order** over the timeline's events. The drill as shipped orders `ORDER BY time ASC` with **no secondary tiebreaker** (`services/api/src/read/queries.ts:262`): two `cges_events` rows sharing the same `time` have a **non-deterministic relative order**. The row *set* is already deterministic (`FINAL` collapses `ReplacingMergeTree` duplicates + the TS `Set` dedup of event ids — `queries.ts:251,259`); only the *order* was under-specified.

**The amendment.** The drill's response-order contract gains `event_id` as the secondary tiebreaker: the events are ordered by **`(time ASC, event_id ASC)`** — a total order. This supersedes §Data contracts §1 (`:44`, *"ordered by event time ascending (`time ASC`)"*) and §Operational §2 step 4 (`:80`, the `ORDER BY time ASC` in the ClickHouse query) where they state `time ASC` alone; the original text stays and this amendment governs where they differ.

**Scope of this diff (DOC ONLY).** This amendment **records the contract change in the document only**; it does **not** edit `services/api/src/read/queries.ts`. The `ORDER BY time ASC` → `ORDER BY time ASC, event_id ASC` code change (and a `drill_ac` assertion pinning the tie order) land with ADR-0016's implementing SPEC, not here.

**Effect.**

- **Observable change to row ORDER** for events with identical `time`: their relative order becomes defined and stable (`event_id` ascending). For all other inputs the order is unchanged (still `time ASC` primary).
- **Response SHAPE unchanged.** Same `EventTimeline = { incident_id, events: TimelineEvent[] }`, same `TimelineEvent` fields/types (`services/api/src/read/types.ts:57-67`). No field added or removed.
- **`drill_ac` compatibility.** The existing acceptance criteria assert `time ASC` ordering + set membership (`drill_ac_001`); a total order is a *refinement* of `time ASC` (same primary sort key), so it does not contradict them. The implementing SPEC adds the assertion that pins the same-`time` tie order.

**Status.** SPEC-010 stays **Accepted** (per CLAUDE.md §SPEC amendment workflow). The change is additive at the response-shape level — only the same-`time` row order is newly pinned; no consumer that already relied on `time ASC` breaks.

## Amendment 2026-10-14: a store failure answers `503` (Open question 3 resolved)

**What surfaced it.** Debt #10 and this SPEC's Open question 3: a ClickHouse failure on the drill answers `404`, which conflates evidence that is out of reach with evidence that is absent. SPEC-009's Amendment 2026-10-14 sets the read API's error semantics for every route, this one included.

**The amendment.** A document change; the code follows in the implementing commits of the same sweep (debt #10, handoff-38).

- §Operational's "Errors" bullet and step 1 (`:62`, `:68`): a malformed `:id` still answers `404 { error: "not_found" }`. It is decided before Postgres and ClickHouse are read, against the canonical UUID form, and not by catching the failed cast.
- A Postgres or ClickHouse failure answers `503 { error: "unavailable" }`, and its cause is logged on the server.
- Open question 3 is resolved: `503`.
- No existence oracle: the org-scoped Postgres lookup of step 1 still decides `404` before ClickHouse is read, so only an incident of the session's org can reach a ClickHouse failure.

**Effect.**

- drill_ac_001 to drill_ac_003 are unchanged.
- The `503` cases are SPEC-009's read_ac_007.
- This realises ADR-0015 §Out of scope's item on the `503`-vs-`404` distinction, whose destination was this Open question. The ADR's text stays as written, as its PDF item did when SPEC-013 delivered the report.
- Status stays **Accepted**.

## Amendment 2026-10-15: the api tests run ingest's ClickHouse bootstrap (Open question 1 resolved)

**What surfaced it.** Debt #6 (`docs/handoff-session-26.md`) and this SPEC's Open question 1. The test-only copy of `cges_events`'s DDL that the Open question recommended had drifted: it lacked the `arrived_at` skip index (SPEC-018) and the time-to-live of class 3002 (ADR-0019 §9). Neither changes what the drill reads, so drill_ac_001 did not catch it.

**The amendment.** A record of what the code already does. The code landed first, in the same sweep (`b10bc3d`, debt #6, `docs/handoff-session-39.md`): Open question 1 had already named the shared module as the remedy and the first uncaught drift as its trigger, so the code followed this SPEC as written.

- Ingest's ClickHouse statements move, unchanged, from `bootstrapClickHouse` in `services/ingest/src/db/migrate.ts` into `bootstrapClickHouseTables`, exported by `services/ingest/src/db/clickhouse-bootstrap.ts`. Ingest's bootstrap calls it.
- The api test harness runs that function in its ClickHouse and keeps no DDL of its own. Its `insertCgesEvent` seed stays.
- The `cges_events` columns that §Context and §Data contracts cite at `migrate.ts:137` and `migrate.ts:134-153`, and Open question 1's `bootstrapClickHouse` at `migrate.ts:86-155`, are defined in that module.
- The api test ClickHouse also gets ingest's `heartbeats` table, which no api test reads.
- Open question 1 is resolved: the shared module it named as the replacement.

**Effect.** No change to the drill, its route or its acceptance criteria. Ingest's tables are created by the same statements, in the same order. Status stays **Accepted**.

## Amendment 2026-12-15: connections and logons in the drill

**Status.** Proposed by Claude Code on 2026-12-15. It states what ADR-0016's Amendment 2026-12-15,
items 2, 4 and 6, and ADR-0015's Amendment 2026-12-15, item 4, leave to this SPEC; both were ratified by Manuel on 2026-12-15, and rest on his decisions of that day, in chat, "P1-P11 + red/logon (Recomendado)"
and "a1+b1+c1 (Recomendado)". Its code lands before any rule over
class 4001 or 3002 is loaded (SPEC-030 §Operational §6, item 3). Status stays **Accepted**.

**What surfaced it.** SPEC-030's rules N5 and L4 to L7 cite events of classes 4001 and 3002. The
drill's row has a process event's members and no class (`services/api/src/read/types.ts:63-73`),
and its query reads no other column (`services/api/src/read/queries.ts:386-394`). ADR-0018 §9 and
ADR-0019 §7 require the row to carry `class_uid` before a rule cites another class. ADR-0016's
Amendment 2026-12-15 puts `class_uid` and the classes' members in the sealed unit, and leaves to
this SPEC their names, a member's value where its class does not fill it, and the missing count.

**The amendment.**

*1. The row.* `TimelineEvent` gains `class_uid` and the members of classes 4001 and 3002, each
named as its `cges_events` column (`services/ingest/src/db/clickhouse-bootstrap.ts:116-146`):

| Member | Type | Classes that fill it |
|---|---|---|
| `class_uid` (new) | number: 1007, 4001 or 3002 | all |
| `event_id`, `agent_id`, `activity_id`, `event_time` | as §Data contracts §1 | all |
| `process_pid`, `process_uid` | as §Data contracts §1 | 1007; 4001, its actor's (`""` when it had none) |
| `process_name`, `image_file_name`, `process_parent_pid` | as §Data contracts §1 | 1007 |
| `src_ip` (new) | string | 4001, 3002 |
| `dst_ip`, `net_protocol`, `net_direction` (new) | string | 4001 |
| `src_port`, `dst_port` (new) | number | 4001 |
| `user_uid`, `status_code`, `status_detail`, `auth_protocol`, `src_hostname` (new) | string | 3002 |
| `user_name`, `user_domain` (new) | string; `null` in a viewer's drill (item 4) | 3002 |
| `logon_type_id`, `status_id`, `auth_protocol_id` (new) | number | 3002 |
| `elevated_token` (new) | boolean or `null` | 3002 |

- **Every row carries every member.** A member of the row's class carries its column as stored,
  `""`, `0` and a stored `NULL` included; a member of another class is `null`, never absent and
  never the column's default. The class is the row's `class_uid`, never inferred from its members
  (ADR-0018 §9).
- **A process row keeps its values.** On a row of class 1007 each member of §Data contracts §1
  holds the value and the encoding it held before; the row gains `class_uid` and the new members
  as `null`. A row of class 4001 or 3002 has `null` in each process member its class does not fill;
  no export before this amendment holds such a row, every rule before SPEC-030 citing class 1007.
- **A stable canonical form.** Every member is present on every row, each value a JSON string,
  number, boolean or `null`, never `undefined`, which JSON drops. So `canonicalEvent`
  (`services/api/src/forensic/canonical.ts:24-30`) gives a row the same bytes in the api and in the
  verifier, read back from an export, and those bytes depend on the row's stored columns alone.
- **No other column.** §Out of scope's bullet on `process_command_line` and `subject_user_sid`
  stands; the row names neither, nor `process_created_time` or `process_exit_code`, as before.

*2. The read.* `eventTimelineOf` (`services/api/src/read/queries.ts:376-404`) selects `class_uid`
and the new columns beside §Operational §2 step 4's, with no class filter: the alerts' ids choose
the rows. `FINAL`, the org scope and the total order `(time, event_id)` (the Amendment 2026-06-06)
are unchanged, so an incident's timeline mixes the three classes in that order. Each row is mapped
by its `class_uid`, as item 1 states. In the bundle a row of class 4001 or 3002 is returned once
`cg_api`'s row policy admits it (SPEC-032 §Data contracts §7); before then it counts in item 3.

*3. The cited ids the store did not return.* `EventTimeline` becomes
`{ incident_id, events, missing_cited_events }`.

- **Its value.** The number of distinct ids among the alerts' `source_events`, step 3's set, that no
  returned row carries as its `event_id`: a set difference, never the ids' count less the rows'.
  `0` when the set is empty, with no ClickHouse read, or when every id is returned.
- **What it counts,** without telling them apart: a row deleted at its class's time-to-live (ADR-0016
  Amendment 2026-12-15, item 6), a class the api's row policy does not admit, an id never stored.
- **Outside the chain.** `computeChain` hashes `events` alone, and the signature covers its head.
  The export carries the count beside `events`, as it carries `forensic_pubkey_sha256`
  (`services/api/src/forensic/export.ts:36-49`); the report prints it under its *Timeline*
  heading, outside the integrity block. It vouches for nothing: it says that cited events are
  missing, not which.

*4. A logon's user, by role* (ADR-0015 Amendment 2026-12-15, item 4).

- **The drill**, which every role reads: in an admin's and an analyst's answer a row of class 3002
  carries `user_name` and `user_domain` as stored; in a viewer's it carries `user_uid`, and both
  are `null`. For a viewer the query selects neither column: the api withholds them before
  ClickHouse is asked, not the dashboard.
- **The export and the report**, an admin's and an analyst's alone (SPEC-009's third Amendment
  2026-10-15), seal the row with both (ADR-0016 Amendment 2026-12-15, item 5). A viewer is refused
  them before the `:id` is read, as before. What the drill withholds from a viewer changes no seal.

*5. The verifier.* `verify-export` (SPEC-023 §Operational §11) hashes each event of an export with
the members it carries, adding none and dropping none, and requires neither `class_uid`, nor a
member item 1 adds, nor `missing_cited_events`: its check of the export's shape stays `events`,
`chain_root`, `root_signature` and `forensic_pubkey` (`services/api/src/cli/verify-export.ts:32-41`,
`:69`). An export written before this amendment verifies under the same recorded fingerprint. One
of the same incident made after it seals rows with `class_uid`, so its chain head differs: two
snapshots, each compared with its own `forensic.export` row (ADR-0016 Amendment 2026-12-15, item 4).

*6. What shows the rows.*

- **The report's timeline line** (`services/api/src/forensic/report.ts:67-72`) reads by class: a
  process's, unchanged; a connection's, its direction, protocol, source and destination address
  and port, pid and uid; a logon's, its logon type and status, with the code and the detail on a
  failure, the user's domain, name and uid, the source address and host name, the protocol and the
  elevated token.
- **The dashboard's** `TimelineEvent` and `EventTimeline` (`dashboard/src/lib/api/types.ts:63-78`)
  follow the api's. The incident page's events table (`dashboard/src/components/incident-detail.tsx:160-200`)
  shows each row's class and its class's members, a viewer's logon row its uid, and, when
  `missing_cited_events` is above 0, how many cited events the store did not return.

**Acceptance criteria added.** CI-able, under §Acceptance criteria's terms. drill_ac_001 to
drill_ac_003 stand, their rows of class 1007 now carrying `class_uid` and the new members as `null`.

- **drill_ac_004 (a mixed-class timeline).** `services/api/test/drill-ac-004-mixed-classes.test.ts`.
  An incident whose alerts cite a 1007, a 4001 and a 3002 event, the last two at the same `time`:
  the drill answers the three rows in `(time, event_id)` order, each with its `class_uid`. Each
  member of a row's class equals its seeded column, a connection's `process_uid` `""` and a
  successful logon's `status_code` `""` among them; each member of another class is `null`; the
  three rows have the same members, none absent.
- **drill_ac_005 (the missing count).** `services/api/test/drill-ac-005-missing-cited.test.ts`. Two
  alerts cite four ids, one of them cited by both, one never stored, and one whose row is deleted
  from ClickHouse before the read (`ALTER TABLE ... DELETE` with `mutations_sync = 2`, so the
  deletion has completed): the drill answers the two rows left, with a
  `missing_cited_events` of 2. An incident with no `source_events` answers 0. An analyst's export
  of the first carries the same count, and its `chain_root` is the chain over its `events`: with
  its count changed to 7, the export still verifies.
- **drill_ac_006 (a logon's user by role).** `services/api/test/drill-ac-006-logon-user-by-role.test.ts`.
  On drill_ac_004's incident, an admin's and an analyst's logon row carry the seeded `user_name` and
  `user_domain`. A viewer's carries the seeded `user_uid` and both `null`; its body holds neither
  seeded value, and ClickHouse's `query_log` row of its query, read by the test's administrator
  client after `SYSTEM FLUSH LOGS`, names neither in its `columns`.
- **drill_ac_007 (the sealed classes).** `services/api/test/drill-ac-007-sealed-classes.test.ts`. An
  analyst's export of drill_ac_004's incident holds the three rows as an admin's drill answers them,
  the user's name and domain included, and verifies with `verify-export` against the recorded
  fingerprint. The report of that incident prints item 6's connection and logon lines, the user's
  name and domain among them, and the count. A viewer's export and report still answer `403`.
- **drill_ac_008 (an earlier export verifies).** `services/api/test/drill-ac-008-earlier-export.test.ts`,
  with `services/api/test/fixtures/export-before-2026-12-15.json`: an export of an incident of
  process events, its rows without `class_uid`, written by the export route of the `main` the
  code's branch is cut from and committed unchanged, its key's fingerprint beside it. `verify-export`
  with that fingerprint exits 0 and prints the fixture's event count and chain head; the same file
  with `class_uid` added to one event, or with one member removed from one event, exits 1, "the
  events do not give the export's chain head". SPEC-030's v1det_ac_016 is gated on this test.
- **drill_ac_009 (the incident page).** `dashboard/test/drill-ac-009-incident-events.test.tsx`.
  Given an answer with a row of each class, the events table shows each row's class and members;
  given a viewer's, the logon row shows the uid and no name; a count above 0 is stated. By scope,
  §Acceptance criteria's "Each AC maps 1:1 to a test under `services/api/test/`" reads: under
  `services/api/test/`, or `dashboard/test/` for drill_ac_009.

**Effect.**

- §Data contracts §1's `TimelineEvent` and `EventTimeline` read as items 1 and 3; §Operational §2
  step 4's query as item 2, and its "The result rows map 1:1 to `TimelineEvent`" reads: mapped by
  class (item 1). §Out of scope's bullet on empty CGES fields stands.
- `docs/operations/forensic-verification.md`, whose *What the export and the report carry* says the
  events are process events, the one class the api reads, and lists an event's members, is updated
  in this amendment's code change, through a branch and a pull request (its runbook tests read it).
- ADR-0018 §9's and ADR-0019 §7's condition is met by this amendment's code, which lands before any
  rule over class 4001 or 3002 is loaded (SPEC-030 §Operational §6, item 3).
- **By scope:** SPEC-012 §Data contracts §1 and §3, the unit's members and the export's count (its
  §3's "unchanged by this SPEC" stays a record of that SPEC); SPEC-013 §Data contracts' *Report
  sections* item 3, the timeline's lines and the count.
- The change touches `services/api` and `dashboard` alone, no path of capture or detection, so the
  elevated gate does not apply (CLAUDE.md, compensating control 4).

## References

- [ADR-0015](../adr/0015-readonly-clickhouse-reader-in-api.md) — the boundary decision this SPEC implements.
- [SPEC-009](SPEC-009-read-slice.md) — `:34` (the deferred drill this realises), `:117` (read-only / no CSRF), the `makeRequireSession` + org-scope + route pattern (`services/api/src/read/routes.ts:85-93`) and the `getIncidentDetail` resolution (`queries.ts:216-245`) this extends.
- [SPEC-007](SPEC-007-incident-grouping-mvp.md) / [SPEC-006](SPEC-006-detection-mvp.md) / [SPEC-005](SPEC-005-agent-process-telemetry-windows-etw.md) — `incidents.alert_ids`, `alerts.source_events`, `cges_events` respectively.
- [ADR-0012](../adr/0012-normalize-before-correlate-pipeline.md) — `:151` / §4 (`event_id IN source_events` version-agnostic), §2 (FINAL collapses ReplacingMergeTree duplicates).
- `services/ingest/src/detect/read-model.ts:210-226` — the parameterised array-membership ClickHouse read pattern this query reuses.
- `services/ingest/src/services.ts:46-51` / `:74` + `routes/heartbeat.ts:151` — the singleton client + `Promise.allSettled` close + request-path precedents.
- `services/ingest/test/helpers/backends.ts:41-50` / `db.ts:431-473` — the CI-able ClickHouse testcontainer + `insertCgesEvent` patterns the api harness mirrors.
- [Blueprint](../product/blueprint.md) — `:33` (the forensic-report promise), `:527-535` (the deferred hash-chain).
