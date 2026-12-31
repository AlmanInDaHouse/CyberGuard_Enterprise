# ADR-0015: Read-only ClickHouse reader in `services/api` — the forensic event-drill boundary

- Status: Accepted
- Date: 2026-06-05
- Last updated: 2026-12-31
- Deciders: Manuel (project owner), Claude (architecture advisor), Claude Code (implementation)

## Context

The product promise is *"… an exportable forensic report on the first incident"* (`docs/product/blueprint.md:33`). The forensic report's first dependency is a **drill from an incident down to the raw events** that produced its alerts. A read-only audit (this session) established the repo-grounded facts that force one boundary decision before that drill can be specified:

- **The join key is already wired on both sides.** `alerts.source_events uuid[] NOT NULL` holds the raw event ids (`services/ingest/src/db/migrations/0002_alerts.ts:34`, *">= 1 cges_events.event_id"*), and `cges_events.event_id` is `UUID` and the trailing component of the ClickHouse `ORDER BY (org_id, time, event_id)` key (`services/ingest/src/db/clickhouse-bootstrap.ts:54`, `:70`). The drill is **data-unblocked** — the value-match is version-agnostic (`docs/specs/SPEC-009-read-slice.md:34`).
- **`services/api` reads no ClickHouse today.** The api dependency container wires only Postgres + Redis (`services/api/src/services.ts:11-16`); `config.ts` declares only `API_PG_URL` + `API_REDIS_URL` (`services/api/src/config.ts:8-20`); `@clickhouse/client` is not an api dependency; the api migration applier comment states *"api is Postgres + Redis only"* (`services/api/src/db/migrate.ts:21`). The only ClickHouse-capable service is `services/ingest`.
- **SPEC-009 deliberately cut the drill, naming this exact blocker.** `docs/specs/SPEC-009-read-slice.md:34`: *"… cut by UI cost + it would add the first ClickHouse client to `services/api` (today pg+redis only). Destination: a read-depth increment."* This ADR settles the boundary the increment needs — **where the new ClickHouse read lives** — before its SPEC specifies the mechanics, the same single-layer discipline ADR-0013/ADR-0014 followed.
- **Two ClickHouse client patterns coexist in `ingest`.** A **singleton injected in `Services`** (`services/ingest/src/services.ts:42-51`), used in the **request-path** (the heartbeat route destructures `ch` from `services` — `services/ingest/src/routes/heartbeat.ts:151`), and a **factory-per-call** that opens+closes per invocation (`services/ingest/src/detect/read-model.ts:69-76`), used only by the **background** detection cycle (`services/ingest/src/detect/index.ts:46-55`).
- **The human/agent trust boundary is split (ADR-0014 §3).** `services/api` is the user-facing boundary; `services/ingest` is the agent-mTLS boundary (`services/api/src/app.ts:34-35`). The human session + RBAC primitives (`makeRequireSession`, org-scope) live **only** in `services/api` (`services/api/src/auth/prehandlers.ts`). There is **no** inter-service network call between api and ingest today (audit: grep of `services/api/src` for `fetch(`/`http.request`/`INGEST_` → no matches); they share only the one Postgres instance (`services/api/src/db/migrate.ts:15-21`).

## Decision

### 1. `services/api` acquires a read-only ClickHouse client

`services/api` gains a ClickHouse client used **exclusively for reads** of `cges_events`, to serve the incident→events drill. `services/ingest` retains **sole ownership of writes** to `cges_events` (the agent → ingest → ClickHouse path) and of the table's DDL bootstrap (`services/ingest/src/db/clickhouse-bootstrap.ts:10-134`). The api never writes, alters, or creates ClickHouse objects.

### 2. The client is a singleton on `Services` — the request-path pattern

The reader is a **singleton injected in the api `Services` container**, built once per process in `buildServices` from `API_CH_*` config (mirroring `services/ingest/src/config.ts:44-51` + `services/ingest/src/services.ts:42-51`) and closed symmetrically in `Services.close()`. This is the **request-path** pattern (the precedent is the ingest heartbeat route, which uses the injected `ch` in response to an incoming request — `services/ingest/src/routes/heartbeat.ts:151`), not the factory-per-call pattern (`read-model.ts:69-76`), which is ingest's **background** detection pattern (open+close per cycle) and is unfit for a synchronous `GET`.

### 3. The cross-store join is served by the api reading both stores

The drill resolves the incident and its grouped alerts in **Postgres** (org-scoped, reusing the `getIncidentDetail` resolution pattern), collects the alerts' `source_events`, and reads the raw events from **ClickHouse** by `event_id`. The join `cges_events.event_id = ANY(alerts.source_events)` is a **cross-store** read inside one api request — there is no DB-level foreign key between the Postgres `alerts` and the ClickHouse `cges_events` (different stores), and none is introduced.

## Alternatives considered

### A1 — Endpoint in `ingest` + api proxy

`services/api` calls a **new ingest HTTP endpoint** that serves the timeline; api proxies the result to the dashboard. *Pros:* keeps all ClickHouse access in the one CH-capable service; api stays Postgres+Redis. *Cons (decisive):*

- It introduces the **first inter-service network hop** in the system — there is no precedent today (audit: `services/api/src` has zero `fetch`/HTTP calls to ingest; they communicate only through the shared Postgres instance, `migrate.ts:15-21`). A new network dependency, its failure modes, and its auth all become greenfield.
- It would require **replicating or proxying the human session auth** — `makeRequireSession` + org-scope live **only** in `services/api/src/auth/prehandlers.ts` — into `services/ingest`, the **agent-mTLS** boundary (ADR-0014 §3). That merges two trust boundaries the threat model keeps separate (`services/api/src/app.ts:11-12`).

A read-only CH client in api is the **smaller, boundary-preserving** change. **Rejected.**

### A2 — Factory-per-call client in the request path

Use the `read-model.ts:39-46` factory (open a client, query, `ch.close()` in `finally`) inside the `GET` handler. *Pros:* no long-lived connection. *Cons:* that is ingest's **background** pattern (one client per detection cycle); the **request-path** precedent is the injected singleton (`heartbeat.ts:55`). A connect+close per request adds latency and connection churn to a synchronous read. **Rejected** in favour of the singleton (§2).

## Consequences

### Positive

- **The drill's last structural blocker is removed.** SPEC-009:34 named "no CH client in api" as the cut reason while confirming the data is unblocked; this ADR adds exactly that reader.
- **Trust boundaries preserved.** api stays the user-facing reader; ingest stays the agent-facing writer; no inter-service network hop; the human session auth stays in api.
- **Canonical patterns reused.** Singleton-in-`Services` (request-path, `heartbeat.ts:151`); `API_CH_*` config as a 1:1 mirror of `INGEST_CH_*` (`ingest/config.ts:44-51`); symmetric `ch.close()` in `Services.close()` (`ingest/services.ts:74`).

### Negative

- **`services/api` gains a ClickHouse dependency** (`@clickhouse/client`) and `API_CH_*` config — for **this route only**. The three existing Postgres read routes (`GET /v1/incidents`, `/v1/incidents/:id`, `/v1/alerts`) never touch `ch`. Because `createClient` connects **lazily** (no connection until the first query), a **down ClickHouse does not break boot or the Postgres routes** — only the drill route fails. The Postgres read surface does not degrade.
- **A second store on the api's operational surface.** ClickHouse must be reachable for the drill; this is a new runtime dependency for that one capability.

### Neutral

- **Amends SPEC-009 §Out of scope `:34` BY SCOPE, not by contradiction.** SPEC-009 filed the drill as *deferred-with-destination* ("a read-depth increment"); this ADR + its SPEC (**SPEC-010**) **are** that destination. The drill moves from deferred to delivered. A co-located amendment note is added to SPEC-009 (`## Amendment 2026-06-05`).
- **Does NOT supersede ADR-0003.** ADR-0003 already homes events in ClickHouse; this ADR adds a **reader** in api, it does not re-route storage. `ingest`'s migration isolation (`migrate.ts:15-21`, distinct advisory-lock key + Kysely ledger on the shared Postgres instance) is **untouched** — the api adds **no migration** (no schema change; `source_events` and `cges_events` already exist).
- **Does NOT supersede ADR-0014.** The human/agent boundary stands; api remains the user-facing service. This ADR is consistent with ADR-0014 §3 (it keeps human-facing reads in api rather than crossing into the agent boundary).

## Compliance

- The api ClickHouse client MUST be **read-only in use**: the api MUST NOT issue `INSERT` / `ALTER` / `CREATE` / `DROP` against ClickHouse. `ingest` owns writes and the `cges_events` DDL bootstrap (`clickhouse-bootstrap.ts:10-134`).
- The reader MUST be a **singleton on `Services`** (the request-path pattern, `heartbeat.ts:151`), built from `API_CH_*` and closed in `Services.close()`.
- The Postgres read routes MUST NOT depend on ClickHouse availability: the client is lazy; a ClickHouse outage fails **only** the drill route, never boot or the Postgres reads.
- No new ClickHouse migration or table may be authored in `services/api`; the api reads ingest's `cges_events` as the source of truth.

## Out of scope

Each deferred item names its destination:

- **The drill route / query / read-model / acceptance criteria.** SPEC-010 (the mechanics).
- **Hash-chain / evidence integrity** over the returned events (`docs/product/blueprint.md:527-535`). A later forensic phase.
- **MinIO artifact persistence** and **PDF/HTML render** of the report (ADR-0003 MinIO home; the forensic SPEC). Later phases.
- **Severity / score aggregation per incident** (the incident table stores `cg_mitre` but no severity/score; `0005_incidents.ts`). A future read/scoring increment.
- **A `503`-vs-`404` distinction for a ClickHouse outage on the drill route.** Tracked as a named open question in [SPEC-010](../specs/SPEC-010-forensic-event-drill.md) §Open questions (the drill currently mirrors the detail route's `404`).

## Landing checklist (atomic on flip to Accepted)

When this ADR is ratified Proposed→Accepted, the same commit:

1. Flips the status header to `Accepted`.
2. Adds the catalog row to `docs/adr/README.md`.
3. Adds these dependency edges to `docs/adr/README.md` §Dependencies:
   - `ADR-0015 → ADR-0003` (consumes the ClickHouse storage home as a **reader**; does **not** amend or re-route storage).
   - `ADR-0015 → ADR-0014` (preserves the human/agent trust-boundary split — keeps the read in the user-facing api, not the agent boundary).
   - `ADR-0015 → SPEC-009` (amends-by-scope `:34`: the drill it deferred-with-destination is delivered by this ADR + SPEC-010).

## Amendment 2026-10-14: three routes read ClickHouse

**What surfaced it.** Debt #70 (`docs/handoff-session-38.md`). Three bullets of this ADR say ClickHouse serves the drill alone. Two are in §Consequences/Negative: the api gains a ClickHouse dependency "for **this route only**", and ClickHouse "must be reachable for the drill", "a new runtime dependency for that one capability". The third is in §Compliance: "a ClickHouse outage fails **only** the drill route". Since SPEC-012 and SPEC-013, two more routes read `cges_events` through the same reader: the forensic export (`/v1/incidents/:id/forensic-export`) and the report (`/v1/incidents/:id/report`). SPEC-009's Amendment 2026-10-14 names all three when ClickHouse cannot answer.

**The amendment.** Wherever those three bullets say the drill, its route or its capability, they read: the routes that read `cges_events` — the drill (SPEC-010), the forensic export (SPEC-012) and the report (SPEC-013). Their substance is unchanged:

- the client is lazy;
- a ClickHouse outage fails no boot and no Postgres read route;
- it fails these three routes with a `503` (SPEC-009 Amendment 2026-10-14);
- the reader stays read-only in use and a singleton.

**Effect.** §Out of scope's item on the `503`-vs-`404` distinction gave SPEC-010's Open question 3 as its destination, and SPEC-010's Amendment 2026-10-14 delivered it. That item stays as written, a record of what was deferred, as its PDF item did when SPEC-013 delivered the report. Proposed by Claude Code on 2026-10-14 under Manuel's delegation of that day, and ratified by Manuel the same day, in chat: "si a 1, 2 y  3" (point 3: this amendment). Status stays `Accepted`.

## Amendment 2026-12-15: the event explorer's search

**Status.** Proposed by Claude Code on 2026-12-15, on two of Manuel's decisions of that day, in
chat. On the scope of v1, "B ahora, C en v1.1 (Recomendado)": v1 adds an event explorer, among
other surfaces. On people data and evidence, "a1+b1+c1 (Recomendado)": by a1, an admin and an
analyst see a logon's `user_name`, a viewer sees only its uid, and every explorer query is
audited; by b1, this ADR is amended to allow an org-scoped, read-only search over `cges_events`
with row and time-range limits. Ratified by Manuel on 2026-12-15 ("sí, ratifico todo, adelante con el código"). Status
stays `Accepted`.

**What surfaced it.** §1 gives the api's reader one purpose, "used **exclusively for reads** of
`cges_events`, to serve the incident→events drill", and the Amendment 2026-10-14 extended it to
the three routes that read the events an incident's alerts cite: the drill (SPEC-010), the
forensic export (SPEC-012) and the report (SPEC-013). Each reads by `event_id`, from ids that
Postgres holds. The explorer (SPEC-032) reads otherwise: it searches the events of a time range by
filters, whether or not an alert cites them. In the bundle the api's ClickHouse user reads
`cges_events` alone, and of it the rows of class 1007 alone (SPEC-023 §Operational §4,
`docs/specs/SPEC-023-production-deployment.md:208`); the explorer serves classes 4001 and 3002
too.

**The amendment.**

1. **A second kind of read.** The reader may also serve the event explorer: an org-scoped,
   read-only search of `cges_events` by filters over a time range (SPEC-032). The routes that read
   `cges_events` are then of two kinds. By id, the events that alerts cite, from ids Postgres
   holds: the drill, the export and the report, and an alert's page, which reads the logon its
   alert cites for the user's name (SPEC-031 §Data contracts §5). By filters, the explorer, which
   searches. Between them they read the events of classes 1007, 4001 and 3002, and no other
   table.
2. **Hard limits.** The api applies each of them to every search, and no request lifts one:
   - a time range, required and bounded at both ends, no wider than SPEC-032's maximum;
   - at most SPEC-032's maximum of rows in a page, the next page continuing after the last row of
     the previous one in the order `(time, event_id)`;
   - a query timeout, which the api sends with each query as ClickHouse's `max_execution_time`,
     and which ClickHouse also holds as a ceiling on the api's user, a constraint of that user's
     settings profile, so that neither a request nor a process holding the api's credential lifts
     it. The ceiling binds every query of the api's user, so it also bounds the reads by id, which
     send no timeout of their own and had none; SPEC-032 sets its value, records the times of the
     drill, the export and the report against it, and keeps open their case of a store that grows
     towards it (its Open question 3). A read by id that the ceiling stops answers an error, never
     a partial timeline or a seal over part of one;
   - a bound on the rows a query reads, which the api sends with each query;
   - a rate of searches per user and a bound on the searches one user runs at once, so that
     searches do not starve the detection cycle's reads of the same ClickHouse.

   A request whose range or page is beyond its limit is refused with `400`, and one beyond the
   rate or the searches at once with `429`, each naming the limit. A query that the timeout or the
   rows-read bound stops answers an error, never a partial page. SPEC-032 sets the values; a change
   to one is an amendment of that SPEC, never a parameter of a request.
3. **Only parameterised filters on named columns.** Each search is one fixed query. The org is the
   session's, never the request's; the class is one of item 1's; the range is item 2's; and each
   filter is a column and an operator from a closed list that SPEC-032 names, its value bound as a
   typed ClickHouse query parameter, never written into the query's text. No SQL, expression,
   function, column name, sort order or ClickHouse setting comes from the request. A search
   returns the columns SPEC-032 lists. While roadmap §B2 is parked they name neither the command
   line, `process_command_line`, nor the process's user, `process_user_uid`, the column ADR-0020
   §3 gives its SID, nor the legacy `subject_user_sid`, which ADR-0020 §3 leaves in `cges_events`
   empty and unread; no filter names them either. A SPEC that adds one decides first who sees it,
   as ADR-0020 §4 asks of the first surface that shows the command line or the SID.
4. **A logon's user, by role (a1).** In a row of class 3002, an admin's and an analyst's answer
   carry the logon's `user_name` and `user_domain`; a viewer's carries its `user_uid`, the SID,
   alone. The api withholds the name and the domain before the answer leaves it, not the
   dashboard, and refuses a viewer's filter on either, which would reveal them by elimination. The
   rule holds for every route that returns a logon's user to a viewer, the drill (ADR-0016
   Amendment 2026-12-15) and an alert's page (SPEC-031) included.
5. **Every search audited.** Before it runs a search, the api writes and commits one `audit_log`
   row: the user, the action SPEC-032 names, the outcome, the client's address and, in its detail,
   the range, each filter with its value and the page's position. If the row cannot be written,
   the api answers `503` and runs no query, as the audit view's `audit.read` does (SPEC-026
   §Operational §8). A request that a role refuses writes `access.denied`, as every refused route
   does.
6. **The api's ClickHouse grant.** In the bundle `cg_api` keeps `readonly = 2`, `SELECT` on
   `cyberguard.cges_events` alone, and no system table. Its row policy widens from class 1007 to
   classes 1007, 4001 and 3002, in the SPEC of the first route that returns them, as SPEC-023
   §Operational §4 provides, with deploy_ac_007 amended to assert the three classes and the
   profile's ceiling on the timeout (item 2). The dev stack's shared user is unchanged.
7. **The boundary stands.** The reader writes, alters, creates and drops nothing in ClickHouse; the
   api adds no ClickHouse table or migration; the reader stays the one lazy singleton of §2. A
   ClickHouse outage fails each route of item 1 with `503`, as the Amendment 2026-10-14 fails the
   drill, the export and the report, and fails no boot and no route that reads Postgres alone.

**Effect on other sections.**

- §1: "used **exclusively for reads** of `cges_events`, to serve the incident→events drill" reads:
  used exclusively for reads of `cges_events`, to serve the routes of item 1. Its sentence on
  `ingest`'s ownership of the writes and the DDL stands.
- The Amendment 2026-10-14: "the routes that read `cges_events` — the drill (SPEC-010), the
  forensic export (SPEC-012) and the report (SPEC-013)" reads with an alert's page (SPEC-031) and
  the explorer (SPEC-032) added, and "it fails these three routes with a `503`" reads "it fails
  the routes of the Amendment 2026-12-15, item 1, with a `503`". Its other statements stand, and
  it stays the record of what it decided.
- §3 describes the drill's cross-store read and stands. The explorer reads its rows from ClickHouse
  alone; Postgres holds its session and its audit row.
- §Compliance gains three bullets: the explorer's query is item 3's fixed query, under item 2's
  limits; each search is audited before it runs (item 5); a viewer's answer withholds a logon's
  name and domain (item 4). Its four bullets stand.
- §Context, §Alternatives considered and the landing checklist are records and stand.
- The threat model follows by its Amendment 2026-12-15.

**Alternatives.**

- A search route in `ingest`, proxied by the api: rejected, as A1 rejected it for the drill.
- A query language, SQL or one of the product's own, in the request: rejected; it opens the
  injection and cost surface that the fixed query closes, for searches that v1's closed filters
  cover.
- A second ClickHouse user for the explorer, with limits of its own: rejected for v1; it adds a
  credential to the deployment contract for bounds that the api's query and its user's profile
  already hold.

## Amendment 2026-12-25: the api reads through a view

**Status.** Proposed by Claude Code on 2026-12-25, and ratified by Manuel on 2026-12-26, in chat: "1- si",
the 1 being this amendment. Status stays `Accepted`.

**What surfaced it.** SPEC-021 keeps a process's command line and its user from the api (its §Data
contracts §7). By item 6 of the Amendment 2026-12-15 the api's ClickHouse user reads the table
`cges_events`, and `readonly = 2` lets it send settings. ClickHouse 24.8 adds the text of two
settings to a query as a condition. It does not check the columns they name against the grant, nor,
in a subquery, the settings against the user's profile. So a compromised api could learn what a
column it may not read holds.

**The amendment.** In item 6, "In the bundle `cg_api` keeps `readonly = 2`, `SELECT` on
`cyberguard.cges_events` alone, and no system table" reads: in the bundle `cg_api` keeps
`readonly = 2` and has `SELECT` on the view `cyberguard_api.cges_events` alone, with no right on the
database `cyberguard` and no system table. The view has the columns of `cyberguard.cges_events` that
the api's queries read, named one by one. A query through it reads with the grant, the row policy and
the settings profile of the view's own user, `cg_api_view`, as whom nobody signs in. The row policy
that item 6 widens is this user's. The ceiling on a query's time stays in the profile of `cg_api`
(item 2).

**Effect on other sections.**

- Where this ADR says that the api reads `cges_events`, in the bundle it reads it through the view.
- Items 1 to 5 and 7 stand. The bundle's ClickHouse initialisation makes the view, or the upgrade's
  step on an installed stack; the api makes nothing.
- ADR-0022's bullet on ClickHouse stands: the api's user is read-only and reads, of `cges_events`, only
  the rows of the classes its routes return.
- The dev stack's shared user is unchanged, and reads the table.

**Alternatives.** SPEC-021's Amendment 2026-12-25 gives them, with what was measured: the two settings
fixed in the profile of `cg_api`, the old analyzer fixed beside them, `readonly = 1`, and a table of
their own for the excluded columns.

## Amendment 2026-12-26 (ADR-0024): a third reader of the events

**Status.** Proposed by Claude Code on 2026-12-26, with ADR-0024, and ratified by Manuel the same day ("A la segunda respuesta, digo que sí").

**What surfaced it.** The AI analyst rates each new event and reads the events around a case. Until now ingest and the api alone read ClickHouse.

**The amendment.** The bundle gains a ClickHouse user, `cg_ai`, for the reader of ADR-0024 §2, made as the Amendment 2026-12-25 made the api's: `readonly = 2`, `SELECT` on a view of its own and nothing else, the view defined by a user nobody signs in as, its columns named one by one, over classes 1007, 4001 and 3002. Unlike the api's, its view has a process's command line, its user's SID and their markers. A query's time has a ceiling in the user's profile.

**Effect.** The api's view and rights do not change: it still reads no command line. What the api shows of an investigation it reads from PostgreSQL. Status stays `Accepted`.

## Amendment 2026-12-29 (SPEC-041): the api reads command lines through a second view

**Status.** Proposed by Claude Code on 2026-12-29; ratified by Manuel the same day, in chat: "sí a los tres cambios", the three being this and the two that go with it.

**What surfaced it.** ADR-0020's amendment of the same date: an analyst and an admin see a process's command line. By the
Amendment 2026-12-25 the api reads one view, which does not have it.

**The amendment.** In the bundle `cg_api` also has `SELECT` on a second view, `cyberguard_api.process_command_lines`, made
as the first: the rights of a user of its own, `cg_api_line_view`, as whom nobody signs in, with its row policy and its
fixed settings. It has a process start's org, agent, id and time, its command line and the three markers, and not its
user's SID. The first view does not change. The api reads the second in two ways, for the routes of SPEC-041: by the ids that alerts cite, from ids Postgres
holds; and one event by its agent, its id and its time, which the request names. No search reaches it, and no request
names a text to look for in a line.

**Effect.** "On the view `cyberguard_api.cges_events` alone" (Amendment 2026-12-25) reads: on the two views alone. "It still
reads no command line" (Amendment 2026-12-26) ends with this. Item 1 of the Amendment 2026-12-15 gains that third way to read, one
event by the request's agent, id and time, for the second view alone. Items 2 to 7 stand for the searches. Status stays `Accepted`.

**Alternatives.** The line in the first view, which every search could then name. A sign-in of its own for the second, with
a quota: a new secret in the deployment, left open in SPEC-041.

## Amendment 2026-12-31 (ADR-0025): the account that sudo turned into

**Status.** Proposed by Claude Code on 2026-12-31, with ADR-0025, and ratified by Manuel the same day ("Sí, a las 8", the eight being ADR-0025's Open questions).

**What surfaced it.** On Linux a use of sudo is a row of class 3002 with two accounts in it: who used it, and whom it turned
into. Item 4 of the Amendment 2026-12-15 withholds from a viewer a logon's name and its domain, and knows no other.

**The amendment.** Item 4 holds for the name of the account that sudo turned into as it does for `user_name` and
`user_domain`: an admin's and an analyst's answer carry it, and a viewer's does not. A viewer reads the `user_uid` alone,
which in a logon of Linux is the account's number and not a SID.

**Effect.** In §Compliance, the line that the Amendment 2026-12-15 added on a viewer's answer reads with this. Items 1 to 3
and 5 to 7, and the later amendments, stand. Status stays `Accepted`.

## References

- [SPEC-009](../specs/SPEC-009-read-slice.md) — `:34` cut the drill citing "first ClickHouse client in api"; this ADR removes that blocker. The 3 Postgres read routes (`services/api/src/read/routes.ts`) this ADR leaves untouched.
- [SPEC-010](../specs/SPEC-010-forensic-event-drill.md) — the mechanics this ADR's boundary enables (route, query, read-model, AC).
- [ADR-0003](0003-polyglot-storage.md) — homes events in ClickHouse; consumed (read) here, not amended.
- [ADR-0014](0014-human-authentication-model.md) — the human/agent boundary split (§3) this ADR preserves; the session/RBAC primitives the drill route reuses live in `services/api`.
- `services/ingest/src/services.ts:42-51` + `routes/heartbeat.ts:151` — the singleton-in-`Services` request-path pattern §2 adopts.
- `services/ingest/src/detect/read-model.ts:69-76` — the factory-per-call background pattern §2 rejects for the request path.
- `services/ingest/src/db/clickhouse-bootstrap.ts:10-134` — ingest's ownership of the `cges_events` write/DDL this ADR does not touch.
- [Blueprint](../product/blueprint.md) §2 (`:33` the forensic-report promise the drill serves).
