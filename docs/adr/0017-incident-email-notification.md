# ADR-0017: Incident email notification — generic SMTP transport, fire-and-forget on incident create, the detection pipeline's first external side-effect

- Status: Accepted
- Date: 2026-06-07
- Last updated: 2026-12-27
- Deciders: Manuel (project owner), Claude (architecture advisor), Claude Code (implementation)

## Context

Blueprint §18 MVP acceptance criterion 4 requires *"Gmail/SMTP notification"* (`../product/blueprint.md:749`), and the MVP narrative says the SOC *"receives an email with the summary"* of a grouped incident (`:740`). Two Accepted SPECs deferred this with the same language — a *"future notifier slice … needs SMTP/Gmail credentials (ask-first)"* (SPEC-007 §Out of scope, `../specs/SPEC-007-incident-grouping-mvp.md:37`; SPEC-008 §Out of scope, `../specs/SPEC-008-auth-core.md:42`), both pointing at Blueprint §16's *"notifier abstraction with SMTP fallback."* SPEC-014 implements that slice for the create case; this ADR records the two load-bearing decisions it rests on.

The notification hangs off the incident write the detection pipeline already performs: `upsertIncident` (`services/ingest/src/detect/incidents.ts:93-142`), called from `runDetectionCycle` (`services/ingest/src/detect/index.ts:46`) right after a genuinely-new alert is persisted (`index.ts:66-83`, guarded by `alertId !== null`). That cycle now has a **production caller** — it no longer runs only under the detection harness (`detect_ac_*`, `incident_ac_*`); its production driver is the in-process TypeScript scheduler added by ADR-0012 Amendment 2026-06-07 (`0012-normalize-before-correlate-pipeline.md:271`); the Go `services/pipeline/` extraction remains deferred to the firehose ADR (`0012-normalize-before-correlate-pipeline.md:236`), decoupled from the prod-caller role. This ADR fixes *where* and *how* notification attaches; with the prod-driver merged, the rest of the detection MVP runs in a standing stack and notification fires in a deployed system.

Two decisions carry weight and are recorded here rather than settled silently in code: the **transport** (a generic-SMTP client vs the Gmail REST API) and the introduction of the **first external side-effect** into a pipeline that has, until now, only ever written to its own databases.

## Decision

### 1. Transport is a generic SMTP client, not the Gmail REST API

Notification is delivered over **generic SMTP** (host / port / credentials / STARTTLS), using a maintained JavaScript SMTP client. Gmail is reached as **one SMTP host among many** (`smtp.gmail.com` with an app password), not through the Gmail REST API.

**Why:** the MVP criterion says *"Gmail/SMTP"* (`../product/blueprint.md:749`), and generic SMTP is the portable subset. The Gmail REST API would couple CyberGuard to Google OAuth (client registration, token refresh, consent) — a dependency that contradicts the self-deployable, on-prem promise of the product (the operator runs against their own mail relay). SMTP works against Gmail, Microsoft 365, a corporate relay, or a local fake-SMTP in tests with no code change. The concrete library (e.g. `nodemailer` or `emailjs`) is an implementation choice settled at the code gate; this ADR fixes only "generic SMTP, not Gmail API / OAuth."

### 2. Notification is the detection pipeline's first external side-effect — fire-and-forget, after the upsert commits, outside its transaction

`upsertIncident` has, until now, been a pure database write, and `runDetectionCycle` has only ever touched ClickHouse and Postgres. Notification is the **first outbound, third-party side-effect** in that loop, and it is bounded as follows:

- **After commit.** The notify is dispatched only **after `upsertIncident` resolves** — i.e. after the incident row is durably written. The send is **outside** the upsert's statement / transaction; it never widens or blocks the write.
- **Fire-and-forget.** A send failure (SMTP unreachable, auth rejected, timeout) is **caught and logged** (observable), and **does not propagate** an error back into `runDetectionCycle`. The detection cycle's success is independent of mail delivery.
- **No synchronous retry.** A single best-effort attempt. Retry / queue / dead-letter is a future increment (§Out of scope), not MVP.

**Why:** the system's source of truth is the **persisted alert and incident**, not the email. Event delivery upstream is deliberately **at-least-once with server-side dedup**, precisely because *"a security agent that silently drops events … undermines the analyst's view"* (ADR-0009 §1, `0009-event-delivery-and-buffer.md:33`); the durable record is therefore authoritative. Notification is a **downstream best-effort projection off that already-durable record** — a missed email is recoverable (the incident is in the dashboard and the read API), unlike a dropped event, which is not. Coupling the reliability of the detection pipeline to a third-party SMTP server would invert that: a flaky mail relay must never be able to fail detection. Best-effort here is correct *because* the upstream is not.

## Alternatives considered

### A1 — Gmail REST API transport

Pros: richer delivery signals; no SMTP relay to operate.

Cons: ties the product to Google OAuth (client registration, token lifecycle, consent screens), breaking the self-deployable promise and excluding non-Gmail operators. Rejected — SMTP reaches Gmail too, without the coupling.

### A2 — Transactional / synchronous notification (block the cycle until sent)

Pros: a stronger delivery guarantee at send time; an email failure is surfaced immediately.

Cons: couples detection-pipeline liveness to a third-party SMTP server; a slow or down relay stalls or fails incident persistence — exactly backwards, since the persisted incident is the truth and the email is the courtesy copy. Rejected — best-effort after commit.

### A3 — Durable queue + retry (outbox / dead-letter) for delivery guarantees

Pros: at-least-once notification; survives transient relay outages.

Cons: introduces a queue, a worker, and delivery-state schema — scope well beyond an MVP notify-only slice, and premature before a production detection driver even exists. Rejected for the MVP; named as the future increment if delivery guarantees are later required.

## Consequences

### Positive

- **MVP criterion 4 is closeable** as a testable capability hung at the correct seam (`upsertIncident`), with no new infrastructure (no queue, no broker, no new service).
- **Pipeline reliability is insulated** from third-party mail: detection cannot be failed by SMTP.
- **Portable** across mail providers (Gmail, M365, corporate relay, fake-SMTP in CI) by configuration alone.

### Negative

- **Test-validated altitude — resolved by the prod-driver.** `runDetectionCycle` now has a production caller — the in-process TypeScript scheduler that drives the cycle in production (ADR-0012 Amendment 2026-06-07, `0012-normalize-before-correlate-pipeline.md:271`) — so notification fires in a deployed system. It is wired at the correct point and exercised end-to-end through the detection harness, and notification activates **without re-touching the seam**. This inherited gap was pre-existing and shared by the whole detection MVP; it is resolved by the prod-driver merge, not by this ADR (which neither widened nor resolved it).
- **Best-effort delivery.** A missed email is silent to the recipient (logged server-side only). Acceptable because the incident is durably recorded and visible in the dashboard / read API; delivery guarantees are a named future increment.

### Neutral

- The notify dispatch lives in `services/ingest` (where detection and the upsert live), the same transitory TypeScript seam ADR-0012 §1 flags as *"debt by construction; ported to Go on the firehose ADR"* (`:213`). When that extraction happens, the notify hook moves with the cycle.
- Operator-set SMTP endpoint, credentials, and recipient are a deployment-contract surface (see §Out of scope and §Compliance); SPEC-014 fixes the env-var **names**, the operator supplies the **values**.

## Compliance

- The notify dispatch **MUST** occur only **after** `upsertIncident` has durably written the incident row, and **MUST** be outside that write's transaction — it MUST NOT widen, delay, or be able to roll back the upsert.
- A notification send failure **MUST** be caught and logged and **MUST NOT** propagate an error into `runDetectionCycle` or alter `DetectCycleResult` — the detection cycle's outcome is independent of mail delivery.
- Notification **MUST** fire only on incident **creation** (a fresh incident row), never on a correlated-update / severity-raise of an existing incident — the create-vs-update signal mirrors `upsertAlert`'s `rowCount === 1` seam (`services/ingest/src/detect/alerts.ts:74`).
- The SMTP endpoint, credentials, sender, and recipient **MUST** come from operator-set `services/ingest` configuration (mirroring `INGEST_CA_PASSPHRASE`, `services/ingest/src/config.ts:61`), and **MUST NOT** be derived from `users.email` (a login identifier owned by `services/api`, an ownership boundary the trigger service MUST NOT cross).
- Transport **MUST** be generic SMTP; it **MUST NOT** depend on the Gmail REST API or Google OAuth.

## Out of scope

Each deferred item names its destination:

- **Escalation notifications** (notify on an existing incident's severity raise) — only incident creation notifies in the MVP. A later notification increment, once an escalation transition is first-classed (today severity rises via `GREATEST` with no emitted transition, `services/ingest/src/detect/incidents.ts:111`).
- **Delivery guarantees** — retry, durable queue / outbox, dead-letter. The A3 future increment; the MVP is a single best-effort attempt.
- **Per-org / templated routing** — recipient is a single operator-set mailbox; per-org templates and routing rules are a later increment.
- **The SOAR playbook** (Blueprint §18 criterion 6, *"1 SOAR playbook operational"*) — a separate MVP item and a separate branch; this ADR is notify-only and does not build the playbook engine (`services/soar/` stays a placeholder).
- **The production detection driver** — the in-process TypeScript scheduler in `services/ingest` that gives `runDetectionCycle` its production caller, specified by ADR-0012 Amendment 2026-06-07 (`0012-normalize-before-correlate-pipeline.md:271`). Inherited gap, now closed by the prod-driver; notification rides whatever drives the cycle. (The Go `services/pipeline/` extraction / event firehose remains deferred to the firehose ADR — `0012-normalize-before-correlate-pipeline.md:236` — but is decoupled from the prod-caller role.)
- **Recipient derived from `users.email`** — rejected on the ownership boundary (the `users` table is owned by `services/api` per SPEC-008; `services/ingest` must not read it). Recipient is config.
- **Concrete SMTP credential / endpoint / recipient values** — a deployment-contract the operator sets at deploy time (owner-STOP, like SPEC-012's `forensic_pubkey` trust anchoring); SPEC-014 declares the var names and the `.env.example` placeholders at the code gate, never a baked-in default.

## Landing checklist (atomic on flip to Accepted)

1. Flip this ADR's `- Status:` from `Proposed` to `Accepted` and bump `- Last updated:`.
2. Flip SPEC-014's `- **Status:**` to `Accepted`; add the ADR-0017 catalog row to `docs/adr/README.md` and the SPEC-014 row to `docs/specs/README.md`.
3. Add the dependency edges: ADR-0017 → ADR-0009 (best-effort notify projects off at-least-once), ADR-0017 → ADR-0012 (the deferred prod-driver the notify rides), ADR-0017 → SPEC-007 (the `upsertIncident` seam), SPEC-014 → ADR-0017.

## Amendment 2026-12-15: an HTTPS webhook beside SMTP

**Status.** Proposed by Claude Code on 2026-12-15, on Manuel's decision of that day on the scope
of v1, in chat, "B ahora, C en v1.1 (Recomendado)": among what v1 adds is a webhook notification,
set by a new deployment variable, `INGEST_NOTIFY_WEBHOOK_URL`; real response is v1.1's. Ratified by Manuel on 2026-12-15 ("sí, ratifico todo, adelante con el código"). Status stays `Accepted`.

**What surfaced it.** §1 fixed one transport, generic SMTP, and §Compliance requires it. A SOC
commonly reads its alerts in a chat tool, whose incoming webhooks take a JSON request posted to a
URL. ADR-0021 left `webhook.post` to a later SOAR SPEC (its §Out of scope), and its §3 lists
`notify.email` as the one live action. Manuel's decision above makes a webhook v1's, set by the
operator.

**The amendment.**

1. **A second transport.** With `INGEST_NOTIFY_WEBHOOK_URL` set, ingest posts each notification
   as one JSON object to that URL. The variable is a new surface of the deployment contract, set by
   the operator as SPEC-014's six are; its name is Manuel's decision above, and the bundle's `.env`
   carries it as SPEC-023 §Data contracts §3 carries the relay's settings (SPEC-014 Amendment
   2026-12-15). It is independent of SMTP: an installation notifies by email, by the webhook, by
   both or by neither. Unset, or empty, the webhook is off.
2. **The body.** One JSON object in UTF-8, sent as `application/json`, which SPEC-014's Amendment
   2026-12-15 states: by default a generic body of CyberGuard's own, whose `text` member a receiver
   can show as a message, beside the incident's fields known at its creation (its id, org, title,
   severity, rule, agent and first time). It holds no field an endpoint writes: no host name, user
   name, process name, image path, command line or address. That SPEC also proposes two fixed
   shapes carrying the same values, those Teams' Workflows webhooks and Slack's incoming webhooks
   read, chosen by a second variable, `INGEST_NOTIFY_WEBHOOK_FORMAT`; that variable was outside
   Manuel's decision above, which named one, and he approved it apart on 2026-12-16
   ("sí a los dos, ratifico ADR-0022 y la variable"). Unset, the generic
   body ships alone, and a receiver that needs another shape maps the body on its side. The body
   has a bound in bytes, which that SPEC fixes.
3. **§2's contract, unchanged.** The webhook fires where the email fires, on an incident's creation
   alone (§Compliance), after the upsert's commit and outside its transaction, in one attempt with
   no retry. A failure is caught and logged, and never reaches `runDetectionCycle` or
   `DetectCycleResult`. With both transports set, the two sends start together and fail apart; the
   cycle waits for both, each within the bounded send's limit, 15 000 ms for SPEC-014's
   notification (SPEC-022 §Operational §6), so a created incident delays the cycle by no more than
   one limit. §2's "fire-and-forget" concerns failure, not time: the send is awaited
   (`services/ingest/src/detect/index.ts:88`), and the threat model states and accepts that delay
   (its Amendment 2026-12-15, §2).
4. **Bounded time and size.** The whole request, its connection, its TLS handshake, its body and
   its answer, ends within that limit, and is aborted when the limit passes; a body over its bound
   is refused before any connection. Of the answer, ingest reads the status, and of its body no
   more than a bound, none in SPEC-014's send, never parsing or logging it; then it closes the
   connection. A `2xx` is a success; any other status is a failure.
5. **No redirect followed, no proxy.** A `3xx` is a failure, and its `Location` is never followed,
   so a receiver cannot send ingest's request to another host. The send connects to the URL's host
   directly, through no proxy.
6. **HTTPS only.** The URL is absolute and `https:`, and the receiver's certificate is verified
   against Node's roots and the URL's host name; the verification is never turned off. No setting
   or flag admits an `http:` URL, in development either: the tests reach a local HTTPS listener
   whose certificate they pass to the send as trusted, which only the tests do (SPEC-014
   Amendment 2026-12-15). A URL of another scheme, malformed, too long, or holding a user name or
   a password stops ingest at its start, the error naming the variable and never its value.
7. **The URL is a secret.** The common receivers carry their credential in the URL's path, and
   whoever holds it posts to the channel. Ingest writes the URL, or any part of it, to no log,
   error, execution record, step detail or answer; a failure logs the error's code or the answer's
   status alone, as SPEC-022 §Operational §6 logs a send's code and not its message. In the bundle
   it lives in `.env`, mode `0600`, and the compose passes it with no default, as it passes
   `CG_SMTP_PASS` (SPEC-023 deploy_ac_001).
8. **A SOAR action, `notify.webhook`.** SPEC-022's Amendment 2026-12-15 adds it to ADR-0021 §3's
   closed list, as ADR-0021 §Out of scope leaves other actions to a later SOAR SPEC. Reversible, as
   ADR-0005 classes a notification, it runs live or in dry-run, as `notify.email` does, and posts
   the playbook's message, with the outcomes of the steps before it, to item 1's URL, within the
   step's bound or the run's remaining time (ADR-0021 §4). It is recorded as skipped when the
   webhook is not set. The URL is never a playbook's parameter: a playbook names the action, not
   where it posts. ADR-0021's `webhook.post`, whose playbook would name its URL, stays out of
   scope.
9. **No new dependency and no new egress.** The request uses Node's own HTTPS client. It leaves
   through ingest's existing egress, the `agents` network that carries its traffic to the SMTP
   relay (ADR-0022 §2, `docs/adr/0022-single-node-production-deployment.md:43`); the api and the
   dashboard gain none.

**Alternatives.**

- A vendor's API (Slack's Web API, Microsoft Graph): rejected, as A1 rejected the Gmail API, for an
  app registration and OAuth per vendor.
- One body that every receiver reads: not found; Teams' Workflows webhooks read an Adaptive Card,
  which Slack's incoming webhooks do not (SPEC-014 Amendment 2026-12-15, *Decisions*, 1).
- The URL set by an admin on the dashboard and kept in Postgres: rejected; it puts a credential,
  and the destination of every notification, within the api's reach.
- Following redirects: rejected (item 5).
- A request signed with a shared key: deferred; the common incoming webhooks check no signature,
  their URL being the credential.
- Retries, or an outbox: still A3, deferred.

**Effect on other sections.**

- The title and §1 name generic SMTP. §1 stands for the email, and the webhook is a second
  transport beside it, which A1's reasons do not touch.
- §2 holds for both transports (item 3). Its "A send failure (SMTP unreachable, auth rejected,
  timeout)" reads with the webhook's failures: the receiver unreachable, its certificate refused,
  a status other than `2xx`, the limit passed.
- §Compliance: "Transport **MUST** be generic SMTP; it **MUST NOT** depend on the Gmail REST API or
  Google OAuth" reads: the transports are generic SMTP and a generic HTTPS webhook, and neither
  depends on a vendor's API or OAuth. Its bullet on the SMTP endpoint, credentials, sender and
  recipient reads with the webhook's URL added. Its other bullets hold for both transports.
- §Consequences: its portability across mail providers holds, and a chat tool's incoming webhook
  joins them; a missed post is as silent to the SOC as a missed email.
- §Out of scope: escalation notifications, delivery guarantees and per-org or templated routing
  stand for both transports; item 2's fixed shapes are not templates an operator writes.
- ADR-0021: §3's table reads with `notify.webhook`, which SPEC-022's Amendment 2026-12-15 adds
  (item 8); `webhook.post` stays in its §Out of scope, and §4's bounds hold for the new action.
- §Context and the landing checklist are records and stand.
- The threat model follows by its Amendment 2026-12-15.

## Amendment 2026-12-25 (SPEC-036): a daily summary of silent computers

**Status.** Proposed by Claude Code on 2026-12-25, with SPEC-036's Amendment of the same date, on Manuel's agreement of that day to a daily email in place of an alert for each laptop that goes silent. Ratified by Manuel the same day ("si a las 5").

**What surfaced it.** §Compliance lets a notification fire on an incident's creation alone. A workstation that goes silent alone and without a goodbye opens no incident, unless an admin marked it as always on or it had an alert in the hour before (SPEC-036), and someone still has to be told of it once.

**The amendment.**

1. **A second email, not tied to an incident.** At most one a day for each org, at a fixed hour, and none when there is nothing to list. SPEC-036 states what it lists.
2. **The email alone.** The webhook does not carry it: it goes to a chat tool, often a third party's, and item 3 would send computers' names there.
3. **It names the computers.** An incident's notification holds no field an endpoint writes (Amendment 2026-12-15, item 2), and that stands. The summary holds each computer's name, without which it cannot be used, cut and cleaned as SPEC-036 states. A computer's name can name a person; it goes to the one mailbox the operator chose, through the operator's own relay.
4. **The same contract otherwise.** One bounded attempt, a failure logged by its code, never in the way of detection. The incident's rule stands: an incident notifies on its creation alone.

**Alternatives.** An incident for each silent workstation: rejected, it is what Manuel refused. A summary in the dashboard alone: rejected, it tells only who opens it. The summary by agent id, without the name: rejected, the reader would have to look each one up.

**Effect on other sections.** §Compliance's third bullet reads "an incident's notification **MUST** fire only on incident creation". Status stays `Accepted`.

## Amendment 2026-12-27 (SPEC-039): five notices about the AI

**Status.** Written by Claude Code on 2026-12-27, with the code of SPEC-039's emails. ADR-0024, which Manuel ratified on 2026-12-26, asks for these emails and leaves this amendment to the SPEC (its *Effect on other documents*, and its Amendment 2026-12-26, point 6), and SPEC-039, accepted that day, states them (§Operational §9). What is new to this ADR is point 4, their tries for a day. Ratified by Manuel the same day ("sí a los cinco correos, intégralo").

**What surfaced it.** §Compliance lets a notification fire on an incident's creation, and the Amendment 2026-12-25 added one email that no incident causes. The AI's triage has five things to say that no incident causes either, and that someone has to read when nobody opens the dashboard.

**The amendment.**

1. **Five more emails, tied to no incident:** the month's spending passed the amount an admin set; the key is refused, or the vendor's account has no credit; the model has changed; the operator's key was removed; what was kept is about to be deleted. The AI's own processes write each as a row of the schema `ai`, and ingest reads the rows and sends each once, from its time on, to the address that receives the incidents.
2. **The email alone.** The webhook does not carry them.
3. **Fixed texts.** Each holds the function's name and the time; the first also the month, the amount and the currency, and the last two the day of the deletion. None holds an event's data, a computer's name or the vendor's words. Ingest checks the form of each value it writes, since the process that writes the rows reads the events.
4. **Tried again for a day.** §2's single attempt and A3 stand for an incident's notification, whose incident is in the dashboard. These five are few, and one of them says when something is deleted for good, so a send that fails is tried again for a day, at each minute's round. There is no queue: the row that says it is the AI's, and ingest records what became of it. When ingest dies between a send and that record, the next start may send the same email again: twice rather than never.
5. **Never in the way of detection.** They have a timer of their own, and no detection cycle waits for them. A failure is logged by its code.

**Alternatives.** An incident for each: rejected, they are no attack and would be counted as one. The dashboard alone: rejected, it tells only who opens it, and a key removed by mistake is noticed by nobody. Sending them from the AI's own container: rejected by ADR-0024 §7, since ingest has the relay.

**Effect on other sections.** §Compliance's third bullet, as the Amendment 2026-12-25 reads it, stands: an incident's notification fires only on incident creation. §2's "No synchronous retry" and §Out of scope's "Delivery guarantees" read "of an incident's notification". Status stays `Accepted`.

## References

- [Blueprint](../product/blueprint.md) — `:749` (MVP criterion 4 *"Gmail/SMTP notification"*; verbatim duplicate at `:664` in the Phase 2 roadmap), `:740` (the *"receives an email with the summary"* narrative), §16 (the *"notifier abstraction with SMTP fallback"* both deferrals cite).
- [SPEC-014](../specs/SPEC-014-incident-notification.md) — the slice this ADR backs: the ingest notify module hung off `upsertIncident` on create.
- [SPEC-007](../specs/SPEC-007-incident-grouping-mvp.md) / [SPEC-008](../specs/SPEC-008-auth-core.md) — the two `§Out of scope` notifier deferrals (`:37` / `:42`); SPEC-014 discharges the incident-notification half (SPEC-008's password-reset / invite email scoping is untouched).
- [ADR-0009](0009-event-delivery-and-buffer.md) — at-least-once event delivery + server-side dedup (`:29,33`); the durable record that best-effort notification projects off.
- [ADR-0012](0012-normalize-before-correlate-pipeline.md) — the transitory TypeScript detect seam (`:28`, `:213`), the in-process TypeScript scheduler that drives `runDetectionCycle` in production (Amendment 2026-06-07, `:271`) — the driver the notify rides — and the deferred Go `services/pipeline/` firehose (`:236`), decoupled from the prod-caller role.
- `services/ingest/src/detect/incidents.ts:93-142` (the `upsertIncident` seam; title `:99`, `GREATEST` severity `:111`), `services/ingest/src/detect/index.ts:67-108` (the new-alert block, the single production insertion point), `services/ingest/src/detect/alerts.ts:74` (the `rowCount` create-vs-existing precedent), `services/ingest/src/config.ts:61` (`INGEST_CA_PASSPHRASE`, the required-secret config pattern).
