# SPEC-014: Incident email notification — generic SMTP, fire-and-forget on incident create, hung off the ingest detection upsert

- **ID:** SPEC-014
- **Title:** Incident email notification (criterion MVP 4 — notify-only email on incident creation, generic SMTP fire-and-forget, a module in `services/ingest`)
- **Status:** Accepted
- **Depends on:** ADR-0017 (the two load-bearing decisions — generic-SMTP transport, and fire-and-forget-after-commit as the detection pipeline's first external side-effect); SPEC-007 (the incident grouping `upsertIncident` this hangs off, `services/ingest/src/detect/incidents.ts:93-142`, and its caller `runDetectionCycle`, `services/ingest/src/detect/index.ts:46-114`); SPEC-006 (the detection MVP producing the alerts the incident groups, and the `upsertAlert` create-vs-existing seam mirrored here, `services/ingest/src/detect/alerts.ts:74`). Also SPEC-011 (the incident `severity_id` carried in the email, `incidents.ts:111`); ADR-0009 (the at-least-once event delivery the best-effort notify projects off); ADR-0012 (the transitory TypeScript detect seam this module co-locates with, and the in-process TypeScript scheduler that drives the cycle in production — Amendment 2026-06-07; the deferred Go `services/pipeline/` firehose is decoupled from that role).
- **Authors:** Manuel (project owner), Claude (architecture advisor), Claude Code (implementation)

## Context

Blueprint §18 MVP acceptance criterion 4 requires *"Gmail/SMTP notification"* (`../product/blueprint.md:749`); the MVP narrative says the SOC *"receives an email with the summary"* of a grouped incident (`:740`). SPEC-007 and SPEC-008 deferred it as a *"future notifier slice … needs SMTP/Gmail credentials (ask-first)"* (`SPEC-007-incident-grouping-mvp.md:37`, `SPEC-008-auth-core.md:42`). This SPEC implements that slice for the **create** case, on the decisions fixed in [ADR-0017](../adr/0017-incident-email-notification.md).

A READ-ONLY audit (this session) established the constraints this SPEC fixes; it does not re-debate them:

- Notify-only, criterion MVP 4 — on incident **creation**, not escalation.
- A module in `services/ingest` (where detection and the `upsertIncident` write live), hung off `upsertIncident` (`incidents.ts:93-142`) — the point a future production driver activates without re-touching.
- **Test-validated altitude — resolved by the prod-driver.** `runDetectionCycle` now has a production caller (`index.ts:46`); the gap this SPEC inherited is closed by the prod-driver merge. The capability is wired at the correct seam and exercised through the detection harness — and now also runs in a deployed system, not only under test.
- Generic SMTP, fire-and-forget after the upsert commits (ADR-0017).
- Recipient + SMTP credentials are operator-set `services/ingest` config (deployment-contract), never derived from `users.email`.

## Scope

### In scope

1. A notify module in `services/ingest` that, when `upsertIncident` **inserts a new incident row**, sends one best-effort email to the configured recipient over generic SMTP.
2. A create-vs-update signal on `upsertIncident` (mirroring `upsertAlert`'s `rowCount === 1` seam, `alerts.ts:74`) so the notify fires on **insert** only, never on a correlated-update / severity-raise of an existing incident.
3. The dispatch hung **after** `upsertIncident` resolves, **outside** its transaction, in `runDetectionCycle`'s new-alert block (`index.ts:67-108`); a send failure is caught, logged, and not propagated.
4. The notify config surface in `services/ingest` (EnvSchema, mirroring `INGEST_CA_PASSPHRASE`, `config.ts:61`): SMTP endpoint + credentials + sender + recipient.

### Out of scope

Each names its destination:

- **Escalation notification** — only creation notifies; an existing incident's severity raise (`GREATEST`, `incidents.ts:111`) emits no notification. A later increment, once an escalation transition is first-classed (ADR-0017 §Out of scope).
- **Delivery guarantees** (retry, durable queue / outbox, dead-letter) — the MVP is a single best-effort attempt. A later increment (ADR-0017 §A3).
- **Per-org / templated routing** — a single operator-set recipient; per-org templates are a later increment.
- **The SOAR playbook** (Blueprint §18 criterion 6) — a separate MVP item, separate branch; `services/soar/` stays a placeholder.
- **The production detection driver** — the in-process TypeScript scheduler in `services/ingest` that gives `runDetectionCycle` its production caller, specified by ADR-0012 Amendment 2026-06-07 (`../adr/0012-normalize-before-correlate-pipeline.md:271`). Inherited gap, now closed by the prod-driver; notify rides whatever drives the cycle. (The Go `services/pipeline/` extraction / firehose remains deferred to the firehose ADR — `../adr/0012-normalize-before-correlate-pipeline.md:236` — but is decoupled from the prod-caller role.)
- **Recipient from `users.email`** — ownership boundary (the `users` table is owned by `services/api` per SPEC-008); recipient is config.

## Data contracts

### 1. The notification trigger (create-only)

The notify fires **iff** `upsertIncident` inserts a new incident row. `upsertIncident` today returns `Promise<void>` (`incidents.ts:66-69`) and exposes no create-vs-update signal; the code gate adds one by mirroring `upsertAlert` (`alerts.ts:74`, `result.rowCount === 1 ? alertId : null`) — e.g. a `RETURNING (xmax = 0) AS inserted` on the `INSERT … ON CONFLICT (grouping_key) DO UPDATE` (`incidents.ts:103-113`), where `xmax = 0` marks a fresh insert and a non-zero `xmax` marks a correlated DO UPDATE. A new alert that joins an **existing** incident (same `grouping_key`) updates, not inserts, and MUST NOT notify.

### 2. The email payload (what the SOC receives)

All fields are available at the seam, with no extra read:

- `incident_id` — the incident identity / link (`incidents.ts:104`, UUIDv7).
- `severity_id` — the incident severity at creation (`incidents.ts:104`, `:111`; SPEC-011 OCSF severity).
- `title` — the deterministic `"<canonical-tactics> activity on <agent_id>"` (`incidents.ts:99`).
- `org_id` — the owning org (`incidents.ts:104`; single-org `"default"` in the MVP).

The email body MUST contain at least `incident_id`, the severity, and the title. The exact subject / body format is a code-gate detail; no per-org templating (§Out of scope).

### 3. The config surface (operator-set, deployment-contract)

New `services/ingest` EnvSchema vars (mirroring `INGEST_CA_PASSPHRASE`, `config.ts:61`). **The exact set and names are tentative here and fixed at the code gate** (with `.env.example` wiring); the operator supplies the **values** (owner-STOP deployment-contract, §Open questions):

| Tentative var | Purpose |
| --- | --- |
| `INGEST_SMTP_HOST` | SMTP relay host (Gmail = `smtp.gmail.com`, or M365 / corporate relay) |
| `INGEST_SMTP_PORT` | SMTP port (e.g. 587 STARTTLS) |
| `INGEST_SMTP_USER` | SMTP auth user |
| `INGEST_SMTP_PASS` | SMTP auth secret (`z.string().min(1)`, no default — like `INGEST_CA_PASSPHRASE`) |
| `INGEST_SMTP_FROM` | sender address the email is sent as |
| `INGEST_NOTIFY_RECIPIENT` | the SOC mailbox notifications are sent to |

## Acceptance criteria

Each AC is CI-able with an **in-memory fake SMTP transport** (a spy / JSON transport — no network, no real mail), exercised through the same synthetic-event → `runDetectionCycle` path as the `detect_ac_*` suite (`services/ingest/test/`). No real email is sent.

- **notify_ac_001 (fires on create).** `services/ingest/test/notify-ac-001-on-create.test.ts`. A synthetic new alert that creates a new incident (a fresh `grouping_key`) → the notify transport is invoked exactly once, with an email carrying that incident's `incident_id`, `severity_id`, and `title`. Verified via the fake-transport spy.
- **notify_ac_002 (silent on correlated update).** `notify-ac-002-no-notify-on-update.test.ts`. A second synthetic alert that joins an **existing** incident (same `grouping_key`, an `ON CONFLICT DO UPDATE`) → the notify transport is **not** invoked. Exercises the create-vs-update seam (`xmax = 0`, mirroring `upsertAlert` `alerts.ts:74`).
- **notify_ac_003 (fire-and-forget — send failure does not break the pipeline).** `notify-ac-003-fire-and-forget.test.ts`. With a fake transport that **throws** on send, a new incident still persists (the row is present after `runDetectionCycle`), the cycle resolves successfully (`DetectCycleResult` unchanged, no throw), and the failure is logged. Proves notification does not block or fail detection.
- **notify_ac_004 (email content).** `notify-ac-004-content.test.ts`. The composed email contains the `incident_id`, the severity, and the title (`"<tactics> activity on <agent_id>"`). Asserted on the captured message from the fake transport.

## Test scenarios

Per ADR-0005 §Harness obligation; each maps 1:1 to an AC.

- **SC-NTF-001 — notify on new incident.** New alert → new incident → one email with id + severity + title. Realised by notify_ac_001.
- **SC-NTF-002 — no notify on correlated update.** New alert → existing incident updated → no email. Realised by notify_ac_002.
- **SC-NTF-003 — best-effort isolation.** Transport throws → incident persists, cycle succeeds, failure logged. Realised by notify_ac_003.
- **SC-NTF-004 — email content.** Email carries incident_id + severity + title. Realised by notify_ac_004.

## Compliance

- The notify **MUST** fire only when `upsertIncident` **inserts** a new incident row; it **MUST NOT** fire on a correlated `ON CONFLICT DO UPDATE` of an existing incident (the create-vs-update seam mirrors `upsertAlert` `rowCount === 1`, `alerts.ts:74`).
- The `upsertIncident` write **MUST** commit before the notify is dispatched, and the dispatch **MUST** be outside that write's transaction.
- A notify send failure **MUST** be caught and logged and **MUST NOT** propagate into `runDetectionCycle` or change `DetectCycleResult` — best-effort, fire-and-forget (ADR-0017 §2).
- Transport **MUST** be generic SMTP; it **MUST NOT** use the Gmail REST API / Google OAuth (ADR-0017 §1).
- Recipient, sender, SMTP endpoint, and credentials **MUST** come from operator-set `services/ingest` config (EnvSchema, like `INGEST_CA_PASSPHRASE`, `config.ts:61`) and **MUST NOT** be derived from `users.email` (owned by `services/api`, an ownership boundary).
- This SPEC closes criterion MVP 4 at **test-validated altitude**, now resolved by the prod-driver: `runDetectionCycle` has a production driver (`index.ts:46`), so it **MUST** be read as delivering a testable capability hung at the correct seam **and** firing in a deployed system. The prod-driver (the in-process TypeScript scheduler, ADR-0012 Amendment 2026-06-07) activated notification without re-touching the seam.

## Risks

| Risk | Mitigation |
| --- | --- |
| Notify fires on every correlated re-fire (spam) instead of once per incident | The create-vs-update seam (`xmax = 0`) gates on **insert** only; notify_ac_002 asserts silence on update. |
| A slow / down SMTP relay stalls or fails the detection pipeline | Dispatch is after-commit and fire-and-forget; notify_ac_003 asserts the cycle succeeds and the incident persists even when the transport throws. |
| A missed email goes unnoticed (best-effort, no retry) | The incident is durably persisted and visible in the dashboard / read API; the send failure is logged; delivery guarantees are a named future increment (ADR-0017 §A3). |
| Reading the recipient from `users.email` breaks the service-ownership boundary | Recipient is operator config in `services/ingest`; Compliance forbids deriving it from the `services/api`-owned `users` table. |
| The proposed env-var set is wrong / incomplete as a deployment contract | The var set is tentative (§Data contracts 3) and an owner-STOP Open question; it is fixed (with `.env.example`) at the code gate, never defaulted. |

## Open questions

1. **SMTP endpoint, credentials, sender, and recipient (deployment contract — DEFERRED, owner-STOP).** This SPEC fixes that the notify is configured from operator-set `services/ingest` env vars and proposes the var **names** (§Data contracts 3); it does **not** pick their **values**, nor finalise the exact var set. These are a deployment-contract decision the client operator owns (a new config surface they set), in the same owner-STOP class as SPEC-012's `forensic_pubkey` trust anchoring — not an engineering default chosen by design inertia. **Reopen / settle when:** the code gate lands the EnvSchema fields + `.env.example` placeholders, ratified by Manuel; or the client operating model defines the SOC mailbox.

## Ratification record

Load-bearing decisions for Manuel's gate (recommended-default-and-rationale pattern, per SPEC-005..013):

1. **Notify-only, on incident CREATE** — closes criterion MVP 4's email; escalation is a later increment (no first-class escalation transition exists today).
2. **Module in `services/ingest`, hung off `upsertIncident`** — where detection and the write live; the single production insertion point (`index.ts:38-55`).
3. **Generic SMTP, not Gmail API** — portable, no Google-OAuth coupling; Gmail is one SMTP host (ADR-0017 §1).
4. **Fire-and-forget after commit, outside the transaction** — the persisted incident is the truth; the pipeline's reliability is never coupled to a third-party relay (ADR-0017 §2).
5. **Recipient + credentials are operator config, not `users.email`** — service-ownership boundary; deployment-contract owner-STOP.
6. **Test-validated altitude, honestly** — inherits the no-prod-driver gap (ADR-0012); a testable capability at the right seam, not prod email.
7. **The exact env-var set is tentative** — fixed at the code gate with `.env.example`; values are operator-set (Open question 1).
8. **Doc-only this gate** — ADR-0017 + SPEC-014 at `Proposed`; code (the notify module, the `upsertIncident` create-signal seam, the EnvSchema vars, the four `notify_ac_*` tests) is the next gate.

## Amendment 2026-12-15: a webhook beside the email

**Ratification.** This amendment adds a variable a deployment reads, which CLAUDE.md's *Decision
authority* puts on Manuel's list. Manuel decided the channel and its variable on 2026-12-15,
answering Session 122's first question on v1's scope: "B ahora, C en v1.1 (Recomendado)". v1 sends
a webhook notification, configured by a new deployment variable, `INGEST_NOTIFY_WEBHOOK_URL`. Manuel
ratified this text on 2026-12-15 ("sí, ratifico todo, adelante con el código"), with ADR-0017's Amendment
2026-12-15, on which it depends. It also adds a second variable, `INGEST_NOTIFY_WEBHOOK_FORMAT`
(§3, *Two fixed shapes, approved apart*). That variable was outside his decision, which named one;
Manuel approved it apart on 2026-12-16 ("sí a los dos, ratifico ADR-0022 y la variable") (ADR-0017 Amendment 2026-12-15,
item 2). The SPEC's status stays **Accepted**.

**What surfaced it.** Manuel's decision above. Microsoft Teams and Slack, where a SOC's team often
works, take messages through an incoming webhook: an HTTPS URL that accepts a JSON `POST`. ADR-0017's
Amendment 2026-12-15 admits such a webhook as a second transport beside generic SMTP, under its §2's
terms: after the commit, outside the transaction, fire-and-forget, one attempt. The email stays as it
is.

**The amendment.**

*1. The trigger.* §Data contracts §1 applies unchanged.

- When `INGEST_NOTIFY_WEBHOOK_URL` is set, ingest posts one body to it for each incident that
  `upsertIncident` creates, and none for a correlated update.
- The webhook and the email are independent: either, both or neither may be configured. A deployment
  with the URL and no SMTP block notifies by webhook alone.
- When both are configured, the two sends start together, after the upsert has committed and outside
  its transaction, and the cycle awaits both. Neither waits for the other, and the failure of one
  changes nothing of the other. SPEC-014's share of SPEC-022's NFR-022-002 therefore stays 15 s per
  created incident.
- One attempt, no retry, and no error reaches `runDetectionCycle` (ADR-0017 §2; §Compliance).

*2. The configuration.* One optional variable of `services/ingest`'s EnvSchema, beside the SMTP
block and outside its all-or-nothing rule:

| Variable | Rule |
|---|---|
| `INGEST_NOTIFY_WEBHOOK_URL` | Optional; an empty value counts as unset. An absolute `https:` URL with a host, no user name and no password, at most 2048 characters. Unset: no webhook. |

A refused value stops ingest at its start, with the line of `docs/operations/configuration.md`'s
*Start-up checks*, whose reason never quotes the value: `must be an https URL` (not a URL, another
scheme, or no host); `must not hold a user name or password`; `must be at most 2048 characters`.

The URL is a credential. Teams and Slack put the token that admits a post in the URL itself, so
whoever holds the URL can post into the channel. It lives in the bundle's `.env` beside the relay's
password. The bundle's variable is `CG_NOTIFY_WEBHOOK_URL` (→ `INGEST_NOTIFY_WEBHOOK_URL`), empty in
`deploy/docker/.env.example`, which the compose passes with no default, as it passes `CG_SMTP_PASS`.
The dev compose's is `CG_INGEST_NOTIFY_WEBHOOK_URL`, listed in `infra/dev/.env.example`.

*3. The body.* By default, the generic body: one JSON object of CyberGuard's own, UTF-8, sent as
`application/json; charset=utf-8`:

```json
{
  "text": "[CyberGuard] New incident <incident_id>, severity High (4): <incident title>",
  "kind": "incident.created",
  "incident_id": "<incident_id>",
  "org_id": "<org_id>",
  "title": "<incident title>",
  "severity_id": 4,
  "severity": "High",
  "rule_ids": ["rule.office_spawns_script_host"],
  "agent_id": "<agent_id>",
  "first_seen": "2026-12-15T10:00:00.000Z"
}
```

| Member | Value |
|---|---|
| `text` | `[CyberGuard] New incident <incident_id>, severity <severity> (<severity_id>): <title>`, one line naming the incident's severity, title and id, which a receiver shows as a message (ADR-0017 Amendment 2026-12-15, item 2). |
| `kind` | `incident.created`. SPEC-022's `notify.webhook` step posts `playbook.notify` (SPEC-022 Amendment 2026-12-15). |
| `incident_id` | The incident's `incident_id` (UUIDv7). |
| `org_id` | The owning org. |
| `title` | The incident's title, `"<canonical-tactics> activity on <agent_id>"` (§Data contracts §2). |
| `severity_id` | The incident's severity at creation (SPEC-011), 0 to 6. |
| `severity` | OCSF's caption of `severity_id`: `Unknown`, `Informational`, `Low`, `Medium`, `High`, `Critical` and `Fatal` for 0 to 6. |
| `rule_ids` | The id of the rule whose alert created the incident, as `rules/windows/` writes it. One element at creation; an array, so that a later increment can name more without breaking the body. |
| `agent_id` | The incident's agent. |
| `first_seen` | The creating alert's `event_time` (ADR-0013 §1), ISO 8601 UTC with milliseconds, as `toISOString()` writes it. At creation the incident holds that alert alone, so this is the incident's first event then. |

Every value is known at the seam, with no extra read: `incident_id`, `org_id`, `title` and
`severity_id` as §Data contracts §2 gives them, the agent from the alert the cycle holds, and the
rule's id and the event's time once the seam passes them (§6). The body holds no field an endpoint
writes: no host name, user name, process name, image path or command line. The title names tactics
and the agent's id alone, and a rule's id names the rule. No event content leaves the server for
the receiver, which is often a third party's service.

**Which receivers take it.** A Slack app's incoming webhook shows the top-level `text` as a message,
and a Teams incoming webhook that takes that shape does too. A Teams Workflows flow made from the
template "Post to a channel when a webhook request is received" expects an `attachments` array of
Adaptive Cards instead: with the generic body, its operator adds a step that maps the body, `text`
and the other members, into a card, on the receiver's side; with the format variable below, the operator
sets `teams` instead (ADR-0017 Amendment 2026-12-15, item 2). A receiver that takes any JSON (a
SOAR or ticketing tool, a Slack workflow's webhook trigger) reads the generic body's members
directly. `docs/operations/configuration.md` gives the operator these cases.

**Two fixed shapes, approved apart.** Manuel approved this part apart from the rest of the
amendment on 2026-12-16 (its *Ratification*). It adds one optional variable of `services/ingest`'s EnvSchema:

| Variable | Rule |
|---|---|
| `INGEST_NOTIFY_WEBHOOK_FORMAT` | Optional; `generic`, `teams` or `slack`; empty or unset is `generic`. Any other value stops ingest at its start, with the reason `must be one of generic, teams, slack`. Without `INGEST_NOTIFY_WEBHOOK_URL` it has no effect. |

It is not a credential. The bundle's variable is `CG_NOTIFY_WEBHOOK_FORMAT`
(→ `INGEST_NOTIFY_WEBHOOK_FORMAT`), passed as `${CG_NOTIFY_WEBHOOK_FORMAT:-}` and empty in
`deploy/docker/.env.example`; the dev compose's is `CG_INGEST_NOTIFY_WEBHOOK_FORMAT`.

Each shape carries the generic body's values and no other; none is a template an operator writes
(ADR-0017 Amendment 2026-12-15, *Effect on other sections*, §Out of scope). The *facts* below are
one per member of the generic body but `text` and `kind`, in the generic body's order, each titled
with the member's name and holding its value as text: a number in decimal, `rule_ids` joined by a
comma and a space. SPEC-022's step adds its own members to the generic body (SPEC-022 Amendment 2026-12-15), so
they become facts too.

- **`generic`:** the body above.
- **`teams`:** the shape of Microsoft's example for a Teams Workflows webhook, which the template
  above posts to a channel with no step added:

  ```json
  {
    "type": "message",
    "attachments": [
      {
        "contentType": "application/vnd.microsoft.card.adaptive",
        "contentUrl": null,
        "content": {
          "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
          "type": "AdaptiveCard",
          "version": "1.2",
          "body": [
            { "type": "TextBlock", "text": "<text's first line>", "weight": "Bolder", "wrap": true },
            { "type": "FactSet", "facts": [ { "title": "incident_id", "value": "<incident_id>" } ] }
          ]
        }
      }
    ]
  }
  ```

  The first `TextBlock` holds `text`'s first line. Where `text` has more lines (SPEC-022's step),
  a second `TextBlock`, with `wrap` true, holds the rest, before the `FactSet`. The `FactSet`
  holds every fact, of which the example shows the first.
- **`slack`:** `{ "text": "<text>" }`, one member alone: `text`, then one line per fact,
  `<name>: <value>`. Before it is sent, `&`, `<` and `>` in it are written `&amp;`, `&lt;` and
  `&gt;`, as Slack requires of a message's text, so that no part of it reads as a link or a
  mention.

The bound of §4, 32 768 bytes, holds for each shape: SPEC-014's bodies are a few hundred bytes, and
SPEC-022's cut keeps its step's under the bound in every shape (SPEC-022 Amendment 2026-12-15).

*4. The send.*

- One `POST` to the URL, through Node's built-in HTTPS client (`node:https`); no new dependency.
  Besides the headers that client writes itself (`Host`, `Connection`), its headers are
  `Content-Type: application/json; charset=utf-8`, `Content-Length` and `User-Agent: CyberGuard`,
  and no other: no cookie, no `Authorization`.
- **TLS.** The receiver's certificate is verified against Node's roots, with those
  `NODE_EXTRA_CA_CERTS` adds when the process's environment sets it, and against the URL's host
  name, at Node's minimum TLS version; the verification is never turned off. The bundle sets no
  `NODE_EXTRA_CA_CERTS`, and no variable of ingest names the receiver's CA: `INGEST_SMTP_CA_FILE`
  names the relay's (SPEC-023), and this send does not read it (*Open questions*, 3). The send takes
  optional trusted roots, which only the tests pass, through the option by which the SMTP send takes
  the tests' roots or `INGEST_SMTP_CA_FILE`'s (SPEC-022 Amendment 2026-10-15; SPEC-023).
- **`https:` alone.** No flag admits an `http:` URL, in development either: the tests reach their
  local listener over HTTPS, with their own trusted roots (*Decisions*, 7).
- **No proxy, no redirect.** The send connects to the URL's host directly and reads no proxy variable
  (`HTTPS_PROXY` and the like). It follows no redirect: a `3xx` answer is a failure.
- **The answer.** Its status decides: a `2xx` is a success. The send never reads the answer's body,
  and closes the connection once it has the status.
- **Bounds.**
  - The body is at most 32 768 bytes. A larger one is refused before any connection, with
    `EBODYTOOLARGE`. SPEC-014's body cannot reach that size, and SPEC-022's step cuts its texts so
    that its body cannot either.
  - The connection, TCP and TLS together, within 5000 ms, and no more than 10 000 ms of silence on
    the socket after it; either one exceeded is a failure, `ETIMEDOUT`.
  - The send's limit: 15 000 ms for this notification (`NOTIFY_SEND_LIMIT_MS`, SPEC-022
    §Operational §6), the step's for SPEC-022's step. At it the request is destroyed, so no send
    outlives it, and the send fails with `ESENDLIMIT`, as the email's does. The carrier holds one
    limit (`sendLimitMs`, which only a test shortens), and each send, the email's and the
    webhook's, takes it apart, counted from the moment the two start together.

*5. Failures, and what is recorded.* Each failure is reported by a code, written as
`sendFailureCode` (`services/ingest/src/notify/errors.ts`) writes the email's: the code, then the
numeric status where the receiver answered.

| Failure | Code |
|---|---|
| The URL's host does not resolve | Node's code, `ENOTFOUND` or `EAI_AGAIN` |
| The connection is refused or reset | `ECONNREFUSED`, `ECONNRESET` |
| No connection within 5000 ms, or 10 000 ms of silence | `ETIMEDOUT` |
| A certificate the send does not verify | Its verification's code, as the SMTP send gives it (`UNABLE_TO_VERIFY_LEAF_SIGNATURE`, `ERR_TLS_CERT_ALTNAME_INVALID`, …) |
| A `3xx` answer | `EREDIRECT <status>` |
| Any other answer outside `2xx`: a URL the receiver does not know, a body it refuses, a rate limit (`429`) | `EHTTP <status>` |
| A body over 32 768 bytes | `EBODYTOOLARGE` |
| The send's limit reached | `ESENDLIMIT` |
| Anything else | `unknown` |

The result is recorded as the email's is. A failure is logged at `warn`, `incident notification send
failed`, with `channel: "webhook"`, its `code` and the `incident_id`. The email's failure line gains
`channel: "email"`. A success writes no line, as the email's does. Whatever fails, the incident
persists, the cycle goes on, and nothing is retried.

The URL is never written. No log line, record, start-up refusal or error that leaves the notify
module holds the URL or any part of it, its host included. Neither the body nor the answer is ever
logged.

*6. Where the code attaches.*

- `services/ingest/src/notify/webhook.ts`, new: the body, its shapes of §3, and the send, which
  posts a body under the time limit it is given.
- `services/ingest/src/notify/index.ts`: the notify carrier holds the email part, the webhook part, or
  both, and is absent when neither is configured; `notifyIncidentCreated` starts the configured sends
  together and awaits them all, never throwing.
- `services/ingest/src/notify/errors.ts`: the codes of §5.
- `services/ingest/src/config.ts`, `services/ingest/src/notify/transport.ts` and
  `services/ingest/src/services.ts`: the variable, its checks, and the carrier, built once at boot.
- `services/ingest/src/detect/index.ts`: the seam passes the creating alert's `rule_id` and
  `event_time`. That path is under the elevated gate (CLAUDE.md, *Developer-local SPEC-006 marquee
  validation* §6), so the change runs it.
- `deploy/docker/docker-compose.yml`, `deploy/docker/.env.example`, `infra/dev/docker-compose.dev.yml`
  and `infra/dev/.env.example`: the variable of §2, and its format's.
  `deploy/docker/test/compose.test.mjs` asserts the URL's mapping, with no default, as it asserts
  `CG_SMTP_PASS`'s.
- `docs/operations/configuration.md`: the bundle variables under *Notification*, with §3's receivers;
  ingest's outbound connection to the URL's host and port under *Ports to open*; the refusals of §2
  under *Start-up checks*. `docs/operations/data-protection.md`'s *Notifications*: what the body
  holds, and that it goes to the receiver the URL names.

**Decisions.**

1. *A generic body by default, and two fixed shapes approved apart.* No single body was found that
   every receiver accepts as its documented template reads it: Teams' Workflows template reads an
   `attachments` array of Adaptive Cards and fails without one, while a Slack incoming webhook reads
   `text` or `blocks` and treats `attachments` as its own legacy attachments. Alternatives:
   - the generic body alone, which a Teams workflow maps on its side. It is the default, and what
     ships when the format variable is unset; the variable is a second one a deployment reads,
     outside Manuel's decision of 2026-12-15, which named one, and he approved it apart on
     2026-12-16 (ADR-0017 Amendment 2026-12-15, item 2);
   - the format guessed from the URL's host, which fails silently when a service moves its webhooks
     to another host;
   - a template the operator writes, which is code an operator writes, and the templated routing
     ADR-0017 §Out of scope defers.

   The two shapes are fixed in the code and carry the generic body's values alone, so a SOC that
   reads Teams sees the notification with no step to build, and a format adds no field an endpoint
   writes.
2. *No redirect followed.* Alternative: follow redirects to HTTPS URLs. A redirect would send the body
   to an address the operator never set; the operator sets the final URL.
3. *No field an endpoint writes.* Alternative: the agent's host name, which an analyst would want to
   read. The body goes to a service outside the deployment, and a host name often names a person; the
   dashboard holds it. Adding it is Manuel's (*Open questions*, 4).
4. *The two sends together.* Alternative: the email, then the webhook. That would double the cycle's
   delay per created incident, to 30 s, for no ordering the SOC needs.
5. *The answer's body never read.* Alternative: read and log a bounded part of it, which names the
   cause in some services' answers. The answer is the receiver's text, can echo the request, and the
   status tells a wrong URL from a refused body or a rate limit.
6. *`rule_ids` as an array*, of one element at creation. Alternative: a single `rule_id`, which a later
   increment naming more rules would have to break.
7. *No `http:` URL, in development either,* as ADR-0017's Amendment 2026-12-15, item 6, says: no
   setting admits one. Alternative: a development flag that admits `http:`, refused by the
   production compose's test. No test needs it, since the tests use HTTPS with their own trusted
   roots, and a flag left set would post the URL, a credential, in clear.

**Acceptance criteria added.** Each is CI-able, with a local HTTPS listener whose certificate the test
passes as the send's trusted roots, and the spy mailer of notify_ac_001; nothing leaves the host.

- **notify_ac_005 (webhook on create).** `services/ingest/test/notify-ac-005-webhook-on-create.test.ts`.
  Through `runDetectionCycle`, with the webhook pointed at the listener and no SMTP block:
  - a synthetic alert that creates an incident gives exactly one `POST`, whose members equal the
    incident's row (`incident_id`, `org_id`, `title`, `severity_id`), the creating alert's `rule_id`
    and `event_time`, and its agent;
  - a second alert that joins that incident gives no `POST`;
  - with the spy mailer configured too, the creation gives one email and one `POST`; with the mailer
    held for 2000 ms, the `POST` arrives before the email's send ends.
- **notify_ac_006 (the request).** `services/ingest/test/notify-ac-006-webhook-request.test.ts`. As
  the listener receives it:
  - a `POST` to the URL's path and query, with `Content-Type: application/json; charset=utf-8`,
    `User-Agent: CyberGuard`, and no `Cookie` or `Authorization`;
  - with no format set, a body of exactly the generic body's members of §3, `text` the one line §3
    gives, `severity` the caption of `severity_id` for each of 0 to 6, and `first_seen` in
    `toISOString()`'s form.
- **notify_ac_007 (failures and bounds).** `services/ingest/test/notify-ac-007-webhook-failures.test.ts`.
  Each of these is logged once at `warn` with `channel: "webhook"` and the code; in each, the cycle
  returns, the incident persists, and the spy mailer still receives its email:
  - an answer `302` whose `Location` names a second listener: `EREDIRECT 302`, and the second listener
    receives nothing;
  - an answer `500`: `EHTTP 500`; an answer `429`: `EHTTP 429`;
  - a listener that accepts and never answers, the carrier's limit shortened to 300 ms: `ESENDLIMIT`,
    within 300 ms and a margin, while the spy mailer, which answers at once, still delivers;
  - a listener that accepts the TCP connection and never answers the TLS handshake: `ETIMEDOUT`,
    within the 5000 ms connection timeout;
  - a listener whose certificate is not among the trusted roots: its verification's code;
  - a closed port: `ECONNREFUSED`;
  - the send called directly with a body over 32 768 bytes: `EBODYTOOLARGE`, and no connection
    reaches the listener.
- **notify_ac_008 (the URL never written).** `services/ingest/test/notify-ac-008-webhook-no-url.test.ts`.
  With a URL whose host, path and query each hold a marker, across a success and each failure of
  notify_ac_007, no captured log line holds a marker. A start-up refusal of a malformed URL that holds
  a marker does not hold it either.
- **notify_ac_009 (configuration).** `services/ingest/test/notify-ac-009-webhook-config.test.ts`.
  - The configuration refuses, with the reasons of §2, an `http:` URL, a string that is not a URL, a
    URL with a user name, and one over 2048 characters.
  - An empty value counts as unset.
  - The URL alone gives a carrier with the webhook part and no email part; neither the URL nor the
    SMTP block set gives no carrier, as before.
- **notify_ac_010 (the fixed shapes, §3's).**
  `services/ingest/test/notify-ac-010-webhook-formats.test.ts`.
  - The configuration refuses a format other than `generic`, `teams` and `slack` with §3's reason,
    and reads an empty one as `generic`.
  - Through `runDetectionCycle`, with the webhook pointed at the listener: with `teams`, the body
    is §3's card, whose first `TextBlock` holds the generic body's `text` and whose `FactSet` holds
    one fact per member of the generic body but `text` and `kind`, in its order, with its value;
    with `slack`, the body holds `text` alone, the generic `text`, then a line per fact.
  - With `slack`, the body built directly for a title that holds `&`, `<` and `>` (no incident's
    title holds them) has them written `&amp;`, `&lt;` and `&gt;`.

**Test scenarios added.**

- **SC-NTF-005 — webhook on a new incident.** One `POST` per created incident, none on an update, the
  email beside it. Realised by notify_ac_005.
- **SC-NTF-006 — the request a receiver reads.** Realised by notify_ac_006.
- **SC-NTF-007 — a failing receiver does not touch detection or the email.** Realised by
  notify_ac_007.
- **SC-NTF-008 — the URL is a credential.** Realised by notify_ac_008 and notify_ac_009.
- **SC-NTF-009 — a Teams or Slack receiver reads its own shape.** Realised by notify_ac_010.

**Compliance added.**

- The webhook **MUST** fire under the same trigger as the email: on an incident's creation only,
  after the upsert commits, outside its transaction, and its failure **MUST NOT** propagate into
  `runDetectionCycle` or change `DetectCycleResult`.
- The webhook **MUST** use HTTPS with the receiver's certificate verified, **MUST NOT** follow a
  redirect, and **MUST** be bounded as §4 states.
- No log line, record or start-up refusal **MUST** hold the webhook URL or any part of it.
- The body **MUST NOT** hold a field an endpoint writes.
- §Compliance's "Transport **MUST** be generic SMTP" applies to the email. The webhook is the second
  transport ADR-0017's Amendment 2026-12-15 admits; neither uses the Gmail REST API or Google OAuth.

**Risks added.**

| Risk | Mitigation |
| --- | --- |
| The URL leaks, and anyone posts into the SOC's channel | It is never logged or recorded (notify_ac_008); it lives in `.env`, root's, mode `0600`. The remedy is the receiver's: a new URL, set in `.env`. |
| The body reaches a third party's service | It holds no field an endpoint writes (§3); the operator chooses the receiver. |
| A burst of incidents meets the receiver's rate limit | Each refused `POST` is logged `EHTTP 429`; the incidents persist and are in the dashboard. No batching in v1. |
| A receiver does not show the body as it is: a Teams workflow made from its template, or a service that changes what it accepts | The bodies are fixed in one module; *Which receivers take it* (§3) names the mapping a Teams workflow needs with the generic body; §3's format variable adds the shape that workflow reads (*Open questions*, 5). |
| An egress filter blocks ingest's connection to the receiver | *Ports to open* names the outbound connection; the failure's code names the cause. |

**Effect.**

- §Scope: *In scope* gains the webhook of this amendment. §Data contracts §3 gains §2's variable,
  and the format's. §Data contracts §2's email payload is unchanged.
- §Compliance: as *Compliance added* says.
- notify_ac_001 to notify_ac_004 are unchanged, and pass with no webhook configured. A deployment that
  leaves the URL unset behaves as before, except that the email's failure line gains `channel:
  "email"`.
- SPEC-022's NFR-022-002 is unchanged (§1). SPEC-022's Amendment 2026-12-15 uses this send for its
  `notify.webhook` step.

**Open questions this amendment adds,** numbered after §Open questions' first:

- **2. The dashboard link.** No variable of ingest holds the dashboard's address. The bundle's
  `CG_DASHBOARD_HOSTNAME` and `CG_HTTPS_PORT` do, and the incident's page is `/incidents/<id>`
  (`dashboard/app/incidents/[id]/`). The compose could give ingest an `INGEST_DASHBOARD_URL` derived
  from them, with no new variable for the operator to set; it is still a new variable a deployment
  reads, which is Manuel's. **Reopen when** Manuel says yes to it: the body then gains `url`, an
  additive change.
- **3. A receiver behind a private CA, or reached through an HTTP proxy.** v1 trusts Node's roots and
  connects directly. The relay has `INGEST_SMTP_CA_FILE` (SPEC-023); the receiver has no like of it.
  **Reopen when** a client's operator needs either: each adds a variable, which is Manuel's.
- **4. The host name in the body.** Personal data sent to a third party's service (*Decisions*, 3).
  **Reopen when** Manuel asks for it.
- **5. `INGEST_NOTIFY_WEBHOOK_FORMAT`** (§3, *Two fixed shapes, approved apart*; *Decisions*, 1).
  A second variable a deployment reads, outside Manuel's decision of 2026-12-15, so his.
  **Settled:** Manuel approved it on 2026-12-16 ("sí a los dos, ratifico ADR-0022 y la variable"); §3's shapes and
  notify_ac_010 stand.

## Amendment 2026-12-27: five emails about the AI, tied to no incident

**What surfaced it.** SPEC-039 §Operational §9 has ingest send five emails with this SPEC's mailer, and names this amendment among its *Effect on other documents*. ADR-0017's Amendment 2026-12-27 admits them. It is additive: the incident's email and webhook, and every criterion here, stay as they are. The SPEC's status stays **Accepted**.

**The amendment.**

*1. What is sent.* The rows of `ai.notices`, of the kinds `amount_passed`, `key_refused`, `model_changed`, `key_removed` and `deletion_near`. Each is one email from `INGEST_SMTP_FROM` to `INGEST_NOTIFY_RECIPIENT`, through the bounded send of the incident's, within the same 15 s. The webhook gets none.

*2. When.*

- Ingest reads the notices at its start and every minute, on a timer of its own, apart from detection's and from the deletion's (SPEC-039 §Data contracts §5). A round sends them one after another, 10 at most, first those never tried and then those tried longest ago, and reads each again just before its send.
- A notice is sent from its `send_from` on, once. One with `withdrawn_at` is not sent. One whose `send_from` is a week back or more is not sent either: a relay configured months later sends no old news.
- With no SMTP block, nothing is read and nothing fails.

*3. The record.* `ai_notice_sends`, a table of ingest's schema (migration `0018_ai_notice_sends`): `notice_id`, `first_tried_at`, `last_tried_at`, `last_error`, and `sent_at` or `given_up_at`. Ingest's runtime role may read, insert, and change what it learns of a try. It has no key to `ai.notices`, whose schema is another role's and may be missing.

*4. A failure.*

- A send that fails is tried again at each minute's round, in its turn when more than 10 are due, until 24 hours have passed since the first try. Then it is given up. One that was withdrawn meanwhile is not tried again, and nothing more is said of it.
- The log has one line, `AI notice send failed`, with `channel: "email"`, the code and the notice's id, when a try fails with another code than the try before, and not one for each try; and one line when the notice is given up.
- When the notices cannot be read, that is one line, `ai_notices_failed`, with the error's code, and another when they can.

*5. Once, and what happens when ingest stops.* The try's row is written before the send and its outcome after it. When ingest dies after the relay took the email and before the outcome is written, nobody knows whether it left, and the next start sends it again, when it comes within the day of tries. When ingest goes on and only the record failed, the record is written later and the email is not repeated.

*6. The texts.* The subject is `[CyberGuard] AI triage: …`. The body holds what happened, the function's name, the time in UTC, and what to do or what goes on; `amount_passed` adds the month, the amount and the currency; `key_removed` and `deletion_near` add the day of the deletion, and say that putting the key back before it keeps what was kept. These values come from the notice's `numbers`:

| Kind | `numbers` |
|---|---|
| `amount_passed` | `{ "month": "2026-12", "amount": "50.00", "currency": "EUR" }`: the month in UTC, at most two decimals, `EUR` or `USD` |
| `key_removed`, `deletion_near` | `{ "deletion_day": "2027-01-26" }`, in UTC |
| `key_refused`, `model_changed` | nothing |

A notice whose kind, function or numbers are of another form is not sent. It is one line, `AI notice cannot be read, not sent`, and holds back no other. The AI's reader writes these rows and sees the events, so nothing of a row is copied to an email without its form being checked. What else `numbers` holds is ignored.

**Decisions.**

1. *Twice rather than never,* when ingest dies between a send and its record, and starts again within the day of tries. *Discarded:* the daily summary's order (SPEC-036 Amendment 2026-12-25 §4), which records first and so may send nothing. A summary comes again the next day; the notice of a deletion does not.
2. *A week, for old news.* *Discarded:* sending all that was ever written once a relay exists; and marking them as passed over while there is none, which needs a round with no relay.
3. *Each minute, with no growing wait.* *Discarded:* a schedule of tries, for a relay that ingest already calls at each incident.
4. *No org in the text.* SPEC-039 lists what each text holds, and the org is not in it. *Reopen* with the first installation of more than one org.

**Acceptance criteria.** SPEC-039's triage_ac_018 and, for the two emails of a removed key, triage_ac_023: `services/ingest/test/triage-ac-018-emails.test.ts`.

**Effect.** §Compliance's first bullet and §Out of scope's *Delivery guarantees* read of an incident's notification. §Data contracts §3's variables are unchanged, and none is added.

## References

- [ADR-0017](../adr/0017-incident-email-notification.md) — the two load-bearing decisions this SPEC implements (generic SMTP; fire-and-forget first side-effect).
- [Blueprint](../product/blueprint.md) — `:749` (MVP criterion 4 *"Gmail/SMTP notification"*; duplicate `:664`), `:740` (the *"receives an email with the summary"* narrative), §16 (the *"notifier abstraction with SMTP fallback"* origin).
- [SPEC-007](SPEC-007-incident-grouping-mvp.md) — the incident grouping `upsertIncident` this hangs off; its `§Out of scope:37` notifier deferral this supersedes. Code: `services/ingest/src/detect/incidents.ts:93-142` (`upsertIncident`; title `:99`, `GREATEST` `:111`), `services/ingest/src/detect/index.ts:67-108` (the new-alert block).
- [SPEC-008](SPEC-008-auth-core.md) — the second notifier deferral (`§Out of scope:42`) this supersedes (the email-delivery half only; the TOTP-on-screen and password-reset scoping is unchanged).
- [SPEC-006](SPEC-006-detection-mvp.md) — the detection MVP producing the alerts; `services/ingest/src/detect/alerts.ts:74` (the `rowCount` create-vs-existing seam mirrored here for incidents).
- [ADR-0009](../adr/0009-event-delivery-and-buffer.md) — at-least-once delivery + dedup (`:29,33`); the durable record best-effort notify projects off.
- [ADR-0012](../adr/0012-normalize-before-correlate-pipeline.md) — the transitory TS detect seam (`:28`, `:213`), the in-process TypeScript scheduler that drives the cycle in production (Amendment 2026-06-07, `:271`), and the deferred Go `services/pipeline/` firehose (`:236`), decoupled from the prod-caller role.
- `services/ingest/src/config.ts:61` (`INGEST_CA_PASSPHRASE`, the required-secret EnvSchema pattern the notify config mirrors).
