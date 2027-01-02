# Threat Model — CyberGuard

- Status: Accepted
- Date: 2026-05-20
- Authors: Manuel (project owner), Claude (architecture advisor), Claude Code (implementation)

## Purpose

This document is the Phase-0 threat model for CyberGuard. It applies STRIDE — Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege — per component, at every interface where data crosses a trust boundary.

It serves three audiences:

1. **SPEC authors** designing security-sensitive behaviour — as the reference against which mitigations must be justified.
2. **Customer due-diligence and audit reviewers** — as a transparent statement of what is mitigated, what is deferred, and what is explicitly accepted.
3. **Harness authors** — as the source for security-category scenarios that exercise the mitigations claimed below.

## Scope

In scope (matches ADR-0001 top-levels):

1. CyberGuard Agent (endpoint).
2. `cg-ingest` (mTLS endpoint).
3. `cg-api` (BFF and dashboard backend).
4. `cg-pipeline` (normalize / enrich / correlate / score).
5. `cg-soar` (playbook executor).
6. `cg-ml` (Python ML service).
7. `cg-forensic` (report generator).
8. Storage layer (PostgreSQL, ClickHouse, Redis, MinIO, NATS JetStream).
9. Dashboard (Next.js frontend).

Out of scope for this iteration:

- Insider threats at server-administrator level — assumed trusted in MVP; documented as a future enterprise concern.
- Supply-chain attacks against build dependencies — covered by a separate runbook on dependency review; not duplicated here.
- Physical attacks on server hardware — operational concern, not product concern.

## Components

### 1. CyberGuard Agent

**Trust boundary:** runs on customer endpoints, potentially under attacker control at user level. Communicates outbound only with `cg-ingest`. Holds private key material in OS-protected storage.

**Assets at risk:** Ed25519 private key, X.509 client certificate, locally buffered events (encrypted at rest), agent binary on disk.

**STRIDE:**

- **Spoofing:** stolen enrollment token (mitigated by single-use, TTL 15 min, scope-bound JWT per ADR-0004 §Enrollment); cloned agent identity via key material extraction (mitigated by OS-protected key storage; not mitigated against root-level local compromise — see *Threats explicitly accepted* below).
- **Tampering:** local attacker modifies the agent binary or the buffered events. Installer code-signing mitigates the first install. Buffered events are encrypted at rest with a key derived from DPAPI; tampering invalidates the buffer. Runtime binary-integrity attestation is deferred to enterprise phase.
- **Repudiation:** agent denies sending an event. Mitigated by monotonic `sequence_number` plus signed envelope per ADR-0004 §Message integrity per batch; every accepted event is non-repudiable against the agent's private key.
- **Information Disclosure:** local attacker extracts the private key from DPAPI (requires LocalSystem on Windows; Linux and macOS keyring deferred per ADR-0002 Rule 2). Network eavesdropping is mitigated by mTLS 1.3 per ADR-0004 §Transport. On-endpoint telemetry visibility is intrinsic — the agent sees what it sees.
- **Denial of Service:** malformed inbound config crashes the agent — mitigated by Rust memory safety (ADR-0002 §A2 rejection rationale) and by schema validation on config load. Agent consuming excessive endpoint resources is mitigated by configurable resource caps; specific limits live in the agent SPEC.
- **Elevation of Privilege:** an agent vulnerability is exploited for endpoint privilege escalation. Mitigated by (a) Rust memory safety eliminating large classes of CVEs, (b) least-privilege execution (agent runs as a dedicated service account, not LocalSystem unless a specific sensor requires it), (c) no remote code execution capability in MVP. Sandboxing via AppContainer or namespaces is deferred to enterprise phase.

**Open questions:** runtime binary-integrity attestation (TPM-backed remote attestation) is desirable but deferred.

### 2. cg-ingest

**Trust boundary:** receives mTLS connections from agents over the internet or intranet; publishes to NATS JetStream. Internal-only consumers downstream.

**Assets at risk:** internal CA trust chain, NATS publish credentials, integrity of the ingested event stream.

**STRIDE:**

- **Spoofing:** agent impersonation is mitigated by mTLS plus the signed envelope per ADR-0004 §Transport and §Message integrity per batch. The `agent_id` in the envelope must match the `CN` of the client certificate.
- **Tampering:** event injection past TLS termination (a malicious reverse-proxy operator, or a compromised termination layer) is mitigated by message-level Ed25519 signature, which is verified server-side after termination.
- **Repudiation:** server claims an event was not received. Mitigated by an audit log of accepted envelopes with their nonces, sequence numbers, and acceptance timestamps.
- **Information Disclosure:** agent metadata leak via verbose error messages. Mitigated by structured errors with PII and identifier sanitisation; specific error policy lives in the `cg-ingest` SPEC.
- **Denial of Service:** flood of malformed requests, replay flood, slow-loris connections. Mitigated by the nonce cache plus sequence-number defense (ADR-0004 §Server validation order), TLS-level connection caps, and per-agent rate limits.
- **Elevation of Privilege:** a deserialisation vulnerability in the event parser yields arbitrary code execution. Mitigated by Go strict typing, by schema validation against the CGES contract (ADR-0006), and by a fuzz-test obligation that every CGES schema bump must pass.

**Open questions:** trust-forwarding of client-certificate details when terminating mTLS at an external reverse proxy is operational and is documented separately.

### 3. cg-api

**Trust boundary:** receives REST and WebSocket traffic from authenticated dashboard sessions and from authorised external clients. Backs the dashboard and is the only path through which users mutate state.

**Assets at risk:** session tokens, TOTP secrets, RBAC role assignments, every mutation to the audit log.

**STRIDE:**

- **Spoofing:** stolen session token, TOTP bypass, credential stuffing. Mitigated by short-lived signed sessions with rotation, RFC 6238 TOTP enforced on every login, password hashing with Argon2 or bcrypt, and login rate-limiting with progressive back-off per account and per source IP.
- **Tampering:** CSRF, parameter pollution, mass assignment. Mitigated by Fastify-issued CSRF tokens on every mutation, by Zod strict schemas (no implicit type coercion, no extra fields), and by explicit allow-listed update fields per resource.
- **Repudiation:** user denies an action. Mitigated by an audit log with `user_id`, `org_id`, `action`, `target_id`, `timestamp`, and the request correlation id, written append-only to Postgres per ADR-0003.
- **Information Disclosure:** insecure direct object references (IDOR), verbose error messages, RBAC bypass. Mitigated by object-level authorisation checks on every read and write, by error sanitisation, and by RBAC tests that block CI on missing checks.
- **Denial of Service:** expensive queries, unbounded list endpoints, payload bombs. Mitigated by query timeouts, mandatory pagination on list endpoints, per-endpoint and per-user rate limits, and request-size caps.
- **Elevation of Privilege:** RBAC misconfiguration, privilege accumulation across roles. Mitigated by a role-assignment audit trail, by the principle of least privilege on default roles (admin, analyst, viewer per Blueprint §10), and by integration tests that verify each role's capability matrix.

**Open questions:** WebAuthn upgrade from TOTP is an enhancement target, not an MVP requirement.

### 4. cg-pipeline

**Trust boundary:** internal-only. Consumes `events.normalized.*` from NATS, writes alerts to Postgres and ClickHouse, publishes `alerts.*` and `incidents.*` to NATS.

**Assets at risk:** rule-engine integrity, scoring weights configuration, dedup state, correlation-window state.

**STRIDE:**

- **Spoofing:** spoofed NATS publish to pipeline-owned subjects. Mitigated by JetStream auth with per-account permissions; only `cg-ingest` can publish to `events.raw.*` and only `cg-pipeline` to `events.normalized.*` and `alerts.*`.
- **Tampering:** rule injection at runtime. Rules are loaded only from `rules/` at startup; runtime rule modification is disabled in MVP. Adding or modifying a rule requires a deploy.
- **Repudiation:** the pipeline silently drops an event. Mitigated by structured logging of every drop with reason code, plus a `dropped_events_total` Prometheus metric per reason.
- **Information Disclosure:** an alert leaks to the wrong organisation's subject. Mitigated by subject auth scopes keyed on `org_id`; each pipeline worker enforces the `org_id` of the consumed event onto the published alert.
- **Denial of Service:** queue poisoning via oversized events or pathological correlation patterns. Mitigated by JetStream max-message-size enforcement, by a dead-letter subject for non-parsable events, and by correlation-window caps per host and per user.
- **Elevation of Privilege:** a code path overrides RBAC on alert visibility. Mitigated by server-side enforcement on every read; the pipeline never trusts client-claimed roles.

**Open questions:** hot-reload of detection rules (without redeploy) is deferred to a later phase; the operational tradeoff is real but the MVP forbids it.

### 5. cg-soar

**Trust boundary:** internal-only. Triggered by `alerts.*` and `incidents.*` from NATS; executes playbook steps against internal and external systems.

**Assets at risk:** playbook integrity, execution audit log, third-party integration credentials.

**STRIDE:**

- **Spoofing:** forged trigger event injected directly onto `alerts.*` or `incidents.*`. Mitigated by NATS account isolation; only `cg-pipeline` and `cg-api` can publish to these subjects.
- **Tampering:** playbook YAML tampered on disk. Playbooks are loaded from `playbooks/` at startup; runtime modification goes through `cg-api`, which writes to git or to a managed store with audit logging.
- **Repudiation:** execution denial. Mitigated by an immutable execution audit log with a hash-chained record per step, per ADR-0005 §Compliance.
- **Information Disclosure:** integration credentials leaked via execution logs. Mitigated by credential redaction in logs and by credential storage in a secrets backend (vault integration is a future SPEC; MVP uses environment variables with restricted file permissions).
- **Denial of Service:** runaway playbook loop or pathological retry. Mitigated by execution timeouts, by maximum step counts per execution, and by idempotency keys per execution that block re-entry.
- **Elevation of Privilege:** a destructive action is executed without human approval. Forbidden by the action policy of ADR-0005 §Action policy by reversibility; destructive actions always require an explicit logged `human.approve` step. The policy is enforced in code, not merely documented.

**Open questions:** vault integration for secrets is reserved for a future SPEC; MVP runs on env-var secrets with operational compensating controls.

### 6. cg-ml

**Trust boundary:** internal-only. Receives feature vectors from `cg-pipeline`, returns confidence scores. Never executes external actions directly.

**Assets at risk:** ML model files (pre-trained, pinned by SHA), embedding vectors, feature snapshot integrity.

**STRIDE:**

- **Spoofing:** model file replaced on disk or in MinIO. Mitigated by SHA pinning per ADR-0005 §ML model governance; startup validates the checksum and refuses to load on mismatch.
- **Tampering:** model file modified between SHA validation and inference. Mitigated by loading the model into memory once at startup and refusing on-disk reload; model updates require redeploy.
- **Repudiation:** model output denial. Mitigated by recording `model_version`, `confidence_score`, and the input feature snapshot per alert per ADR-0005 §ML model governance.
- **Information Disclosure:** feature snapshot leaked via service logs. Mitigated by storing the snapshot only in the alert payload (per ADR-0006); the service logs the snapshot hash, not its content.
- **Denial of Service:** large input crashes inference. Mitigated by input-size caps and per-request timeouts.
- **Elevation of Privilege:** ML output drives a destructive action without a corroborating rule. Forbidden by the reversibility policy of ADR-0005; semi-reversible actions require a rule confirmation even if ML triggered, and destructive actions always require human approval.

**Open questions:** model-drift threshold tuning per organisation is configurable but the defaults need calibration data that does not exist until production runtime.

### 7. cg-forensic

**Trust boundary:** internal-only. Reads alerts and incidents from Postgres and ClickHouse, reads events from ClickHouse, reads artifacts from MinIO, writes signed reports to MinIO.

**Assets at risk:** forensic report integrity, evidence hash chain, AI-generated narrative correctness.

**STRIDE:**

- **Spoofing:** forged report request. Mitigated by `cg-api` authorisation; only RBAC-allowed roles can request a report, only allowed roles can export.
- **Tampering:** report modified after generation. Mitigated by MinIO immutable bucket per ADR-0003 Rule 3, plus server signature over the report root hash.
- **Repudiation:** report generation denial. Mitigated by logging report generation in the audit log with `requested_by`, `incident_id`, `report_hash`, `timestamp`.
- **Information Disclosure:** report shared via an unauthenticated link. Mitigated by requiring authenticated access on every report URL; export URLs are time-bounded and the export action is itself audit-logged.
- **Denial of Service:** a large incident triggers unbounded report generation. Mitigated by a maximum-evidence count per report and by pagination of evidence sections.
- **Elevation of Privilege:** AI-generated narrative drives a SOAR action. Forbidden by design — reports are read-only artifacts, never triggers.

**Open questions:** signed PDF (PAdES) versus signed HTML versus signed JSON as the canonical export format; decision deferred to the `cg-forensic` SPEC.

### 8. Storage layer

**Trust boundary:** all backends sit on the internal service network and accept connections only from CyberGuard service accounts.

**Assets at risk:** every persistent piece of CyberGuard data — events, alerts, incidents, cases, audit log, forensic artifacts, ML models.

**STRIDE:**

- **Spoofing:** connection from an unauthorised client. Mitigated by network policy (Compose network in MVP, NetworkPolicy in Kubernetes later), per-service database users with scoped privileges, and TLS-encrypted backend connections in the enterprise phase.
- **Tampering:** direct database write bypassing the API. Mitigated by per-service DB users with the minimum privilege required (for example, `cg-ml` is read-only on `alerts`, `cg-pipeline` cannot read `cases`).
- **Repudiation:** data deleted without trace. Mitigated by the Postgres append-only `audit_log` with a signed MinIO mirror per ADR-0003 §Retention model.
- **Information Disclosure:** backup leak, snapshot leak, query log leak. Mitigated by encrypted backups (operational SPEC deferred), by query-log filtering of PII fields, and by access restrictions on backup buckets.
- **Denial of Service:** storage exhaustion via unbounded retention. Mitigated by the retention table of ADR-0003 plus MinIO lifecycle policies.
- **Elevation of Privilege:** a service account escalates to DB superuser. Mitigated by the principle of least privilege on every DB user; superuser operations require human admin intervention through a dedicated bastion.

**Open questions:** at-rest encryption configuration (Postgres TDE, ClickHouse disk encryption, MinIO server-side encryption) is operational and is documented separately.

### 9. Dashboard (Next.js)

**Trust boundary:** served to authenticated SOC operators via browser. Server-rendered components run on the server; client interactivity runs in the browser. The browser is partly trusted (the operator is a trusted user, but the device may not be hardened).

**Assets at risk:** session token in browser storage, sensitive incident and event content rendered on screen.

**STRIDE:**

- **Spoofing:** phishing impersonation of the dashboard URL. Mitigated partially by HSTS plus public-key pinning at deployment; user training on URL verification lives in operations runbook.
- **Tampering:** XSS and CSRF. Mitigated by React's default escaping, by a strict Content Security Policy header, and by Fastify-issued CSRF tokens on every mutation. Inline scripts and event handlers are forbidden.
- **Repudiation:** user denies an action in the UI. The UI alone cannot prove non-repudiation; mitigated server-side by the audit log written by `cg-api`.
- **Information Disclosure:** session token in URL, sensitive data in client state, browser cache retention. Mitigated by storing tokens in `HttpOnly` `Secure` `SameSite=Strict` cookies, by `Cache-Control: no-store` on sensitive views, and by stripping sensitive fields from client-side serialised state.
- **Denial of Service:** large response loads or expensive client renders. Mitigated by server-side pagination, by virtualised lists on long views, and by deferred-skeleton loading for slow widgets.
- **Elevation of Privilege:** privilege visible in UI but not enforced server-side. Mitigated by server-side authorisation on every mutation; the UI displays only what the server allows.

**Open questions:** privileged actions through the dashboard (destructive playbook triggers) are governed by ADR-0005 §Action policy; UI surface for human approval is a SPEC of `cg-soar`.

## Cross-cutting concerns

### Logging and monitoring

All inter-service communication, all authentication events, and all destructive operations are logged. Audit-log retention follows ADR-0003 §Retention model: Postgres append-only with a signed MinIO mirror, 7 years cold. Service operational logs (Loki per Blueprint §4) carry 1-year retention by default. The signing key of the audit-log mirror is rotated annually; old signatures remain verifiable.

### Secrets management

No secrets are committed to git. The repository `.gitignore` excludes `*.key`, `*.pem`, `*.pfx`, `*.p12`, `.env`, and `secrets/`. Local development uses `.env.example` files that document required variables without supplying values. Production secrets management (Vault, AWS Secrets Manager, or equivalent) is reserved for a future SPEC; MVP deployments use env-var secrets with restricted file permissions and operational compensating controls.

### Dependency review

Build-dependency review is covered by a separate runbook, [dependency-review.md](dependency-review.md): `pnpm audit` for Node and `cargo audit` for Rust, in CI on each change to the dependencies and every week, and, on each change to them and every week, the licences of the production pnpm dependencies and the agent's runtime crates against an allowlist (`.github/scripts/check-licences.mjs`, debt #112). Go and Python, when either enters the repository, add `govulncheck` and `pip-audit`. This document does not duplicate dependency-CVE handling.

### Incident response for CyberGuard itself

How CyberGuard's operators respond to a CyberGuard-server incident — distinct from how a CyberGuard customer responds to a SOC incident the product detects — is out of scope for this document and is deferred to the operations runbook.

## Threats explicitly accepted in MVP

The following threats are recognised and not mitigated in MVP. Each is accompanied by a one-line justification:

- **Root-level local compromise of an endpoint defeats agent key custody.** The agent is not a rootkit. If the attacker is root on the endpoint, they own the endpoint.
- **Internal CA private-key compromise is catastrophic.** MVP runs the CA in software; HSM-backed CA is deferred to enterprise phase per ADR-0004 §Consequences.
- **Network-layer DDoS is not addressed by the product.** DDoS protection is a deployment concern (Cloudflare, AWS Shield, or an on-prem appliance), not a product feature.
- **Dashboard phishing.** User training on the dashboard URL is an operations concern; the product surfaces TOTP MFA, not anti-phishing primitives.
- **Trust in the reverse-proxy mTLS-termination layer.** The proxy must forward client-certificate details to `cg-ingest` correctly; trust in that layer is operational, not cryptographic.
- **At-rest encryption at the storage layer.** Configuration of Postgres TDE, ClickHouse disk encryption, and MinIO server-side encryption is operational and is documented separately.
- **Insider threat at server-administrator level.** Assumed trusted in MVP; future enterprise concern requiring auditable admin actions and break-glass procedures.

## Amendment 2026-10-13 (ADR-0020): the command lines and users of processes

**Status.** Co-located with ADR-0020; Accepted with it on 2026-10-13. It adds to §1, to §8, to *Threats explicitly accepted in MVP* and to *References*, and restates nothing. The threat model remains `Accepted`.

**Context.** ADR-0020 gives each process start the agent reports the command line the process was started with and the SID of the user it runs as. A command line can hold secrets — a password after `net use`, `psexec -p`, `cmdkey /pass:` or `schtasks /rp`, a connection string's `Password=`, a token or key passed as an argument, credentials inside a URL — and personal data: user names inside paths, document names, addresses (ADR-0020 §Context 7). A SID identifies an account, and through it a person. Neither is named among the assets of §1 or §8.

**Amendment.**

- **§1 CyberGuard Agent, assets at risk**, add: the command lines of the processes the agent observes, before and after their secrets are replaced, and the SIDs of their users. On the endpoint they live in the buffers of the agent's kernel ETW session, in the agent's memory for the times ADR-0020 §2 states, and in what Windows keeps of that memory: the paging file, a crash dump of the agent, and a kernel or complete memory dump of the host.
- **§1, Tampering**, add: *a process shapes its own command line against detection.* A payload placed where a pattern marks a secret reaches detection as `<redacted>`; text placed past the source's 1024 characters does not reach it; a burst of process starts larger than the join table's capacity sends Launches without their command line and user (ADR-0020 §1). Partly mitigated: the key before a replaced value stays, and the markers `cg_cmd_line_redacted`, `cg_cmd_line_possibly_truncated` and `cg_kernel_record_unavailable` mark each case on the event and reach detection (ADR-0020 §2, §4), so a rule can key on them once the SPEC of roadmap §B3 admits them. Not mitigated: a parent that creates a child suspended and rewrites its arguments before it runs leaves a decoy in the start event (argument spoofing); the command line is the one the process was created with (ADR-0020 §Consequences).
- **§1, Information Disclosure**, add:
  - *A secret leaves the endpoint inside a command line.* Mitigated by the agent: before an event is serialized, each value that the closed list of SPEC-021 marks as a secret is replaced with `<redacted>` (ADR-0020 §2). A format the list does not name is not mitigated (accepted below).
  - *An unredacted command line reaches disk.* The agent writes none to disk or to its own output (ADR-0020 §2, §Compliance). Windows may page its memory out, or keep a crash dump of the agent and send it through Windows Error Reporting, and a kernel or complete memory dump of the host holds the kernel session's buffers; whether a deployment turns those off is the deployment contract's (ADR-0020 Open questions 4).
  - *Another elevated process reads the kernel's process events.* It can consume the agent's kernel session by its name, or open a session of its own; either way it gets what elevation already gives it. Not mitigated by the agent (accepted below).
- **§8 Storage layer, assets at risk**, add: the columns `process_command_line` and `process_user_uid` of `cges_events` in ClickHouse.
- **§8, Information Disclosure**, add:
  - *Command lines and SIDs kept longer than needed.* Mitigated by a column time-to-live of 365 days from arrival on both columns, and by no copy that outlives it, a backup included (ADR-0020 §Compliance): neither enters an alert's `dedup_key` or an incident's `grouping_key`, which Postgres keeps without retention (ADR-0020 §2–§4). A row can hold its values past the 365 days until ClickHouse runs a time-to-live merge.
  - *Row data in a log.* Neither the agent nor the server writes a command line or a SID to its own output (ADR-0020 §Compliance). The ClickHouse settings that keep row data out of its own logs and system tables are SPEC-021's for those the ingest service sends with its queries, and the deployment contract's for the server's own (ADR-0020 §4): the query-log filtering of PII fields this section names.
  - *A compromised api reads them, and more.* The api's ClickHouse reader is read-only in use (ADR-0015 §Compliance), and no ClickHouse grant enforces that or limits its columns: in the dev stack it logs in as the ingest's user (`infra/dev/docker-compose.dev.yml:98`, `:174`), which can also write and alter tables: with those credentials an attacker could copy the rows or remove the time-to-live. Not mitigated in the MVP; users with scoped grants are the deployment contract's (roadmap §F). No surface shows the fields yet; the first that does states its access rules in its SPEC (ADR-0020 §4).
- **Threats explicitly accepted in MVP**, add:
  - **A secret in a form the closed list does not name leaves the endpoint.** A positional password, or a token after a flag the list does not know, travels as typed and is kept for 365 days. The list is ratified with SPEC-021 and grows by amendment.
  - **An elevated process on the endpoint reads command lines from the kernel.** The kernel's process events belong to the endpoint, not to the agent; as with the root-level compromise above, an attacker elevated on the endpoint sees what the agent sees.

**Effect on other sections.** None is restated. §8's per-service database users with scoped privileges (Spoofing, Tampering) describe the plan, not the repository: the ingest service and the api share one ClickHouse user (`infra/dev/docker-compose.dev.yml:98`, `:174`), as the api entry above states. Its query-log filtering of PII fields is not configured yet: SPEC-021 and the deployment contract set it (ADR-0020 §4). Those statements, with the others of this document that later ADRs changed, wait for their own amendment (`docs/handoff-session-36.md`, debt #55).

## Amendment 2026-10-14 (ADR-0021): cg-soar as an in-process module of the MVP

**Status.** Co-located with ADR-0021; Accepted with it on 2026-10-14 (Manuel, in chat: "si a 1, 2 y  3"). It restates §5's trust boundary and mitigations for the MVP and adds to §2, §3, *Threats explicitly accepted in MVP* and *References*. The threat model remains `Accepted`.

**Context.** ADR-0021 runs SOAR as a TypeScript module inside `cg-ingest`. The detection cycle calls it after the commit of an incident it has just created; there is no bus and no separate service. Its actions are a closed list: `agent.isolate`, run in dry-run only, and `notify.email`, run live.

**Amendment.**

- **§5 cg-soar, trust boundary**, for the MVP: in-process in `cg-ingest`. It reaches two things outside the process: Postgres, where it writes its execution records with the ingest service's credential, and SPEC-014's SMTP relay, through `notify.email`.
- **§5, Spoofing**: the trigger is the detection cycle's own signal that it created an incident, so nothing arrives across a boundary as a trigger. A trigger can still be caused from outside, by making the cycle create an incident:
  - an enrolled agent can send events that match a High or Critical rule;
  - anyone holding the ClickHouse credential ingest uses can insert such events; in the dev stack the api shares it (`infra/dev/docker-compose.dev.yml:98`, `:174`), as the Amendment 2026-10-13 above records.

  What a forged trigger yields in the MVP is an email and a dry-run record, never an action on a host (ADR-0021 §3). A writer to Postgres can also suppress a trigger, by placing an incident with the same grouping key first. The mitigations are those of the agent's identity (§1, §2) and of the stores' access (§8).
- **§5, Tampering**: playbooks are read from `INGEST_SOAR_PLAYBOOKS_DIR` at boot and validated against their schema and the action policy (ADR-0021 §2–§3). The MVP has no surface for changing them at run time. A playbook changed on disk takes effect at the next boot, and only if it passes the same validation; whoever can write that directory can change what runs, a host-level control.
- **§5, Repudiation**: one record per execution, claimed before its first step and completed once, with its steps in an unsigned hash chain (ADR-0021 §4). A Postgres trigger refuses any change to a completed record. Both hold against a writer that goes through the application, not against the owner of the database. In the dev stack, ingest and the api share one Postgres user, the image's superuser (`infra/dev/docker-compose.dev.yml:96`, `:167`).
- **§5, Information Disclosure**: the module uses two credentials, both from the environment: the ingest service's Postgres credential and SPEC-014's SMTP password. A step record holds no credential, and no event data beyond the incident's id, severity and title and its agent's id. The module logs step outcomes, never its configuration.
- **§5, Denial of Service**: at most 10 steps per playbook, 15 s per step and 30 s per run; one execution per playbook and incident, claimed before its first step; and no retry. The detection cycle awaits each run, so a slow relay, or a burst of matching incidents, delays detection by up to 30 s per run.
- **§2 cg-ingest, assets at risk**, add: the playbooks directory, and SPEC-014's SMTP password, which `notify.email` uses.
- **§3 cg-api, Information Disclosure**, add: the api reads execution records, scoped to the session's org like its other reads (ADR-0021 §4).
- **§5, Elevation of Privilege**: the MVP has no live semi-reversible or destructive action, and the loader refuses one at boot (ADR-0021 §3). That enforces in code that no destructive action runs without `human.approve`, which does not exist yet.
- **Threats explicitly accepted in MVP**, add:
  - **Containment is not performed.** A playbook records the isolation it would do, and an analyst acts. Accepted until a channel from the server to the agent exists, under its own ADR (ADR-0021 A4).
  - **SOAR delays detection.** The cycle awaits each run, by up to 30 s per run, when the relay is slow or matching incidents come in bursts. Accepted until a queue separates them (ADR-0021 A7).
  - **The database's owner can rewrite or delete an execution record.** Accepted until a separate role or an external anchor exists (ADR-0021 §Out of scope).
- **References**, add: ADR-0021.

**Effect on other sections.** §5's description through NATS and `cg-api` stays as the plan for a future bus. Its *Open questions* (vault integration) are unchanged. §8's per-service database users remain the plan, not the dev stack, as the Amendment 2026-10-13 records.

## Amendment 2026-10-15 (debt #55): the system as built

**Status.** Debt #55 (`docs/handoff-session-36.md`): this document describes the Phase-0 plan, not the system. Manuel delegated it on 2026-10-14 ("lo que este pendiente de mi decidelo tu en base al beneficio del proyecto, …") and again on 2026-10-15 ("todo lo que dependa de mi elige tu en beneficio del proyecto"). Claude Code wrote it, and decided, as `docs/handoff-session-38.md` records, that the new risks are listed as open, not accepted. It restates no section: each section's Phase-0 text stays as the plan, and this amendment says where the system as built at `main` differs, on 2026-10-15 and as each later session's changes keep it. The threat model remains `Accepted`.

**Context.** The MVP as built (roadmap §E done, §F next):

- `cg-agent`, Rust, run by hand as an elevated administrator, or as a Windows service that the service control manager starts as LocalSystem (ADR-0010; SPEC-024); on a Linux server, a service of systemd under an account of its own, with no capability (ADR-0025). On Windows it captures processes, network connections and logons; on Linux, the logons by SSH and the uses of sudo alone. It keeps its events in memory only (ADR-0009).
- `cg-ingest`, TypeScript, one process: the enrollment listener over TLS (SPEC-023 §Operational §6; plain HTTP only with `INGEST_ENROLL_TLS=false`, which the test suites set), the agents' mTLS listener, the CA, detection (ADR-0012), incidents, the email notification (SPEC-014) and SOAR (ADR-0021).
- `cg-api`, TypeScript: human auth (SPEC-008), the read API (SPEC-009), and the forensic drill, export and report (SPEC-010, SPEC-012, SPEC-013) as a module.
- The dashboard, Next.js.
- Postgres, ClickHouse and Redis. NATS and MinIO are not run, the dev stack included, until a SPEC uses them (debt #96). There is no `cg-pipeline`, `cg-ml` or `cg-forensic` service, no bus, no Loki.

**Where the system differs from the plan.** Each item names the section and what is built; the open risks it raises are numbered R1–R16 below.

- **§1 Agent.**
  - The buffer is an in-memory ring, nothing is written to disk (ADR-0009), so "locally buffered events (encrypted at rest)" and the DPAPI-derived buffer key do not apply.
  - Key custody: the service holds the private key in SYSTEM's custody, protected with DPAPI at machine scope, `identity\` and its files SYSTEM's alone with a protected DACL, written so from their creation (SPEC-024 install_ac_004, install_ac_005). The agent run by hand, a development surface that no runbook runs on an endpoint, writes it as before: its file's ACL grants the account that runs it and SYSTEM, any process of that account can read and decrypt it, and the files are written before their ACL is tightened, and keep the inherited one if tightening fails (R1, closed by scope). On Linux the service's key is in a file of `0600`, in a folder of `0700`, both the agent's own account's and made so, and it is not encrypted (R28).
  - The enrollment token is an opaque random value, single-use with a 15-minute time-to-live when the host's command (`services/ingest/src/cli/issue-token.ts`) or an admin issues it for one use, not a scope-bound JWT. An admin may issue a token for up to 1000 uses and 7 days, which they can withdraw (SPEC-026). It travels over TLS 1.3, the agent trusting the roots of its trust anchor alone (SPEC-023 §Operational §6), and is stored as its SHA-256 alone; the server checks its scope, its org, its expiry and its uses, under its row's lock, before the CA signs anything, and limits failed enrollments per source address (SPEC-025 §Operational §1, §5).
  - There is no code signing (roadmap §F). SPEC-024's setup and MSI are built, and no release carries them: the release-tag freeze is active. The agent runs as a Windows service that the service control manager starts as LocalSystem with `--service` (SPEC-024 §Data contracts §3), not as a dedicated service account (ADR-0010 §Decision part 1). An MSI registers that service, with the security of SPEC-024's Amendment 2026-11-12, point 2; it admits an installation only with the property the setup passes, which an elevated administrator can pass too, or on an installed product (its point 1), and no release installs it yet. The service refuses a data directory an ordinary user created first, and fails closed (R17, Amendment 2026-11-03). On Linux a package installs the service (SPEC-043), and no release carries it yet. Run by hand as an elevated administrator, the agent is a development surface, outside support on an endpoint (SPEC-024 Amendment 2026-11-20).
  - The signature of each batch is verified and not stored, and the sequence number restarts with the process and is informational only, by ADR-0004's Amendment 2026-05-23, so an accepted event is not kept as evidence non-repudiable against the agent's key.
  - Resource limits are fixed constants (the ring, the batch); on Windows there is no CPU or memory cap, and on Linux the service's unit sets both (SPEC-043 §Operational §7).
  - Command lines and users (Amendment 2026-10-13) are captured by an agent built from SPEC-021's code, which no release ships before a rule of roadmap §B3 or the AI's triage reads them (SPEC-021 §Operational §8). `cges_events` keeps them in `process_command_line` and `process_user_uid`, each with a column time-to-live of 365 days from arrival, beside the three markers; `subject_user_sid` stays empty and unread. The `image_file_name` of a process can hold a user name inside its path; a process event is deleted the period the operator sets after its arrival, 365 days by default (SPEC-023 §Operational §9).
- **§2 cg-ingest.** No NATS: it writes ClickHouse, Postgres and Redis itself. Its event schemas are zod copies of the CGES shapes, not the JSON Schemas under `schemas/cges/`, and no fuzz test exists. They check an element's time and a process's creation time as decimal nanoseconds without a leading 0, below 2^63, and a process event's id, pids and exit code against their columns (SPEC-017 Amendment 2026-10-16). The nonce cache is built; the per-agent rate limits and the TLS-level connection caps are not, and the sequence-number defense was dropped by ADR-0004's Amendment 2026-05-23. The heartbeat table that records accepted envelopes is unsigned. The agent sets each event's `time`, with no bound against its arrival (R9). Ingest terminates the agents' TLS itself and reads the CN from its own socket, so the accepted trust in a reverse proxy that terminates mTLS (*Threats explicitly accepted in MVP*) does not apply as built. The same process runs detection, and holds the CA's private key and the SMTP credential that SPEC-014's notification and SOAR share (R6).
- **§3 cg-api.** SPEC-008 Amendment 2026-10-15 brings these mitigations in line with this section: strict schemas, org-scoped user routes, the audit row's actor, target and correlation id, query timeouts, account disable. The authority for strict schemas is this section's Tampering line itself, not ADR-0002 Rule 4, which makes TypeScript the default for user-facing layers and locks no framework (debt #84, closed in Session 41). Still not as planned:
  - Sessions are opaque random tokens in Redis, not signed. One ends after 8 h without use, and 24 h after its login at the latest (SPEC-008's second Amendment 2026-10-16); neither is set per org (debt #20).
  - The login limit is fixed counters, 5 per account and 10 per address within 15 minutes of the last failure, with no progressive back-off; an attempt reserves its slot atomically before its credentials are checked, so attempts in flight count too. Rate limits exist only on the login, the TOTP confirmation, an invitation's two routes, the password change and the code of the acts that let someone order (SPEC-008 Amendment 2026-10-16, SPEC-037).
  - In the dev stack, `audit_log` is append-only by the application only, since the API uses the superuser. In the production bundle, `cg_api` has `INSERT` and `SELECT` on it, and no `UPDATE` or `DELETE`: database grants enforce append-only access for that runtime role (SPEC-023 §Operational §4). A request the role or CSRF check refuses writes an `access.denied` row; one refused for want of a session writes none: such a request presents no credential the api checks, so it is not an authentication event (SPEC-008 Amendment 2026-10-19, Manuel's decision, which closes #80). The login, the TOTP confirmation, an invitation's completion and the password change write one for a failure. A read writes none, a refused one aside, but the audit view's, the triage history's and the detection controls' history's, which write `audit.read` before their rows are sent, or answer `503` (SPEC-026, SPEC-031), and each search of the explorer and read of a host's timeline, which writes `events.search` or `events.timeline` before its query runs, or answers `503` (SPEC-032), and each reading of the command lines of an alert, an incident or an event, which writes `command_line.read` before they are sent, or answers `503` (SPEC-041); an export or a report writes one row for each document produced (SPEC-009's third Amendment 2026-10-15), and a period report its `report.period` row, with the period's dates and the SHA-256 of the PDF, before the PDF is sent, or no document is sent (SPEC-033).
  - An incident's events, its playbook records and its alerts are answered whole, with no page (SPEC-026 *Out of scope*); `GET /v1/users` is paginated (SPEC-026).
  - Every role reads every incident (SPEC-009). Behind a proxy, the api reads a request's address from `X-Forwarded-For` only when its peer is one of the hops `API_TRUSTED_PROXIES` lists (SPEC-008's second Amendment 2026-10-15); with the variable unset it counts the proxy's address. A successful login deletes the session its cookie names (SPEC-026). There is no WebSocket and no external-client credential.
- **§4 cg-pipeline.** Detection is a module of `cg-ingest` that polls `cges_events` and writes alerts and incidents to Postgres. Its production driver loads its rules from `INGEST_DETECT_RULES_DIR` once, at its start (SPEC-016 Amendment 2026-10-16), so a change to that directory takes effect at the next start, which refuses a file that fails to load. In ingest's image the directory is the image's, owned by root and not writable by its process (SPEC-023 §Data contracts §2): another rule set takes another image, or a compose override that mounts another directory (R8, closed). There is no `dropped_events_total` metric and no Prometheus: the agent counts the events a full ring drops and logs other drops, its own connections' records excepted by design, and the server logs a refused batch. The org scope exists in the SQL, and the org is always `default` (a single-org MVP, SPEC-008 Amendment 2026-10-15 item 5).
- **§5 cg-soar.** As Amendment 2026-10-14 states. The SMTP send now authenticates only over TLS (SPEC-022 Amendment 2026-10-15). A message to a relay that asks no credentials still travels in clear text when the relay offers no TLS. The send trusts, for the relay's certificate, Node's roots and those `NODE_EXTRA_CA_CERTS` adds, or, with `INGEST_SMTP_CA_FILE` set, that file's certificates instead of both; a send whose relay certificate fails verification records the verification's code, not `ESOCKET` (SPEC-023 §Operational §14).
- **§6 cg-ml.** Not built. The engine refuses any detection source but `rule`.
- **§7 cg-forensic.** A module of `cg-api`, run on request; nothing is stored, and the PDF is unsigned. The export signs, with the forensic key, the evidence that ClickHouse returns at the request. Only an admin or an analyst may request an export or a report, and each document produced is recorded in `audit_log` with the events signed, the chain head and, for a report, its SHA-256; none is sent unrecorded (SPEC-009's third Amendment 2026-10-15). The export signs what the shared stores hold (R7). There is no maximum evidence count. The period report (SPEC-033), a PDF of an org's figures over a range of days built as the forensic report is, is every role's: it reads no event, names no person, is unsigned and says it is not evidence; each one sent is recorded in `audit_log` as `report.period`, with its dates and its SHA-256.
- **§8 Storage layer.** In the production bundle each service has its own credential in each store (SPEC-023 §Operational §4): in Postgres an owner role that migrates and a runtime role granted table by table what its code uses, neither a superuser, the runtime roles taking no advisory lock; in ClickHouse `cg_ingest` (`SELECT` and `INSERT`) and `cg_api` (read-only, two views of `cges_events` alone: one of its rows of classes 1007, 4001 and 3002, without a process's command line, and one of the command lines of process starts; neither has the SID of a process's user); in Valkey `cg_ingest` (its nonces) and `cg_api` (its sessions, counters and replay keys), the `default` user off. The stores sit on an internal network with ingest, the api and their two migration one-shots alone, and neither runtime user of ClickHouse reads its system log tables. In the dev stack, ingest and the api share one credential per store: Postgres as the image's superuser, ClickHouse, and Redis (`infra/dev/docker-compose.dev.yml`). There is no TLS to the stores, no signed mirror of `audit_log` or of the triage history, and no retention in Postgres. ClickHouse deletes an event of class 1007, 4001 or 3002 the period the operator sets after its arrival (`INGEST_RETENTION_*`, 365 days by default; another class at the longest of the three), and a heartbeat the period the operator sets after its arrival, 30 days by default (SPEC-023 §Operational §9). The application encrypts four secrets with pgcrypto, an invitation's pending TOTP secret among them, passing the passphrase as a SQL parameter (R10). Assets not listed above, both personal data, which the api reads in the bundle and shows by role (R11): the logons of class 3002, which hold user names, domains, source addresses and host names; and the connections of class 4001, which hold source and destination addresses and ports by process; both kept for their class's period. In Postgres, also (the Amendment 2026-11-20 (SPEC-026)): the invitations, kept as their SHA-256, with the TOTP secret last shown for an invitation not completed or withdrawn, encrypted as the users' are (R10), kept after its expiry until its withdrawal or the user's next invitation or reset; and the triage history, written by ingest's owner role through a trigger, read by the api, with the ids of the users assigned and the time of each change, without a period. Also (the Amendment 2026-11-20 (SPEC-025)): the host name, platform and version each agent sends, kept on its row in Postgres without a period, as the agents are, each cut to 255 characters; a host name can carry a person's name (`docs/operations/data-protection.md`).
- **§9 Dashboard.** The login, the logout and every mutation are route handlers on the dashboard's origin (SPEC-009's second Amendment 2026-10-15, SPEC-026 §Operational §9). Each refuses a request whose `Origin` is not the host it was addressed to, or whose `Sec-Fetch-Site` is not `same-origin`; with the cookies' `SameSite=Strict`, that check takes the role this section's Tampering line gives Fastify-issued CSRF tokens between the browser and the dashboard. The CSRF token is an `HttpOnly` cookie that the dashboard's server sends to the api. The cookies are named `__Host-cgsess` and `__Host-cgcsrf`, so a sibling host cannot set one the dashboard reads; the dashboard reads no other name (SPEC-023 §Operational §7). The dashboard enrolls a user's TOTP factor at the invitation's completion and manages users (SPEC-026). Every response of the dashboard's server carries a Content Security Policy whose `script-src` is `'self'`, the response's nonce, new per response, and `'strict-dynamic'`, with `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin` and a `Permissions-Policy` (SPEC-023 §Operational §7); `next dev` sets no CSP. The inline scripts Next needs run only with the response's nonce, never under `'unsafe-inline'`: SPEC-023's reading of this section's "inline scripts … forbidden". Public-key pinning, which the Spoofing line names, is not done, browsers having dropped it. HSTS is the proxy's (SPEC-023 §Operational §5), which the production compose puts in front of the dashboard, the dashboard published on no host port (debt #104). Its server pages forward the session cookie alone to the api, and `X-Forwarded-For` for the reads that record an address, over HTTP by default (`API_BASE_URL`), which the secrets R13 names cross too. When the dashboard is listed in `API_TRUSTED_PROXIES` without a proxy in front of it that appends or sets `X-Forwarded-For`, a client chooses the address the api counts (R16).
- **Cross-cutting.** The product images run as non-root users, ingest's, the api's and the dashboard's as uid 1000 and the proxy's as uid 10001. What they run, the code under `/app` and the Caddyfile, the detection rules and the playbooks among them, is not writable by the process: owned by root, but for Caddy's binary, which its image gives uid 1001. The process owns the directories a volume is mounted on, ingest's `/certs` and the proxy's `/data` and `/config`, and, in the three Node images, its home directory; `/tmp` is every user's. The bundle's compose runs each product container read-only, with a tmpfs at `/tmp` (SPEC-023 §Data contracts §2, §Operational §1; R8, R15). Ingest writes its TLS key file `0600` on Linux, where its container runs, since SPEC-004 Amendment 2026-10-15, and at each start sets a key file it issued itself to `0600` when it is wider and its own (SPEC-023 §Operational §6, debt #92); a volume an ingest running as root wrote holds files the non-root ingest cannot narrow or replace, and is removed once (`infra/dev/README.md`; the production bundle has never run ingest as root); an operator-provided key file keeps the mode its operator gave it. The agents' certificates last 90 days, and the agent renews its own from 45 days before their end, proving the current key and the new one (SPEC-025); the ingest server reissues its own self-issued certificate before it expires (SPEC-004 Amendment 2026-10-15); the CA's lasts 10 years, with no scheduled rotation, and no agent's certificate outlives it (accepted below). Service logs are pino lines on standard output, not Loki. In the dev stack `.env.example` supplies the dev values and the compose file sets secrets inline; the production bundle's secrets are generated by `setup.sh` into `.env`, mode `0600`, and every one a container uses is required by the compose, which holds none (SPEC-023 §Operational §1, §3). `dependency-audit.yml` runs `pnpm audit` over the production dependencies and `cargo audit` over `Cargo.lock` on each change to them and every week, and `docs/security/dependency-review.md` is the dependency runbook (debt #93, closed in Session 41); the development pnpm dependencies fail it only on a critical advisory, and `cargo audit` lets its warnings pass (R12).
- **Threats explicitly accepted in MVP.** "Root-level local compromise of an endpoint defeats agent key custody" understates the exposure: the enrolling user's own processes sufficed (R1); R1 is closed by scope: the product's installations hold the key in SYSTEM's custody, the console installation being a development layout outside the product, and what remains, the unelevated processes of an administrator or of an account with an administrative privilege, and copies of the key outside the product's custody on that machine, is accepted (the Amendment 2026-11-20 (SPEC-024)). Accepted with ADR-0022's Amendment 2026-11-20 (the Amendment 2026-11-20 (SPEC-026)): what a compromised api can do through its new rights, enroll agents of its own within the tokens' caps, revoke every agent, withdraw every token, close incidents and alerts or reassign incidents, and read the operators' activity and source addresses and the host name each agent sends, and, through SPEC-026's detection change, close an incident so that the next alert of its key opens a new one, which notifies and runs its playbooks, or reopen one so that the alerts of its key join it and notify no one, each revocation undone by the server host's administrator and each change of triage kept in the owner's history; and that analysts see the emails of admins and analysts in the assignee's list, and every role, viewers included, an incident's assignee's email, which the forensic report carries: processing of data about the client's employees, which the buyer's data-protection position states (roadmap step 9). The same acceptance covers the admins' reading, in the audit view, of the operators' activity and source addresses (SPEC-026 §Operational §9, phase 4). Accepted with ADR-0004's Amendment 2026-11-20 (the Amendment 2026-11-20 (SPEC-025)): one CA, a root for ten years with no scheduled rotation, in ingest's process (R6), whose compromise lets its holder issue a certificate for any agent, which the key alone never makes an enrolled agent's, and, through ingest's process, take over any agent with ingest's database role and pose as the server to every agent whose trust anchor is ingest's CA, the remedy a new CA and every agent enrolled again, reopened by debt #99 or in the CA's ninth year; and a token an admin issues for several uses, readable wherever it is distributed until it expires, is used up or is withdrawn, with which whoever reads it enrolls agents of their own, which the api's inventory of the agents lists by that token (SPEC-026).

**New risks.** None is accepted; R1's closing leaves residuals among the accepted threats (the Amendment 2026-11-20 (SPEC-024)). Each open one is a debt with a destination, and a closed one names what closed it (`docs/handoff-session-39.md`; R16, `docs/handoff-session-40.md`; R12, `docs/handoff-session-40.md` and `docs/handoff-session-41.md`):

- **R1 — The agent's private key was readable by the enrolling user's unelevated processes: closed** with debt #87, by the service's custody of every installation the product makes, for every account's unelevated processes but those of an administrator or of an account with an administrative privilege, which reach it as they reach SYSTEM (accepted), the console installation being a development layout outside the product (the Amendment 2026-11-20 (SPEC-024)); it reopens if install_ac_016's run of the setup on an endpoint finds the identity, the configuration or the anchor outside SYSTEM's custody.
- **R2 — A compromised ingest could forge an api session: closed** with debt #85, as ADR-0022's *Consequences* foresaw. In the bundle ingest's Valkey user reaches its nonces alone and the api's its sessions, counters and replay keys, the `default` user off (SPEC-023 §Operational §4, deploy_ac_006). The dev stack keeps one password.
- **R3 — Both services acted as the Postgres superuser: closed** with debt #86, as ADR-0022's *Consequences* foresaw. In the bundle each service connects as its runtime role, granted table by table what its code uses: ingest cannot read `users`, `forensic_key` or `audit_log`, nor replace `ca`; the api writes `audit_log` and `forensic_key` and changes neither; by column grants it issues and withdraws enrollment tokens, revokes agents, changes the status and assignee of incidents and the status of alerts, and writes the suppressions and the rules' states (SPEC-031) (ADR-0022 Amendment 2026-11-20; SPEC-023 §Operational §4, deploy_ac_004). The dev stack keeps the superuser.
- **R4 — Enrollment: a token in clear text at rest, its org and scope ignored, no rate limit, and the CA signing a certificate before the token was checked: closed** with debt #89 by SPEC-025's server half (`9c67d8a`, `1cfdad0`, `62b561e`): the token at rest is a hash, it is checked before the CA signs, and failed enrollments are limited per source address (the Amendment 2026-11-20 (SPEC-025)). On the wire it travels over TLS since SPEC-023 §Operational §6, debt #89's TLS half (`63ea972`).
- **R5 — Certificates last 90 days, with no renewal on the endpoint; an admin revokes an agent: closed** with debt #88 by SPEC-025: an agent renews before its certificate ends (SPEC-025's agent half, its identity's writes as SPEC-024's Amendment 2026-11-30 gives them); a revocation is a write-once time on the agent's row, checked on every request of the agent, which neither running service can undo (ADR-0004 Amendment 2026-11-20, item 5); and an agent's older certificate is refused once it uses a newer one. What remains: a stolen certificate with its key stays accepted, and renews itself before each end, until an admin revokes its agent, its life no longer bounded by 90 days (a copy that renews first leaves the other holder refused as superseded and flagged, R18); a revoked agent keeps sending requests, which the server refuses and logs, until its certificate ends; a restore of the database from a backup taken before a revocation undoes it, and the operator revokes the agent again, and one taken before a renewal refuses that agent until it is enrolled anew, as the restore runbook states (`docs/operations/backup-and-restore.md`, `docs/operations/agent-identity.md`, *A restore of the server*). An admin revokes on the dashboard's agents page, through the api's route `POST /v1/agents/:id/revoke`, which writes the revocation and its `agent.revoke` audit row, which holds no reason, in one transaction (SPEC-026 §Operational §5, §9; `docs/operations/agent-identity.md`, *Revoking an agent*); the runbooks give no step in the database (Manuel's choice of 2026-11-22), and a compromised api can revoke every agent, which the server host's administrator undoes with the owner role, for which no runbook gives a step (accepted, ADR-0022 Amendment 2026-11-20). The ingest server's own certificate, which this risk named until Session 40, is reissued before it expires (SPEC-004 Amendment 2026-10-15); an operator-provided one is the operator's to renew, and the server logs its approaching expiry (debt #88).
- **R6 — One process holds the internet-facing listeners and the CA's private key**, so a parser defect in ingest reaches the key that issues agent identities (debt #99). Destination: if the CA is to leave ingest, an ADR, a component decision.
- **R7 — The forensic key signs what the shared credentials can write.** An admin or an analyst has the forensic key sign the events an incident's alerts name in Postgres and ClickHouse holds; whoever holds a credential that writes them can rewrite them before an export, and the key then attests the rewritten evidence. Each signing is recorded (debt #90, closed by `8d3c61d`). In the bundle the api's credentials write no event, and of an alert its status and the time of its change alone; they append to `audit_log` and read it, and change none of its rows (debts #86, #108); ingest's still insert the events, whose newest row for an id ClickHouse keeps, and write the alerts, so a compromised ingest can still rewrite evidence before an export (debt #124; destination: F4's pre-release evidence-integrity control proposal, delegated in Session 48; any required ADR still needs Manuel's approval). Neither an alert's status nor an incident's is among the evidence an export signs, which is the events its alerts name; by issuing enrollment tokens, though, the api can enroll agents of its own whose events a later export signs (ADR-0022 Amendment 2026-11-20).
- **R8 — Detection rules changed at a restart, by whoever could write the rules directory: closed** with debt #109 (#91, closed by `3da53e3`, recorded their re-reading on every cycle), as ADR-0022's *Consequences* foresaw. The rules and the playbooks are in ingest's image, owned by root and not writable by its process (SPEC-023 §Data contracts §2): another rule set takes another image, or a compose override that mounts another directory, both of them the host's Docker, which the host's own access control guards.
- **R9 — The agent sets the events' time**, which drives ClickHouse partitions and incident windows (debt #31, `docs/handoff-session-33.md`). Destination: a bound ahead of arrival, specified once a measurement shows what an honest agent's times do across a correction of its host's clock; no bound behind arrival in the MVP, which would be the lateness horizon ADR-0012 and SPEC-018 decided against (SPEC-017 Amendment 2026-10-19, Manuel's decision; its Amendment 2026-10-16 checks the time's shape only).
- **R10 — Encryption passphrases travel as SQL parameters**, so a Postgres that logs statements with their parameters records them (debt #94). The bundle's Postgres logs no statement's parameters (SPEC-023 §Operational §4, deploy_ac_005), unless a session raises `log_parameter_max_length_on_error` for itself, which only a compromised service or the superuser would (debt #125; destination: F4's pre-release database/logging control proposal, delegated in Session 48; any required ADR still needs Manuel's approval).
- **R11 — Logon and connection telemetry is personal data**: logons and connections kept for the period the operator sets, 365 days by default, since SPEC-023's retention (debt #95). In the bundle the api's ClickHouse user reads classes 1007, 4001 and 3002 (deploy_ac_007), and the api shows them by role, in the explorer, the drill, the export, the report and an alert's page: a logon's user name and domain to an admin and an analyst, and the account that a use of sudo on Linux turned into; to a viewer its SID alone, or its number on Linux (ADR-0015 Amendments 2026-12-15 and 2026-12-31); ingest's reads every class. An export or a report a user saved holds the rows it sealed, user names included, past their period and outside the product (ADR-0016 Amendment 2026-12-15, item 6). Each post of the webhook carries an incident's fields to the receiver the operator chose (ADR-0017 Amendment 2026-12-15). Destination: the DPO's record of processing (`docs/operations/`), which names the explorer, the saved exports and the webhook's receiver.
- **R12 — Not every dependency is audited.** The development pnpm dependencies fail CI only on a critical advisory, and carry three lesser ones, one of them high with no fixed release (debt #110). `cargo audit` lets its warnings pass; the unmaintained crate the agent read its certificates with was replaced by rustls's own PEM reader in Session 44 (debt #111), and the warnings it prints are debt #159's. The licences of the production pnpm dependencies, of the agent's runtime crates and, since Session 58, of the nuget pins the setup carries are checked against an allowlist; what an image ships beyond them is not, though each released image's index carries an SBOM attestation that lists the operating-system and Node packages installed in it, and each image carries its third-party notices (SPEC-023 Amendment 2026-10-26; debt #112). The release and deploy workflows pin their third-party actions by commit SHA; other workflows still use tags (debt #113). Destination: each debt's.
- **R13 — The session token, a login's password and TOTP code, a password change's passwords and TOTP code, an invitation, its completion's password and TOTP code, a TOTP provisioning URI and an enrollment token, cross the leg between the dashboard and the api in clear text** unless the deployment encrypts it: `API_BASE_URL` is plain HTTP by default (debt #97). The pages forward the session cookie alone since Session 40. In the bundle that leg is the internal `app` network, which holds the dashboard and the api alone (ADR-0022 §3). Destination: a deployment across hosts, which ADR-0022 leaves out of the MVP.
- **R14 — closed** by SPEC-026's code: an admin creates a user with an invitation the user completes, choosing the password and enrolling the factor, whose secret no route answers to the admin's session and which is generated anew at each request of the invitation's holder, each recorded; the reset of ADR-0014's Amendment 2026-11-20 is an invitation too. What remains: whoever holds an invitation before its user completes it, the admin who issued it among them, can take the account (ADR-0014 Amendment 2026-11-20, *What it leaves*), which the `invitation.totp` rows and the user's lost access reveal.
- **R15 — The containers' privileges** (debt #92). The four product images run as non-root users (SPEC-023 §Data contracts §2), and a TLS key file ingest issued itself before SPEC-004 Amendment 2026-10-15 no longer keeps the default file mode: ingest sets it to `0600` at its next start (SPEC-023 §Operational §6) when the file is its own; one an ingest running as root wrote is in a volume removed once (`infra/dev/README.md`). The production compose runs them with a read-only root filesystem, every capability dropped and no new privileges (SPEC-023 §Operational §1, deploy_ac_001): closed with debt #92, as ADR-0022's *Consequences* foresaw.

- **R16 — Without a proxy in front of the dashboard, a client chose the address the api counts: closed** with debt #103, as ADR-0022's *Consequences* foresaw. In the bundle the dashboard is reached through the proxy alone, which sets `X-Forwarded-For` to its peer and trusts no client's header, and the api trusts the dashboard's fixed address alone (SPEC-023 §Operational §5, deploy_ac_008). A deployment that publishes the dashboard otherwise reopens it.

**Effect on other sections.** None is restated. The amendments of 2026-10-13 and 2026-10-14 stand, the first as ADR-0020's design (§1 above); their citations of the dev compose file's api Postgres URL and ClickHouse user had drifted a few lines, and debt #13's sweep corrected them (`infra/dev/docker-compose.dev.yml:167` and `:174`).

## Amendment 2026-11-03 (SPEC-024): the service, the installer's elevated code, the instance lock and endpoint dumps

**Status.** Debt #141 (`docs/debts.md:86`). It adds to §1, to *Threats explicitly accepted in MVP* and to *References*, and adds R17. It updates two lines of the Amendment 2026-10-15, which that amendment keeps current as the system changes (`:278`), and supersedes one clause of the Amendment 2026-10-13. Proposed by Claude Code on 2026-11-03 (debt #141), and ratified by Manuel on 2026-11-04, in chat: "doy mi si a los textos 141". The threat model remains `Accepted`.

**Context.** SPEC-024, roadmap §F's agent installation (F2), gives the agent a Windows service run as LocalSystem, and a setup bootstrapper with an MSI built by WiX v7 (SPEC-024 §Data contracts §3, `docs/specs/SPEC-024-agent-installer-service.md:144-152`; its Amendment 2026-11-01, point 1, SPEC-024:490-537). install_ac_009 gave the console and the service a per-host instance lock (its second Amendment 2026-11-01, item 1, SPEC-024:707-761), and install_ac_007 the service mode, `--service` (item 2, SPEC-024:762-769). No setup or MSI exists: the packaging, install_ac_015, has not started. §1 and the Amendment 2026-10-15 name neither the code the installer runs elevated, nor the lock, nor the service's data directory. SPEC-024's Amendment 2026-11-01, point 5, disposes for F2 of the dumps that the Amendment 2026-10-13 left to the deployment contract (SPEC-024:629-667). The service does not yet check the custody of the identity it reads, nor validate its installed-mode paths (debt #142, with #87; R1 covers the key's custody).

**Amendment.**

- **Amendment 2026-10-15, two lines updated in place.** Its *Context* line on `cg-agent` (`:282`) adds the service: "run by hand as an elevated administrator, or as a Windows service that the service control manager starts as LocalSystem (ADR-0010; SPEC-024)". Its *Where the system differs from the plan*, §1 Agent, line on the installer (`:294`) read "There is no installer and no code signing (roadmap §F). The agent runs as an elevated administrator started by hand, not a service account (ADR-0010)."; it now names the service, the package not yet built, and R17.
- **§1 Agent, Elevation of Privilege**, add: *the installer's third-party code runs elevated on the endpoint.* The setup and the MSI carry WiX binaries, Burn's engine and an extension's custom actions, which run elevated on the buyer's endpoints, unmodified (SPEC-024:513-516). To be mitigated by the packaging change, the first that builds a setup; none of the following exists yet:
  - WiX's tool and every extension the package uses are pinned in the repository at one exact release, with the .NET SDK that tool needs (SPEC-024:491-494);
  - each nuget package is restored by its pinned version and checked against its recorded content hash before use (SPEC-024:529-531);
  - the binaries the setup or the MSI carries enter the licence allowlist by name, under MS-RL, as a reviewed change (SPEC-024:521-526);
  - an advisory check of those pins joins `dependency-audit` (SPEC-024:531-532).

  Not mitigated: a WiX release compromised upstream at the pinned version. Its hash is recorded as published, and an advisory check finds only what has been published (accepted below).
- **§1, Denial of Service**, add:
  - *An elevated administrator or SYSTEM holds the instance lock.* Only an elevated administrator's token or SYSTEM can create the lock, and it lasts as long as the process that took it (SPEC-024:711-715). While a process of either holds it, the agent does not start: the console and the service exit with code 10 before they enroll, the service with its Application-log entry 1002 (SPEC-024:716-722). An ordinary user can neither take nor hold it. Not mitigated, and inside the administrator's trust: an elevated administrator can as well stop or delete the service, so the lock gives no capability an administrator lacks (ADR-0010's Amendment 2026-11-02, *Effect*).
  - *An ordinary user creates the service's data directory first.* `%ProgramData%` lets ordinary users create subdirectories. The service writes its log under `%ProgramData%\CyberGuard\agent\logs\` (SPEC-024 §Data contracts §2, SPEC-024:99), whose parents within `CyberGuard` must prohibit unprivileged creation, replacement, deletion and ACL or owner changes (SPEC-024:101-102). It refuses a directory on that path that is not owned by SYSTEM or Administrators, or whose DACL admits another principal: its file log cannot be opened, and it reports `STOPPED` with code 13 before `RUNNING` (SPEC-024:784-790), having written nothing into that directory. An ordinary user who creates `%ProgramData%\CyberGuard` before the agent is installed therefore keeps the service from starting. It fails closed: no privileged write lands where that user could redirect it. Open (R17).
- **§1, Information Disclosure.** The Amendment 2026-10-13's clause "whether a deployment turns those off is the deployment contract's (ADR-0020 Open questions 4)" (`:234`) is superseded, for F2, by SPEC-024's Amendment 2026-11-01, point 5 (SPEC-024:629-667). The product writes, collects and sends no crash or memory dump, and does not turn the host's off, a change to host policy that SPEC-024 §Operational §5 excludes (SPEC-024:666-667). The endpoint runbook of install_ac_016, not yet written, is to read, without changing anything, and to record with the installation evidence the kernel dump settings, the page file's and hibernation's, and Windows Error Reporting's `LocalDumps` settings, global and for `cg-agent.exe`, with its consent and upload policy (SPEC-024:645-651). It is to state that a dump of the agent's process can hold its decrypted private key and the events it holds, and a kernel dump any memory of the host, and that who reads such files and how long they are kept follow the host's policy, which it is to record (SPEC-024:655-658). Not mitigated by the product: a host whose policy keeps or sends dumps keeps or sends that memory, the private key and the events today, and the command lines and user SIDs once roadmap §B2 captures them. The runbook is to record that exposure; it will not prevent it. ADR-0020 Open question 4 stays open, reopened when a buyer asks the product to collect dumps (ADR-0020's Amendment 2026-11-03). The rest of that bullet stands.
- **New risk.**
  - **R17 — An ordinary user can keep the service from starting by creating `%ProgramData%\CyberGuard` before the agent is installed** (§1, Denial of Service, above). Debt #144. Destination: SPEC-024's package. It refuses an untrusted pre-existing data directory before it changes the host (§Operational §1, SPEC-024:158-161; install_ac_011, SPEC-024:343), and creates the protected directories before it writes any sensitive byte (§Operational §2, SPEC-024:187); a default uninstall keeps them, with their ACLs (SPEC-024:292-293). Once installed, the protected directory leaves an ordinary user nothing to create; before installation, a pre-created directory fails the installation, before it changes the host, instead of the service's start. Until the package exists, the installation runbook's remediation for code 13 applies (`docs/operations/install.md`): an administrator removes that directory, after keeping what it holds, and starts the service again. A host set up by the console runbook has the same refusal: its `New-Item` creates `C:\ProgramData\CyberGuard\agent` with the ACL it inherits from `%ProgramData%` (`docs/operations/install.md`), so the service started there reports code 13; moving such a host, whose identity lives in that directory, to the service is the explicit migration of install_ac_013 (SPEC-024:345), not that remediation.
- **Threats explicitly accepted in MVP**, add:
  - **A WiX release compromised upstream at its pinned version runs elevated on the endpoint.** The project ships WiX's published binaries, not a build of its source; the pin, the content hash and the advisory check detect a change after the release is pinned, not a release compromised before it.
- **References**, add: SPEC-024.

**Effect on other sections.** None is restated. §1's plan stays as the plan: its Elevation of Privilege (b), a dedicated service account, "not LocalSystem unless a specific sensor requires it" (`:52`), and its Tampering line, "Installer code-signing mitigates the first install" (`:48`), differ from what is built, as the updated line `:294` records; Authenticode stays ADR-0022 Open question 1 (SPEC-024:50-51). *Out of scope*'s "Supply-chain attacks against build dependencies" (`:34`) concerns what builds the product; the WiX binaries the setup carries also run on the endpoint, which is why §1 lists them. The Amendment 2026-10-13 stands but for the clause superseded above. The Amendment 2026-10-15 stands but for its two lines updated in place; R1 to R16 are unchanged. ADR-0010's Amendment 2026-11-02 gave the lock's availability surface to this document's entry for the installer's elevated code (`docs/adr/0010-agent-privilege-model-mvp.md:135`); it is the first entry under §1, Denial of Service, above.

## Amendment 2026-11-05 (SPEC-024): the legacy migration

**Status.** Proposed by Claude Code on 2026-11-05 with SPEC-024's Amendment 2026-11-05 (install_ac_013, debt #87), and ratified by Manuel on 2026-11-05, in chat, with it: "Sí, apruebo". It adds to §1 and to R1 and R17, and restates nothing. The threat model remains `Accepted`.

**Context.** SPEC-024's Amendment 2026-11-05 lets the service, as SYSTEM, move a host that the console runbook set up into SYSTEM custody when an elevated administrator or SYSTEM starts it with migration arguments: it closes the console installation's directories, checks and reads its files once, restricts them in place, records the request, builds a new data root with its final security from the bytes it verified, commits by renaming, and keeps or removes the old copies (SPEC-024 Amendment 2026-11-05, items 1 to 5). R1 names the enrolling user's processes; it does not name the other exposures a console-layout host has had.

**Amendment.**

- **§1 Agent, Tampering**, add: *the service's start arguments and the files it adopts.* Only the holders of the service's start right, SYSTEM and elevated Administrators, can pass the arguments, and they carry no secret: the copies' choice and the trust anchor's fingerprints, which the operator obtains independently (SPEC-024 Amendment 2026-11-05, item 1). A wrong fingerprint refuses the migration. The migration adopts only files owned by SYSTEM or Administrators, which an ordinary user's process cannot create there, but for the repair of item 2.2, which rests on an administrator's check that an owner is the account that set up or enrolled the agent; ownership does not prove authorship, so an ordinary user who, before the console agent's first run, moved into the data root files of Administrators' that it can write from elsewhere on the volume, and enrolled first with the token it could read, could have an identity of its own adopted, a residual the migration cannot detect (R1); the account that set up the agent, whose unelevated processes could read the console's enrollment token, could have enrolled an identity of its own into the console installation before its first run, which the migration cannot tell from the agent's (R1); it uses or deletes a staging or legacy directory only when SYSTEM owns it (items 2 and 4). Not mitigated, and inside the administrator's trust: an elevated administrator can give fingerprints of an anchor of his choosing, as he can write `server-ca.pem` itself. Not mitigated, and R1's: the enrolling account's processes, which could already read the key, can replace the identity files before the migration reads them, with an identity they resealed on this host; the migration cannot tell it from the one enrolled here (item 7).
- **§1 Agent, Denial of Service**, add to the entry on the data directory: an ordinary user can stop a migration with an entry it does not expect, created before the service closes the directories, and a process that holds the data root or one of its files open, or an opportunistic lock on one, with a handle opened before the service restricted it, can make each attempt fail until that process ends, the service cancelling any operation that waits on it after 30 seconds rather than hanging; an entry an ordinary user planted, or a link it made to a file of the installation from elsewhere on the volume, is refused with a repair an administrator applies (removing the entry; restricting the file and removing its other names), never followed, so no security change, rename or deletion of the migration lands outside `%ProgramData%\CyberGuard`; the migration refuses, the console installation in place and runnable by an elevated console agent, its directories and the files it reached restricted to SYSTEM and Administrators. A start without migration arguments after such a stop reports code 2 with item 6's reason, or, once the staging directory exists, code 5, which names the interrupted migration, where it reported 13; on such a start a name an ordinary user created under `%ProgramData%\CyberGuard` changes no outcome (SPEC-024 Amendment 2026-11-05, items 2, 4 and 6).
- **R1**, add: on a host the console runbook set up, the exposure is wider than the enrolling user's processes. Every local user could read the identity files until the console agent restricted them, and an account that created their names before the console agent wrote them kept, as their owner, the right to read them after, and `agent.toml`, with its enrollment token until the token was removed, until the migration; backups, shadow copies, crash dumps, the page file, antivirus quarantine and the console's command history may keep copies of the key or the token; a clone of the machine's disk unseals the same DPAPI-sealed key; a handle opened before the migration's restriction keeps the access it was granted, which for the enrolling account includes taking a copy's ownership, out of the service's reach, which then reports it at each start, and for an account that owned a directory includes changing its DACL, which is why item 2.2's repair is made after a restart, before that account signs in again, from another administrator's session. The migration restricts every product-owned copy it reaches and, with `remove`, deletes them; it cannot recall a copy already made, which its runbook discloses, and the remedy for a suspected compromise is a new enrollment and the removal of the old agent on the server, not the migration (SPEC-024 Amendment 2026-11-05, items 2, 5 and 7). R1 stays open until the migration and the package that writes the configuration and the anchor owned by SYSTEM are implemented (debt #87).
- **R17**, add: a console-layout host's route to the service is the migration, which keeps its identity, or, when the migration refuses that identity, a new installation and enrollment after an administrator keeps its files aside; the runbook's repair of code 13 removes no such directory before either (SPEC-024 Amendment 2026-11-05, item 6 and *Effect*).

**Effect on other sections.** None is restated. R1's destination and debt #87 are unchanged; R17's destination, the package, is unchanged.

## Amendment 2026-11-07 (SPEC-024): the migration's residuals

**Status.** Proposed by Claude Code on 2026-11-07 with SPEC-024's Amendment 2026-11-07 (second), after the fresh-context review of install_ac_013's implementation. It adds to §1 and restates nothing. Ratified by Manuel on 2026-11-07, in chat, with it: "Sí, apruebo". The threat model remains `Accepted`.

**Context.** SPEC-024's Amendment 2026-11-05 says that from the closing of the directories on, no ordinary user can create an entry in them. An entry of a file transaction created before the closing is not stopped by it.

**Amendment.**

- **§1 Agent, Denial of Service**, add to the entry on the data directory: an ordinary user who, before the service closed the directories, created an entry in a file transaction can afterwards commit it, or keep it pending. A pending named stream on `%ProgramData%\CyberGuard` or the data root can stop the closing (code 13), and a pending entry a later step (code 5), whose line says that a transaction holds it when Windows says so. A hard link the enrolling account creates in a transaction escapes the link checks while pending; the old copies' pass then reports that copy, restricted, as not reached. Before the first rename the service reads the names again, so a committed entry stops the migration with the repair of SPEC-024's Amendment 2026-11-05, item 2.2. One committed after that read stays under `%ProgramData%\CyberGuard`, or in the legacy directory, where `remove` then does not finish; the service neither reads nor uses it (SPEC-024 Amendment 2026-11-07, second, item 1). A named stream on those two directories is not read either (its item 2). A read-handle opportunistic lock on `%ProgramData%\CyberGuard` itself stops the closing with code 13, and a batch opportunistic lock on a file an ordinary user planted at the staging or legacy name delays a start by up to about 35 seconds for that name, which then does not count. The enrolling account can make a file too large for the migration, which refuses it (its item 3), as it can refuse the migration in other ways.

**Effect on other sections.** None is restated. The Denial of Service entry's "Once installed, the protected directory leaves an ordinary user nothing to create" is read with this limit on a host that was migrated. R1 and R17 and their destinations are unchanged.

## Amendment 2026-11-09 (SPEC-024): the setup's elevated code and the adoption

**Status.** Proposed by Claude Code on 2026-11-09 with SPEC-024's Amendment 2026-11-09, and ratified by Manuel on 2026-11-09, in chat, with it: "Sí, apruebo". It adds to §1 and to R17, and restates nothing. The threat model remains `Accepted`.

**Context.** SPEC-024's Amendment 2026-11-09 gives the setup its own elevated executable, `cg-setup`, which enables no privilege, stages the configuration and the trust anchor owned by Administrators in a directory only SYSTEM and Administrators can reach, and starts the service; the service, as SYSTEM, adopts those files when started with an argument the SCM does not keep.

**Amendment.**

- **§1 Agent, Tampering**, add: *the configuration the service adopts.* The staged files are created with their final DACL, SYSTEM and Administrators, in directories whose DACL admits those two alone, which the setup creates or has checked, and a filtered administrator's token has no access through the Administrators entry. An elevated administrator can replace them before adoption, as they can rewrite `agent.toml` afterwards: elevated administration is not a threat boundary (SPEC-024 §Data contracts §2), and ownership does not prove which administrator wrote a file. Adoption refuses a host that has an `identity\` name, so it never points an enrolled identity at new inputs.
- **§1 Agent, Information Disclosure**, add: *the token between staging and enrollment.* The token rests in one file the setup writes, `agent.toml.setup` and then `agent.toml`, readable by SYSTEM and elevated Administrators, from staging until the service removes it after enrollment; the bootstrap file holds it too, in the operator's custody until their procedure removes it, and a pending host's earlier `agent.toml` keeps its own token until the adoption deletes it. If the service never adopts it, it stays there until a later setup that passes its checks removes it, on any route but a migration's; a default uninstall leaves it, and the runbook discloses this. Backups and shadow copies may keep it. It is single-use. Burn's bundle variables, the MSI's properties, command lines, the environment and the setup's logs never carry it.
- **§1 Agent, Elevation of Privilege**, add to the entry on the installer's code: `cg-setup` is the project's own elevated code on the endpoint; it enables no privilege (ADR-0010 §Compliance), and its inputs come from an elevated administrator; on a host with a migration in progress or a console layout it reads no file under `<P>`, the service checking them.
- **R17**, add: on a fresh installation `cg-setup` creates `<P>` and the data root with their final DACL, or refuses a pre-existing object that fails the service's own check of them, before the MSI and the service; an ordinary user who creates `<P>` first still blocks the installation, which is this risk's denial of service.

**Effect on other sections.** None is restated. The clause of debt #87 that names "the configuration and anchor owned by SYSTEM" is met by the setup and the service together: the setup stages, and the service makes them SYSTEM's.

## Amendment 2026-11-11 (SPEC-024): a reversal that leaves the agent stopped

**Status.** Proposed by Claude Code on 2026-11-11 with SPEC-024's Amendment 2026-11-11 (second), after its fourth text review, and ratified by Manuel on 2026-11-11, in chat, with it: "Sí, apruebo". It adds to §1 and restates nothing. The threat model remains `Accepted`.

**Context.** SPEC-024's setup stops the product service in preflight. If the MSI fails, Burn runs the reversal, which starts the service again only from a record that passes its checks (SPEC-024's Amendment 2026-11-11, point 2, and its Amendment 2026-11-11 (second), point 1). A reversal that changes nothing, or that cannot read the record, starts nothing.

**Amendment.**

- **§1 Agent, Denial of Service**, add to the entry on the data directory: the ordinary user's levers that the Amendments 2026-11-05 and 2026-11-07 name, a read-handle opportunistic lock on `%ProgramData%\CyberGuard` and, on a host that was migrated, an entry of a file transaction or a handle opened before the migration's restriction, can also make a setup's reversal change nothing, or fail with 40 before any start, after a preflight that stopped the agent. The agent then stays stopped until a later setup on that host starts it, an administrator starts it, or, while its start type is automatic, Windows starts it at the next restart. The setup whose rollback it is has failed already, and the operator reads that failure; the stopped agent is not reported apart from it (SPEC-024's Amendment 2026-11-11 (second), *Effect*).

**Effect on other sections.** None is restated.

## Amendment 2026-11-12 (SPEC-024): the setup bundle

**Status.** Proposed by Claude Code on 2026-11-12 with SPEC-024's Amendment 2026-11-12 (second). Ratified by Manuel on 2026-11-12, in chat, with it: "apruebo". It adds to §1 and to the accepted threats, and restates nothing. The threat model remains `Accepted`.

**Context.** SPEC-024's setup is WiX's Burn engine and standard bootstrapper application, whose chain runs `cg-setup` preflight, the MSI and `cg-setup` configure (SPEC-024 Amendment 2026-11-09, item 1). The entry for the installer's elevated code (the Amendment 2026-11-03 (SPEC-024) above, §1 Elevation of Privilege) names Burn's engine among the WiX binaries that run elevated, with the pins that mitigate a change to them. It names neither what Burn does before it elevates, nor its package cache, nor its log. The probe pull request #123, closed without landing, read part of these on a hosted runner; the rest is Burn's source at `v7.0.1` (SPEC-024 Amendment 2026-11-12 (second)).

**Amendment.**

- **§1 Agent, Elevation of Privilege**, add to the entry on the installer's code: *the setup before its elevation.* Started without elevation, Burn copies its engine into the starting user's temporary folder and asks for elevation there, so that user's other processes, R1's actor among them, can reach what the administrator then elevates (Burn's source). The runbook's unattended route starts the setup from an elevated administrator's console or as SYSTEM, as a deployment tool does, so that Burn makes no such copy in a user's folder. Not mitigated, and disclosed by the runbook: the interactive route, which an administrator starts from their own desktop (accepted below). Burn's published advisories GHSA-7wh2-wxc7-9ph5, a library loaded from the user's temporary folder when the setup starts without elevation, and GHSA-rf39-3f98-xr7r, binaries staged in `C:\Windows\Temp` when it runs as SYSTEM, are fixed in WiX 4.0.4 and 4.0.5, before the pinned release; the reach of the user's processes to the copy, above, is not what they fixed.
- **§1 Agent, Elevation of Privilege**, add to the same entry: *the package cache.* Burn keeps the setup and its packages under `%ProgramData%\Package Cache`, which admits SYSTEM and Administrators with full access and ordinary users and Everyone to read and run (read), and runs `cg-setup` elevated from there, that folder its working directory. `cg-setup` is to load the system libraries it imports from the system directory only, which its build sets (SPEC-024 Amendment 2026-11-12 (second), point 10).
- **§1 Agent, Information Disclosure**, add to the entry on the token between staging and enrollment: what it says Burn's variables, command lines and the setup's logs never carry was read with a per-run token on a hosted runner, in Burn's and Windows Installer's logs, the temporary folders, the package cache, Windows Installer's cache, the registry's installation, uninstallation, `RunOnce`, service and current-user keys, and the latest entries of the Application, System and PowerShell logs; it was found in none. Burn's log records the bundle variables and command lines, which carry the bootstrap file's path, not its contents. Started as SYSTEM, the setup writes its log under `%SystemRoot%\SystemTemp`, which admits SYSTEM and Administrators alone (read on the runner's Windows; the floor's builds, which may lack that folder, are read on the isolated machine).
- **§1 Agent, Denial of Service**, add: *a cancelled or failed setup.* Closing the setup's window while it applies the chain cancels it, and Burn does not wait for a running `cg-setup`: a configure goes on after the setup exits, and a preflight can go on alongside its own reversal and leave the agent stopped, with or without its staged files, until a later setup starts it, an administrator does, or, while its start type is automatic, Windows does at the next restart. A failed upgrade runs the installed older setup again, which may stop and start the agent or refuse and leave both setups registered with the newer agent running (SPEC-024 Amendment 2026-11-12 (second), points 3 and 6). Each follows an elevated administrator's own action or a failure of the setup, with a code the setup reports; a failure may come from the ordinary user's levers the Amendment 2026-11-11 above names, and these cases add none.
- **Threats explicitly accepted in MVP**, add:
  - **The interactive setup's engine before elevation.** An administrator who starts the setup from their own desktop, without elevation, lets that desktop's other processes reach Burn's copy of its engine before the elevation prompt. Manuel chose on 2026-11-12 to disclose it, with the unattended route started elevated or as SYSTEM; this amendment's ratification is its acceptance.
  - **A vulnerability of the pinned Burn not yet published runs elevated on the endpoint.** As for a release compromised upstream, the advisory check finds only what has been published.

**Effect on other sections.** None is restated. R1 and its destination are unchanged; the interactive route's residual is accepted above, apart from R1.

## Amendment 2026-11-13 (SPEC-024): the setup's wizard

**Status.** Proposed by Claude Code on 2026-11-13 with SPEC-024's Amendment 2026-11-13, and ratified by Manuel on 2026-11-13, in chat, with it: "si". It adds to §1 and to the accepted threats, corrects the Amendment 2026-11-12 (SPEC-024) above where pull request #127 read otherwise, and restates nothing else. The threat model remains `Accepted`.

**Context.** SPEC-024's Amendment 2026-11-13 gives the setup's interactive input its dialog: `cg-setup`, elevated, shows a window on the administrator's desktop that takes the server's URLs, the trust anchor's path, its fingerprints and the enrollment token, on a fresh or pending host, when the setup runs with its full window and is given neither a bootstrap file nor a migration variable. A setup started as SYSTEM or by a deployment tool without `-quiet` would show it on a desktop no one may see, which the product does not detect; the runbook's command for those carries `-quiet`. The probe pull request #127, closed without landing, read on a hosted runner that Burn abandons a running preflight on a cancellation and skips its rollback.

**Amendment.**

- **§1 Agent, Information Disclosure**, add to the entry on the token between staging and enrollment: *the token in the setup's dialog.* The field is masked, refuses copy and cut, and has no control that shows it; `cg-setup` zeroes its own copy after use and clears the field. The memory Windows' control keeps for the field is not the setup's to zero, so the token may stay in `cg-setup`'s elevated process until it exits, readable by SYSTEM and elevated administrators, as the staged file is; a dump of that process would hold it, so the endpoint runbook is to read and record Windows Error Reporting's `LocalDumps` settings for `cg-setup.exe` too, as the Amendment 2026-11-03 (SPEC-024) above has it do for `cg-agent.exe`; the product writes, collects and sends no dump of either. Pasting is allowed, so a token the operator copies passes through the clipboard of their session, which their session's other processes can read: the runbook (C10) discloses it, and typing it avoids it.
- **§1 Agent, Spoofing**, add: *a window that imitates the setup's dialog.* A process of the administrator's session, R1's actor on a shared desktop included, can show a window that looks like the dialog and ask for the token. The dialog is shown only after the setup's own elevation, within the setup's run, and closes when the process that started it exits; an operator who is asked for the token outside it, or by a window the setup's run did not show, is not using the setup. Not mitigated beyond that, and disclosed by the runbook (accepted below). Whether a process of lower integrity in the session can observe the keys typed into the dialog is not read; the isolated machine reads it, and until then it is part of that accepted residual.
- **§1 Agent, Tampering**, add: *messages to the dialog.* The dialog runs in an elevated process, and Windows' isolation of window messages by integrity refuses the messages that would change it from a process of lower integrity, but for an accessibility process Windows marks as such (`UIAccess`), which Windows by default admits only for a signed program installed in a protected location. The token's masked field refuses another process's request for its text, as Windows' masked fields do; the other fields hold no secret. Microsoft does not service that isolation, or elevation itself, as a security boundary, and published techniques reach `UIAccess` through Windows' own signed accessibility programs, so this entry narrows the actor, not the threat, which the residual accepted below includes. A process of the same integrity, an elevated administrator's, can drive it, which elevated administration already can (SPEC-024 §Data contracts §2). Its input passes the checks a bootstrap file's passes before anything changes the host.
- **§1 Agent, Denial of Service**, correct the Amendment 2026-11-12 (SPEC-024) above's entry on a cancelled or failed setup where it says a preflight "can go on alongside its own reversal": Burn skips the rollback of a preflight it abandoned (read), so such a preflight goes on with no reversal after it, and may leave the agent stopped, with the staged files and their record, until a later setup, an administrator or, while its start type is automatic, Windows at the next restart starts it. The wizard keeps preflight running for up to 15 minutes, and its dialog closes when the process that started it exits; a submission after that changes nothing, but one while the setup's window still shows its last page after the cancellation, when that process was still running on the probe's runner, stages and stops the service, and a choice to keep a pending host's configuration stops it, which is not one preflight read as enrolled: on a fresh host there is none, or one whose configure failed with no configuration to run on, and on a pending host it has no identity. It follows the elevated administrator's own actions.
- **Threats explicitly accepted in MVP**, add:
  - **The setup's dialog on the administrator's desktop.** When an administrator elevates a setup a standard user started, the desktop, its clipboard and its other processes are that user's. A window of that desktop can imitate the dialog and ask for the token; a token pasted into it passes through the session's clipboard, its history and any synchronisation the session has; and the token may stay in the memory of `cg-setup`'s elevated process until it exits. The runbook discloses each; typing the token avoids the clipboard, and its timing, only during the setup's own run after its elevation, narrows but does not remove the imitation. Manuel's ratification of this amendment, with SPEC-024's Amendment 2026-11-13, whose pasting is his to decide, is its acceptance.

**Effect on other sections.** None is restated but the sentence corrected above. R1 and its destination are unchanged; the dialog's residual is accepted above, apart from R1.

## Amendment 2026-11-14 (SPEC-024): the release's Windows assets

**Status.** Proposed by Claude Code on 2026-11-14 with SPEC-024's Amendment 2026-11-14, and ratified by Manuel on 2026-11-14, in chat, with it: "doy el si". It adds to §1 and to the accepted threats, corrects one entry of the Amendment 2026-11-03 (SPEC-024) above, and updates two lines of the Amendment 2026-10-15 in place. The threat model remains `Accepted`.

**Context.** SPEC-024's Amendment 2026-11-14 has the release build the raw executable, the MSI, the setup and an archive of WiX's source in one Windows job, check them against each other with the pinned `wix` tool before it attests them, and publish them under the release-tag freeze, which stays. The archive's WiX source is fetched at release time from WiX's upstream repository by a pinned commit; the archive also holds the setup's own sources.

**Amendment.**

- **§1 Agent, Tampering**, add: *the release's Windows assets.* An asset that did not come from the tag's build, an MSI built with the test build's failing action, or a setup around another MSI would reach the buyer's endpoint and run elevated there. The release job checks, before it attests, that the MSI the setup carries and the agent's file the MSI carries are byte-identical to the published MSI and raw executable, and each `cg-setup.exe` the setup carries to the one built; that the MSI holds one file, the agent's, with no `Binary` table and no custom action; and the versions of the executable, the MSI and the setup, the executable's imports and its message table. No release job restores a cache. Not mitigated: the agent job's own runner and the actions it runs, which the attestation records but does not check, as for the images and the bundle.
- **§1 Agent, Tampering**, add: *WiX's source fetched at release.* The source archive comes from `github.com/wixtoolset/wix` at the commit and tree IDs the repository pins, the tag checked to name that commit. Git recomputes each object's ID from the content it receives, so other content under the pinned IDs needs a SHA-1 collision, which git's collision detection refuses for the known attacks; one it would miss is accepted below. The archive is the source MS-RL asks the release to offer; no binary is built from it.
- **§1 Agent, Elevation of Privilege**, correct the Amendment 2026-11-03 (SPEC-024) above's entry *the installer's third-party code runs elevated on the endpoint*, where it says the setup and the MSI carry "Burn's engine and an extension's custom actions": the setup carries Burn's engine, its code unmodified under the version resource WiX's binder writes for the setup, WiX's standard bootstrapper application with its `logo.png`, unmodified, and the project's theme, two modified MS-RL files of data; the release MSI carries no WiX file and no custom action, which the release checks. The four mitigations that entry listed as not yet existing exist since Session 58: the pins, the hash check before use, the allowlist's entries by name and the advisory check of the pins.
- **Amendment 2026-10-15, two lines updated in place** (kept current as the system changes):
  - its §1 Agent line on the installer (`:294`): the MSI is built since Session 67 and the setup since Session 69, so its "There is no setup and no code signing (roadmap §F; SPEC-024's setup is not built, and no release carries install_ac_015's assets)" now reads "There is no code signing (roadmap §F). SPEC-024's setup and MSI are built, and no release carries them: the release-tag freeze is active.", and its "and no setup or release installs it yet" reads "and no release installs it yet";
  - R12 (`:327`): its "since Session 43 it prints none", untrue since the warnings debt #159 records, now reads that the warnings it prints are that debt's; and its licence check covers the nuget pins the setup carries too, since Session 58.
- **Threats explicitly accepted in MVP**, add:
  - **WiX's source under SHA-1 IDs.** The source archive is pinned by git's commit and tree IDs, which are SHA-1, as GitHub serves them. A collision that git's detection misses would publish other source under the pinned IDs. The archive is offered source, not built code: the setup's WiX binaries are those of the nuget packages, pinned by SHA-512. Manuel's ratification of this amendment, with SPEC-024's Amendment 2026-11-14, is its acceptance.

**Effect on other sections.** None is restated but the entry corrected above and the lines updated above. R1 and its destination are unchanged.

## Amendment 2026-11-15 (SPEC-024): the purge

**Status.** Proposed by Claude Code on 2026-11-15 with SPEC-024's Amendment 2026-11-15, and ratified by Manuel on 2026-11-15, in chat, with it: "Apruebo". It adds to §1, to *Cross-cutting concerns*' *Logging and monitoring*, to R1, R5 and R17 and to the accepted threats, and reads two sentences with a limit: the logging section's "all destructive operations are logged" and R17's "Once installed, the protected directory leaves an ordinary user nothing to create". The threat model remains `Accepted`.

**Context.** SPEC-024's Amendment 2026-11-15 gives §Operational §4's purge its route: an administrator uninstalls the setup with `CG_PURGE=yes`; a step of the setup's chain, before the MSI, stops the product service and starts it with `--purge`; and the service, as SYSTEM and under the instance lock, removes the product's own files and then its directories, once empty, from `%ProgramData%\CyberGuard` without following a reparse point, leaves and names what it may not remove, and stops. The probe pull request #134, closed without landing, read on a hosted runner that Burn runs that step on every uninstallation, with the variable only as the command line gives it, and on no installation or repair; on an upgrade only the replaced setup's step runs, as that setup's uninstallation, with no variable.

**Amendment.**

- **§1 Agent, Elevation of Privilege**, add to the entry on the installer's code: *the purge.* It is a destructive operation the service runs as SYSTEM, asked by an elevated administrator through the setup, or by one who runs `cg-setup purge` or starts the service with `--purge` themselves, which elevated administration may; the service's start rights admit SYSTEM and elevated Administrators alone (SPEC-024 Amendment 2026-11-12, point 2), so no ordinary user or filtered token can start it with `--purge`. It takes no path from the configuration or the command line: it enters only the product's fixed directories, opens each object without following a reparse point and checks it through that handle, deletes through that handle only the product's own names, each a regular file with one link owned by SYSTEM or Administrators, holds each directory open while it works in it, sharing no deletion, removes the product's five directories once empty, each through a handle it checks again, and leaves and names anything else, a junction, a symbolic link, a mount point, a file with another link or another owner, another name or another directory. So a link an ordinary user planted before a migration's restriction redirects no deletion out of `%ProgramData%\CyberGuard`, as for the migration (the Amendment 2026-11-05 (SPEC-024) above).
- **§1 Agent, Information Disclosure**, add to the entry on the token between staging and enrollment: the purge removes `agent.toml.setup`, `agent.toml` and `agent.toml`'s temporary file first, so it is the product's route that removes a token a default uninstallation leaves; backups and shadow copies may still keep it.
- **§1 Agent, Denial of Service**, add to the entry on the data directory: the ordinary user's levers named by the Amendments 2026-11-05, 2026-11-07 and 2026-11-11 above can make a purge leave names (SPEC-024's 47) or refuse it (27, 28 or 46), with the product left installed, the service started again after 46 if it was running and otherwise left as the purge or the stop left it; and since every uninstallation, a default one included, now runs the purge step and stops if it fails, a step that cannot run, its cached payload missing included, blocks an uninstallation until it can, which an administrator's own action or a damaged package cache causes; the operator reads the code, and for the service's own 15 of a name left its Application log entry names what was left, but not for an abnormal end, which a purge run again names. A purge that stops part-way never leaves a configuration without its identity, since it removes the staged `agent.toml.setup` and then `agent.toml` first and goes no further while either is there: from the removal of `agent.toml` on, the next start of the service, without arguments or with the adoption's, finds no configuration to run or adopt and is a refusal, never an enrollment; before it, a start without arguments runs the agent as before the purge, and a pending host's may enroll as it would have without it.
- **Cross-cutting, Logging and monitoring**: the purge removes the agent's own file log with the rest, by Manuel's choice. Under the setup, its record is the setup's Burn log, which holds the step's request and exit code, and the service's Application log entry, which any interactive user can imitate and which loses its message text once the MSI removes the source: diagnostics, not evidence (accepted below). For the purge, this section's "all destructive operations are logged" reads as these local records: the server receives none.
- **R17**, add: the purge refuses a `%ProgramData%\CyberGuard` or data root that fails the service's own check, with nothing removed (SPEC-024's 27 or 28 and the service's 13), so a tree an ordinary user created first is never removed as the product's. A purge that exits 0 with the product still installed, its MSI uninstallation having failed or an administrator having run it alone, leaves `%ProgramData%\CyberGuard` absent, which an ordinary user can then create first; the next setup or purge refuses it (27 or 28), as this risk's denial of service. This entry's "Once installed, the protected directory leaves an ordinary user nothing to create" is read with this limit.
- **R1 and R5**, add, restating neither: the purge recalls no copy, outside the product's directories or read before, and revokes nothing; the server's agent and its events stay until an operator removes them there, which SPEC-024 does not provide, and a purged host needs a new token.
- **Threats explicitly accepted in MVP**, add:
  - **A purge leaves no local evidence but Burn's log and the Application log.** An administrator who purges removes the agent's local logs, which hold its identity and the migration's results; the remaining record is diagnostics an interactive user can imitate. Elevated administration is not a threat boundary (SPEC-024 §Data contracts §2), and the server keeps the events it received for its retention period. Manuel's ratification of this amendment, with SPEC-024's Amendment 2026-11-15, is its acceptance.

**Effect on other sections.** None is restated; the two sentences named in *Status* are read with the limits above. R1, R5 and R17's destinations are unchanged.

## Amendment 2026-11-17 (SPEC-024): the token's copies in the setup's checks

**Status.** Proposed by Claude Code on 2026-11-17 with SPEC-024's Amendment 2026-11-17, point 1, which Manuel chose on 2026-11-17 (debt #160), and ratified by Manuel on 2026-11-17, in chat, with it: "doy el ok a la enmeinda y a claude.md". It corrects one entry of the Amendment 2026-11-13 (SPEC-024) above and adds to the accepted threats. The threat model remains `Accepted`.

**Context.** SPEC-024's Amendment 2026-11-17, point 1, reads the setup's code: `cg-setup` zeroes the copies of the enrollment token it reads and the configuration it stages, but the serialization of that configuration and its check, the one the service applies at adoption, which parses it, leave copies of the token in its process that are freed without being zeroed, on the bootstrap file's route as on the wizard's; so do the parser's buffers for a token written with an escape in the bootstrap file, and a bootstrap file refused as invalid: the parser's error keeps the text of a file that is not valid TOML, and a token under a key the file does not admit is not zeroed.

**Amendment.**

- **§1 Agent, Information Disclosure**, correct the Amendment 2026-11-13 (SPEC-024) above's entry *the token in the setup's dialog*, where it says "`cg-setup` zeroes its own copy after use" and gives the memory Windows' control keeps for the field as the reason the token may stay in `cg-setup`'s process: `cg-setup` zeroes the copies it reads, from the dialog or the bootstrap file, and the configuration it stages, but other steps leave copies of the token in its process that it frees without zeroing them, among them the serialization and the check of that configuration, the parse of a token written with an escape in the bootstrap file, and a bootstrap file refused as invalid. They are why the token may stay in `cg-setup`'s elevated process until it exits, on either route, with the memory of the control on the wizard's, readable by SYSTEM and elevated administrators, as the staged file is; a dump of that process would hold it, as that entry says.
- **Threats explicitly accepted in MVP**, add:
  - **The token in `cg-setup`'s memory on the bootstrap file's route.** On the bootstrap file's route too, the token may stay in the memory of `cg-setup`'s elevated process until it exits, in the copies the corrected entry above names; SYSTEM and elevated administrators can read it there, as can whoever reads a dump of that process, as on the wizard's route (the Amendment 2026-11-13 (SPEC-024) above). The runbook (C10) is to disclose it. Manuel's ratification of this amendment, with SPEC-024's Amendment 2026-11-17, is its acceptance.

**Effect on other sections.** None is restated but the entry corrected above. The Amendment 2026-11-13 (SPEC-024)'s accepted threat on the setup's dialog stands as written.

## Amendment 2026-11-20 (SPEC-024): R1 closed by scope, R17 corrected, and an enrolled endpoint's image

**Status.** Proposed by Claude Code on 2026-11-20 with SPEC-024's Amendment 2026-11-20, and
ratified by Manuel on 2026-11-20, in chat, with it, at `5198ce6`: "ok"; on Manuel's
choices of that day: the console installation is a development layout outside the product, R1 and
debt #87 closed by scope, and the custody verb reduced to the setup's hosts and built after F3 and
F4. It closes R1, updating in place five lines of the Amendment 2026-10-15 that keeps itself
current (`:278`); reads the entries of the Amendments 2026-11-05 and 2026-11-07 (SPEC-024) and the
migration's lever in the Amendment 2026-11-11 (SPEC-024) on an endpoint, with a clause each of the
Amendments 2026-11-09 and 2026-11-15 (SPEC-024), and "R1's actor" in the Amendments 2026-11-12
and 2026-11-13 (SPEC-024); corrects an entry of the
Amendment 2026-11-03 (SPEC-024), one of the Amendment 2026-11-05 (SPEC-024) and one of the
Amendment 2026-11-15 (SPEC-024); adds to §1, to R17 and to the accepted threats, and adds R18. It
supersedes the Amendment 2026-11-18 (SPEC-024), which Manuel approved on 2026-11-19 on the branch
`docs/spec-024-amendment-2026-11-18` (`1f06f31`), to land with the migration's runbook, and which
never landed: two of its entries, the token in an edited configuration and the Application log's
entries, are carried below as he approved them; its entries on the custody verb come back with
SPEC-024's amendment that restates the verb. Its statements of the refusals that SPEC-024's Amendment
2026-11-20, point 2, adds are what that point's code brings: until it lands, a non-empty migration
variable still starts the migration's route on a console layout or a migration in progress, which an elevated administrator can ask for, as can a standard
user who starts a setup that an administrator then elevates (the bundle's variables are the starting
user's), and which the setup's 28 line still offers, and a start of the service without arguments still completes
or reverses an interrupted migration whose directories count, and continues a committed one's
restriction and deletion of the old copies. No release carries the setup while the release-tag freeze holds (`docs/security/release-protection.md`), so no client's endpoint has that route; that code lands before the freeze is lifted (the roadmap's *The remaining order to sale*, step 1). The
threat model remains `Accepted`.

**Context.** SPEC-024's Amendment 2026-11-20 makes the console installation, the agent set up by
hand with the runbook the setup replaced, a development layout: no release writes it, the product
neither adopts nor migrates it, and on an endpoint the setup installed its names, with the staging
and legacy directories', are another account's or an administrator's. Its point 2 has the setup
refuse the migration's variables (28), and the service the migration's argument (code 2) and, at a
start without arguments, a staging or legacy directory that counts (code 5); the setup's, the service's and the purge's
readings of those names stay. R1 named the enrolling user's
processes reading a console installation's key; its destination, the agent-installation SPEC, is met
for every installation the product makes, and the migration of a console installation into SYSTEM's
custody, which the Amendment 2026-11-05 (SPEC-024) kept R1 open for, has no subject.

**Amendment.**

- **R1, closed by scope.** The service holds the key in SYSTEM's custody on every installation the
  product makes: `identity\` and its files are SYSTEM's alone, with a protected DACL, written so from
  their creation (SPEC-024 install_ac_004 and install_ac_005, `9053513`), the setup's chain (`3adfcd2`)
  stages the configuration and the anchor and the adoption (`8994b50`) makes them SYSTEM's (the Amendment 2026-11-09
  (SPEC-024)'s *Effect*), and the MSI (`b96918c`) installs the service with its security, their tests
  passing in `rust-ci` and `package-ci`. A console
  installation is a development layout outside the product (SPEC-024 Amendment 2026-11-20): the setup
  refuses it (28), the service's start never migrates it and names it in each refusal it makes, and
  no route migrates it. The agent run by hand still writes
  its key as the console did, its file's ACL granting the account that runs it and SYSTEM; that is the
  development surface of SPEC-002's Amendment 2026-10-27, which no runbook runs on an endpoint. R1
  reopens if install_ac_016's run of the setup on an endpoint finds the identity, the configuration or
  the anchor outside SYSTEM's custody. As SPEC-024's Amendment 2026-11-20, point 7, reads it, this
  amendment closes R1 and #87 by taking the migration out of them, the code above having done the
  rest. Copies of the key outside the product's directories are
  outside its custody, which against an ordinary local user is the file system's access boundary, not
  DPAPI (SPEC-024 §Operational §2): a sealed copy of the key's files that a backup, a shadow copy or
  an antivirus quarantine keeps on that machine, which any account that runs on that machine can unseal once it can read it, and
  the key in clear in the page file, the hibernation file or a dump of the agent's process (the
  Amendment 2026-11-03 (SPEC-024)); they are accepted below, and a copy of the whole disk is R18. In the Amendment 2026-10-15, five lines are updated in place:
  - the *Key custody* line (`:292`) reads: "Key custody: the service holds the private key in
    SYSTEM's custody, protected with DPAPI at machine scope, `identity\` and its files SYSTEM's alone
    with a protected DACL, written so from their creation (SPEC-024 install_ac_004, install_ac_005).
    The agent run by hand, a development surface that no runbook runs on an endpoint, writes it as
    before: its file's ACL grants the account that runs it and SYSTEM, any process of that account
    can read and decrypt it, and the files are written before their ACL is tightened, and keep the
    inherited one if tightening fails (R1, closed by scope).";
  - the accepted threats' line (`:312`) reads, from "the enrolling user's own processes": "the enrolling user's own processes sufficed (R1); R1 is closed by scope: the product's installations hold the key in SYSTEM's custody, the console installation being a development layout outside the product, and what remains, the unelevated processes of an administrator or of an account with an administrative privilege, and copies of the key outside the product's custody on that machine, is accepted (the Amendment 2026-11-20 (SPEC-024)).";
  - the *Elevation of Privilege* line on the installer (`:294`) reads, for "The agent runs as an
    elevated administrator started by hand, or as a Windows service": "The agent runs as a Windows
    service", and adds at its end "Run by hand as an elevated administrator, the agent is a
    development surface, outside support on an endpoint (SPEC-024 Amendment 2026-11-20).";
  - the *New risks* line (`:314`) reads, for "None is accepted.": "None is accepted; R1's closing leaves residuals among the accepted threats (the Amendment 2026-11-20 (SPEC-024)).";
  - R1's line (`:316`) reads: "**R1 — The agent's private key was readable by the enrolling user's unelevated processes: closed**
    with debt #87, by the service's custody of every installation the product makes, for every account's unelevated processes but those of an administrator or of an account with an administrative privilege, which reach it as they reach SYSTEM (accepted), the console installation being a development layout outside the product (the
    Amendment 2026-11-20 (SPEC-024)); it reopens if install_ac_016's run of the setup on an endpoint
    finds the identity, the configuration or the anchor outside SYSTEM's custody."
- **The migration's entries, on an endpoint.** The entries the Amendments 2026-11-05 and 2026-11-07
  (SPEC-024) added for the migration, and the Amendment 2026-11-11 (SPEC-024)'s lever "on a host that
  was migrated", stand as the record of the migration's contract and describe code the product keeps
  dormant; on an endpoint they have no subject, since no route migrates a console installation and no
  release writes a staging or legacy directory. A staging or legacy directory, or a console
  installation's names, on an endpoint are what another account or an administrator made. Before any
  change, the setup refuses a migration in progress and a console layout by name (28) and a legacy
  directory beside a data root with no `identity\` (27), and the purge a migration in progress or a
  console layout (28 or 14). A legacy directory beside `identity\` the setup takes for an enrolled
  host's: the service it starts after the MSI refuses that directory when it counts (code 5, the
  setup's 42), and ignores it otherwise. A staging or legacy directory counts only when SYSTEM owns it
  under `agent.toml`'s policy, which on an endpoint only an administrator, SYSTEM or an object of
  SYSTEM's that another account moved into `%ProgramData%\CyberGuard` makes (SPEC-024 Amendment
  2026-11-19 (second), §2); the purge's legacy step still removes, by the purge's rules, the
  product's names from such a directory. The
  Amendment 2026-11-05 (SPEC-024)'s addition to R1 lists exposures of a console installation's key;
  those of machine-scope DPAPI, backups, shadow copies, dumps, the page file and antivirus quarantine,
  and a clone of the disk, hold for any installation, as the closing of R1 above and R18 restate for the setup's. Its
  "the remedy for a suspected compromise is a new enrollment and the removal of the old agent on the
  server, not the migration" reads: the remedy is the purge, then a new installation with a new
  token; the server has
  no command that removes the old agent, whose certificate stays valid there until it expires or an
  operator deletes its row (R5; the Amendment 2026-11-15 (SPEC-024)'s addition to R1 and R5). The
  Amendment 2026-11-09 (SPEC-024)'s "on any route but a migration's" reads "on any route", and the
  Amendment 2026-11-15 (SPEC-024)'s "a link an ordinary user planted before a migration's
  restriction" reads "a link an ordinary user planted".
- **R17, the Amendment 2026-11-03 (SPEC-024)'s entry corrected** (debt #164). Its "Until the package
  exists, the installation runbook's remediation for code 13 applies (`docs/operations/install.md`):
  an administrator removes that directory, after keeping what it holds, and starts the service again"
  reads: the package exists, and the setup refuses a pre-existing `%ProgramData%\CyberGuard` that
  fails the service's own check, before it changes the host (the Amendment 2026-11-09 (SPEC-024)
  above); the installation runbook gives no repair of it, warns that a recursive removal can follow a
  junction planted in it and, from SPEC-024 Amendment 2026-11-20, point 2's change, says not to
  remove it, or what it holds, by hand; its repair is SPEC-024's
  custody verb, restated for the setup's hosts before it is built. Its sentence from "A host set up by
  the console runbook" to "not that remediation" cites the console runbook that the installation
  runbook held until C10's first commit (`fdd0ea5^:docs/operations/install.md`), and has no subject on
  an endpoint. Its destination, SPEC-024's package, is met; the denial of service stays, with debt
  #166, the custody verb, as its destination.
- **R17**, add: a `%ProgramData%\CyberGuard` an ordinary user created first that holds the names of a
  migration in progress or of a console installation is the setup's 28, not its 27, since the setup
  reads those names before the directories' security (SPEC-024 Amendment 2026-11-09, item 3); the
  same denial of service, the host unchanged. SPEC-024's Amendment 2026-11-20, point 2, has the setup
  refuse the migration's variables, so that such names never start the migration's code.
- **§1 Agent, Information Disclosure**, add to the entry on the token between staging and
  enrollment: *the token in an edited configuration.* On an endpoint whose agent never enrolled, or
  whose removal of the token after its enrollment failed, the configuration runbook's change of a key
  in `agent.toml` (`docs/operations/configuration.md`) puts the token in a copy of `agent.toml` in
  the inputs' directory, readable by SYSTEM and Administrators as the bootstrap file there is, until
  the operator deletes it; in the memory of the elevated PowerShell that wrote it, until it exits; and
  in any copy the editor keeps, which the runbook avoids with an editor that keeps none. Deleting the
  copy does not erase it from a backup, a shadow copy or the volume's free space. The token is
  single-use and valid 15 minutes from its issue; one left in `agent.toml` after an enrollment has
  been used.
- **Cross-cutting, Logging and monitoring**, correct the Amendment 2026-11-15 (SPEC-024)'s entry,
  where it gives the purge's record as "the service's Application log entry, which any interactive
  user can imitate and which loses its message text once the MSI removes the source" (debt #168):
  once the MSI removes the source, Windows keeps the entries and their strings without their message
  text, as SPEC-024's Amendment 2026-11-15, point 7, says; each entry's one string is the service's
  line, which its message text only repeated, so the line stays readable, and a command that names
  the source no longer finds them. They remain diagnostics, not evidence.
- **New risk.**
  - **R18 — An enrolled endpoint's disk, imaged or cloned, carries its identity.** Machine-scope DPAPI
    seals the key with the machine's own keys, which a copy of the system volume carries: each copy
    of an enrolled endpoint's disk, an image a deployment tool or a virtual desktop's template takes
    after the setup ran included, unseals the same key and presents the same agent, which the server
    cannot tell from the original; so does any offline read of an unencrypted system volume, a lost or
    stolen computer's or a virtual machine's backup. Debt #170. Destination: the installation runbook states that an
    endpoint is imaged before the setup runs on it, never after, and that a copy of an enrolled
    endpoint is purged and installed anew with a new token, its old certificate staying valid until
    it expires or its row is deleted (R5); that the system volume's encryption, such as BitLocker, is
    the deployment's control against an offline read; and F4's renewal SPEC states whether the server
    detects one identity on several hosts.
- **Threats explicitly accepted in MVP**, add:
  - **Copies of the key outside the product's custody.** A backup of the key's files, a shadow copy
    or an antivirus quarantine can keep the machine-sealed key on that machine, which any account that
    runs on it can unseal once it can read the copy, a copy of the whole system volume being R18; the page file, the hibernation file and a dump of the agent's process
    can keep the key in clear, usable on any machine; the purge recalls none (the
    Amendment 2026-11-15 (SPEC-024)), and the runbook discloses them (R1 and R5). The host's backup and dump policies are the deployment's; the endpoint runbook records its dump,
    page-file and hibernation settings (the Amendment 2026-11-03 (SPEC-024)).
  - **The unelevated processes of an administrator, or of an account with an administrative
    privilege.** R1's closing removes an ordinary account's read
    of the key, and a filtered administrator token has no access to SYSTEM's custody (SPEC-024
    §Data contracts §2, install_ac_004); but the unelevated processes of an administrator, the
    account that runs the setup on its own desktop among them, can obtain an elevated token through a
    bypass of User Account Control, which Windows does not service as a security boundary, and through
    it reach SYSTEM's custody, as any elevated administrator can (SPEC-024 §Data contracts §2:
    elevated administrative maintenance is not a threat boundary). So can an account that holds a
    privilege Windows treats as administrative, once it uses it: the backup and restore privileges,
    which Backup Operators hold elevated and which read `identity\` past its DACL and so a key any account on the machine can then
    unseal, or impersonation, which service accounts hold and from which published techniques reach
    SYSTEM. Such accounts are the host's administration, which the endpoint's owner grants.
    "R1's actor" in the Amendments 2026-11-12 and 2026-11-13 (SPEC-024) names the other processes of
    the desktop where the setup starts, whatever R1's state.
  - **An object moved in by another account.** An account that can rename a file or a directory
    SYSTEM or Administrators owns, elsewhere on the volume, into `%ProgramData%\CyberGuard` or as its
    data root, or link such a file there, or an administrator who makes one there, makes the setup, the service or the purge read it as the
    product's: a staging or legacy directory SYSTEM owns under `agent.toml`'s policy counts, which the
    service refuses at a start without arguments (code 5) and from which the purge removes the
    product's names, and SPEC-024's Amendment 2026-11-19 (second), §2, gives the custody verb's
    readings of such objects. That account could already move it. Manuel approved this residual for the verb: for a
    directory on 2026-11-19, in the superseded Amendment 2026-11-18 (SPEC-024), and for a file, a
    directory or a hard link, moved in or made by an administrator, on 2026-11-20, with SPEC-024's
    Amendment 2026-11-19 (second), §2; this amendment extends it to the setup, the service and the
    purge.
  - Manuel's ratification of this amendment, with SPEC-024's Amendment 2026-11-20, is their
    acceptance.

**Effect on other sections.** None is restated but the five lines updated in place and the entries
corrected or read above. R1 is closed and its destination met; R17 stays open, its destination
debt #166; R18 is open. The Amendment 2026-11-05 (SPEC-024)'s "R1 stays open until the migration and
the package that writes the configuration and the anchor owned by SYSTEM are implemented (debt #87)"
stands as the record of its condition, which the package met and SPEC-024's Amendment 2026-11-20
took the migration out of. The custody verb's entries, which the superseded Amendment 2026-11-18
(SPEC-024) held, come with SPEC-024's amendment that restates the verb, for Manuel's approval.

## Amendment 2026-11-20 (SPEC-025): the token at rest, renewal, revocation, a copied identity and the CA

**Status.** Proposed by Claude Code on 2026-11-20 with SPEC-025 and ADR-0004's Amendment 2026-11-20, on Manuel's choices of that day ("acepto cambios y sigo tus recomendaciones", and, for the certificate a renewal records, "Registrar al firmar"); ratified by Manuel on 2026-11-22 with ADR-0004's Amendment 2026-11-20, the ten-year CA among the accepted threats apart ("2 si") and the rest ("Sí, ratifico"). It updates two lines of the Amendment 2026-10-15, which keeps itself current (`:278`), in place by the commit that lands the code each describes, the token's with SPEC-025's server half and the certificates' with its agent half, the lines standing as they are until then; closes R4 and R5; narrows R18; reads three sentences of the Amendments 2026-11-09 and 2026-11-20 (SPEC-024); and adds to §8 and to the accepted threats. What it states as built is what SPEC-025's server half brings, and, for renewal on the endpoint, its agent half: until each lands, R4, R5 and R18 stand as written, and no release carries the agent while the release-tag freeze holds. The threat model remains `Accepted`.

**Amendment.**

- **Amendment 2026-10-15, two lines to update in place**, each by the commit that lands its code.
  - §1 Agent, the token (`:293`): "is stored as typed (R4)" reads "is stored as its SHA-256 alone; the server checks its scope, its org, its expiry and its uses, under its row's lock, before the CA signs anything, and limits failed enrollments per source address (SPEC-025 §Operational §1, §5)". The tokens an admin issues for several uses join that line with the commit that lands SPEC-026's route, by SPEC-026's amendment.
  - Cross-cutting (`:311`): "The agents' certificates last 90 days with no renewal" reads "The agents' certificates last 90 days, and the agent renews its own from 45 days before their end, proving the current key and the new one (SPEC-025)"; "the CA's lasts 10 years (R5)" reads "the CA's lasts 10 years, with no scheduled rotation, and no agent's certificate outlives it (accepted below)".
- **R4 — closed** with debt #89 by SPEC-025's server half: the token at rest is a hash, it is checked before the CA signs, and failed enrollments are limited per source address.
- **R5 — closed** with debt #88 by SPEC-025: an agent renews before its certificate ends; a revocation is a write-once time on the agent's row, checked on every request of the agent, which neither running service can undo (ADR-0004 Amendment 2026-11-20, item 5); and an agent's older certificate is refused once it uses a newer one. What remains: a revoked agent keeps sending requests, which the server refuses and logs, until its certificate ends; a restore of the database from a backup taken before a revocation undoes it, and the operator revokes the agent again, and one taken before a renewal refuses that agent until it is enrolled anew, as the restore runbook's change that comes with SPEC-025 states; and the route that revokes is SPEC-026's, so until F3 lands only the database's owner role revokes.
- **R18, narrowed.** SPEC-025's server flags an agent whose requests present a certificate other than the agent's and its pending one, or whose heartbeats come from two processes in turn, and writes no alert and revokes nothing (SPEC-025 §Operational §6). The copy is detected, not prevented: until the operator acts, both copies are accepted, and a copy that renews first leaves the original refused as superseded. The runbook's remedy changes with SPEC-025's runbooks: the operator revokes the agent, which refuses every endpoint that holds its identity, the original included, rather than leaving its certificate valid until it expires or its row is deleted, and purges and installs anew with a new token each of those endpoints.
- **The token's single use**: the Amendment 2026-11-09 (SPEC-024)'s "It is single-use" (`:400`) and the Amendment 2026-11-20 (SPEC-024)'s "The token is single-use and valid 15 minutes from its issue; one left in `agent.toml` after an enrollment has been used" (`:632-634`) read, once SPEC-026's route issues a token for several uses: a token the host's command issues is single-use and lives 15 minutes; one an admin issues for several uses stays valid in each copy after an enrollment until it expires, is used up or is withdrawn (accepted below).
- **The Amendment 2026-11-20 (SPEC-024)**, its "the server has no command that removes the old agent, whose certificate stays valid there until it expires or an operator deletes its row" reads: until SPEC-026's route lands; then an admin revokes it.
- **§8 Storage layer, assets at risk**, add: the host name, platform and version each agent sends, kept on its row in Postgres without a period, as the agents are. A host name can carry a person's name; the data-protection document's change that comes with SPEC-025 names it (`docs/operations/data-protection.md` says today that ingest does not store it).
- **Threats explicitly accepted in MVP**, add:
  - **One CA, a root for ten years, with no scheduled rotation**, in ingest's process (R6). Its compromise lets the holder issue a certificate for any agent, which passes the TLS handshake but, with the CA's key alone, is never made an enrolled agent's (ADR-0004 Amendment 2026-11-20, item 4). A compromise through ingest's process (R6) also holds ingest's database role, which writes the agents' keys and certificates (SPEC-025 §Data contracts), and so can take over any agent; and since the key signs ingest's own server certificate (`services/ingest/src/ca.ts:21`), its holder, on a path between the server and the agents, can pose as the server to every agent whose trust anchor is ingest's CA, reading their telemetry and the enrollment tokens sent to it, and answering an agent's renewal with a certificate it signs, which the agent keeps and the server then refuses as superseded, flagging a copy, so that the agent is refused until it is enrolled again (SPEC-025 §Operational §10). The runbook's remedy is a new CA, distributed as the agents' trust anchor where that anchor is ingest's CA rather than the CA of an operator-provided server certificate, and every agent enrolled again. It is reopened by debt #99 or in the CA's ninth year (ADR-0004 Amendment 2026-11-20, item 7).
  - **A token for several uses is readable wherever it is distributed**, a share that every user of a domain reads among them, until it expires, is used up or is withdrawn; whoever reads it enrolls agents of their own, which the agents' page lists with the token.
  - Manuel's ratification of this amendment, with ADR-0004's Amendment 2026-11-20, is their acceptance.

**Effect on other sections.** None is restated but the two lines to update in place and the three sentences read above. R6's destination is unchanged.

## Amendment 2026-11-20 (SPEC-026): the dashboard's rights, invitations, the login's prior session and the audit view

**Status.** Proposed by Claude Code on 2026-11-20 with SPEC-026, on Manuel's choices of that day ("acepto cambios y sigo tus recomendaciones") and the Amendments 2026-11-20 of ADR-0022 and ADR-0014; ratified by Manuel on 2026-11-22 ("Sí, ratifico"). It updates seven lines of the Amendment 2026-10-15, which keeps itself current (`:278`), each in place by the commit that lands the code it describes, the lines standing as they are until then; closes R14; restates R3, R7 and R13; reads one sentence of the Amendment 2026-10-14; and adds to §8 and to the accepted threats. What it states as built is what SPEC-026's code brings: until it lands, the lines, R3, R7, R13 and R14 stand as written, and §8 does not yet hold the assets it adds. The threat model remains `Accepted`.

**Amendment.**

- **Amendment 2026-10-15, lines to update in place**, each by the commit that lands its code.
  - §1 Agent, the token (`:293`), after SPEC-025's update, by the commit that lands the api's token route: "single-use with a 15-minute time-to-live (`services/ingest/src/cli/issue-token.ts`)" reads "single-use with a 15-minute time-to-live when the host's command (`services/ingest/src/cli/issue-token.ts`) or an admin issues it for one use", and "An admin may issue a token for up to 1000 uses and 7 days, which they can withdraw (SPEC-026)" is added.
  - §3, the rate limits (`:301`): "Rate limits exist only on the login, the TOTP confirmation and the password change" reads "Rate limits exist only on the login, the TOTP confirmation, an invitation's two routes and the password change".
  - §3, the audit log (`:302`): "`cg_api` has `INSERT` alone on it: database grants enforce append-only access for that runtime role" reads "`cg_api` has `INSERT` and `SELECT` on it, and no `UPDATE` or `DELETE`: database grants enforce append-only access for that runtime role"; "A read writes none, a refused one aside" reads "A read writes none, a refused one aside, but the audit view's and the triage history's, which write `audit.read` before their rows are sent, or answer `503` (SPEC-026)"; and "The login, the TOTP confirmation and the password change write one for a failure" reads "The login, the TOTP confirmation, an invitation's completion and the password change write one for a failure".
  - §3, the users' list (`:303`): "`GET /v1/users` has no pagination." reads "An incident's events, its playbook records and its alerts are answered whole, with no page (SPEC-026 *Out of scope*); `GET /v1/users` is paginated (SPEC-026)."
  - §3, the session (`:304`): "The login deletes no session the caller already held (debt #102)." reads "A successful login deletes the session its cookie names (SPEC-026)."
  - §9 Dashboard (`:310`): "The login and the logout are route handlers on the dashboard's origin (SPEC-009's second Amendment 2026-10-15)" reads "The login, the logout and every mutation are route handlers on the dashboard's origin (SPEC-009's second Amendment 2026-10-15, SPEC-026 §Operational §9)"; "The dashboard enrolls no TOTP and manages no user (debt #83)." reads "The dashboard enrolls a user's TOTP factor at the invitation's completion and manages users (SPEC-026)."; "Its server pages forward the session cookie alone to the api" reads "Its server pages forward the session cookie alone to the api, and `X-Forwarded-For` for the reads that record an address"; "which a login's password and TOTP code now cross too (R13)" reads "which the secrets R13 names cross too"; and "Admins set users' passwords and receive their TOTP secret (R14)." is removed.
  - §8 Storage layer (`:309`): "no signed mirror of `audit_log`, and no retention in Postgres" reads "no signed mirror of `audit_log` or of the triage history, and no retention in Postgres"; and "The application encrypts three secrets with pgcrypto" reads "The application encrypts four secrets with pgcrypto, an invitation's pending TOTP secret among them".
- **R3 — closed**, restated: "the api writes `audit_log` and `forensic_key` and changes neither" reads "the api writes `audit_log` and `forensic_key` and changes neither; by column grants it issues and withdraws enrollment tokens, revokes agents, and changes the status and assignee of incidents and the status of alerts (ADR-0022 Amendment 2026-11-20)".
- **R7**, restated: "In the bundle the api's credentials write no event and no alert, and to `audit_log` they only append" reads "In the bundle the api's credentials write no event, and of an alert its status and the time of its change alone; they append to `audit_log` and read it, and change none of its rows". Neither an alert's status nor an incident's is among the evidence an export signs, which is the events its alerts name; by issuing enrollment tokens, though, the api can enroll agents of its own whose events a later export signs (ADR-0022 Amendment 2026-11-20).
- **R13**, restated: "The session token, and a login's password and TOTP code" reads "The session token, a login's password and TOTP code, a password change's passwords and TOTP code, an invitation, its completion's password and TOTP code, a TOTP provisioning URI and an enrollment token".
- **R14 — closed** by SPEC-026's code: an admin creates a user with an invitation the user completes, choosing the password and enrolling the factor, whose secret no route answers to the admin's session and which is generated anew at each request of the invitation's holder, each recorded; the reset of ADR-0014's Amendment 2026-11-20 is an invitation too. What remains: whoever holds an invitation before its user completes it, the admin who issued it among them, can take the account (ADR-0014 Amendment 2026-11-20, *What it leaves*), which the `invitation.totp` rows and the user's lost access reveal.
- **The Amendment 2026-10-14**, its "A writer to Postgres can also suppress a trigger, by placing an incident with the same grouping key first" (`:260`) reads, once SPEC-026's detection change lands: by placing an open incident with the same grouping key first; a closed one no longer takes the alerts of its key (SPEC-026 §Operational §7). Of the runtime roles, ingest's alone inserts incidents.
- **§8 Storage layer, assets at risk**, add: the invitations, kept as their SHA-256, with the TOTP secret last shown for an invitation not completed or withdrawn, encrypted as the users' are (R10), kept after its expiry until its withdrawal or the user's next invitation or reset; the triage history, written by ingest's owner role through a trigger, read by the api, with the ids of the users assigned and the time of each change, without a period.
- **Threats explicitly accepted in MVP**, add:
  - **What a compromised api can do through its new rights**: enroll agents of its own within the tokens' caps, revoke every agent, withdraw every token, close incidents and alerts or reassign incidents, and read the operators' activity and source addresses and the host name each agent sends (ADR-0022 Amendment 2026-11-20); and, through SPEC-026's detection change, close an incident so that the next alert of its key opens a new one, which notifies and runs its playbooks, or reopen one so that the alerts of its key join it and notify no one. Each revocation is undone by the server host's administrator, and each change of triage is kept in the owner's history.
  - **Admins read the operators' activity and source addresses in the audit view, analysts see the emails of admins and analysts in the assignee's list, and every role, viewers included, sees an incident's assignee's email, which the forensic report carries**: processing of data about the client's employees, which the buyer's data-protection position states (roadmap step 9).
  - Manuel's ratification of this amendment, with ADR-0022's Amendment 2026-11-20, is their acceptance.

**Effect on other sections.** None is restated but the lines to update in place, R3, R7, R13 and R14, and the sentence read above.

## Amendment 2026-11-22 (SPEC-025, SPEC-026): R5 between SPEC-025's halves

**Status.** Proposed by Claude Code on 2026-11-22; ratified by Manuel on 2026-11-30, the threat model being on his list (CLAUDE.md, *Decision authority*): "ok a la enmienda r5", for its text at `57d7d75`, then "Sí, con eb2fd4d", for its statements on who can write a revocation restated with migration `0011`. It updates three lines of the Amendment 2026-10-15, which keeps itself current (`:278`), in place: the token's (`:293`) and R4 (`:319`), by the text the Amendment 2026-11-20 (SPEC-025) gives them, and R5 (`:320`), by a text of its own. It closes nothing that amendment does not close, and reads R18. The threat model remains `Accepted`.

**What surfaced it.** The Amendment 2026-11-20 (SPEC-025) updates the token's line "by the commit that lands the code", and closes R4 and R5 with what SPEC-025's server half and, for renewal on the endpoint, its agent half bring: "until each lands, R4, R5 and R18 stand as written". The server half landed in Session 91 (`9c67d8a`, `1cfdad0`, `62b561e`, `11c3832`; `docs/handoff-session-91.md`), and none of those commits updated `:293`, `:319` or `:320`. Its agent half has not landed, and neither has SPEC-026's route that revokes (roadmap F3). So R4's closing applies, and R5's does not. `:320` said there was no revocation, and that a stolen certificate was cut off by deleting its agent's row, which the token's reference blocked; the server now enforces a revocation, and migration `0010` dropped that reference (`services/ingest/src/db/migrations/0010_agent_certificates.ts:77`). Session 92 recorded the drift for Manuel (`docs/handoff-session-92.md`, *Waiting on Manuel*). Migration `0011` (`13c69e6`, Session 95), which landed after this amendment was proposed, grants the api's runtime role `UPDATE (revoked_at, revocation_reason)` on `agents` for SPEC-026's route (`services/ingest/src/db/migrations/0011_dashboard_rights.ts:124`); the amendment's statements on who can write a revocation were restated with it in Session 96.

**Amendment.**

- **Amendment 2026-10-15, three lines updated in place** by the commit that lands this amendment.
  - §1 Agent, the token (`:293`): "is stored as typed (R4)" reads "is stored as its SHA-256 alone; the server checks its scope, its org, its expiry and its uses, under its row's lock, before the CA signs anything, and limits failed enrollments per source address (SPEC-025 §Operational §1, §5)", the text the Amendment 2026-11-20 (SPEC-025) gives it. Its tokens for several uses still join that line with SPEC-026's route.
  - R4 (`:319`) reads closed with debt #89 by SPEC-025's server half, as the Amendment 2026-11-20 (SPEC-025) closes it; debt #89 closed in Session 91 (`docs/debts.md`).
  - R5 (`:320`): its title, "Certificates last 90 days, with no renewal and no revocation list.", its sentence "An agent stops being accepted 90 days after its enrollment, and a stolen certificate with its key is cut off only by deleting its agent's row, which the enrollment token's reference to it blocks until the token row is cleared.", and its destination, "the agents' renewal before roadmap §F's installation is called done", read as `:320` now gives them: certificates last 90 days, with no renewal on the endpoint; the server refuses a revoked agent on every request, a revocation is write-once and, in the bundle, neither running service writes it, the api's runtime role holding the column grant of migration `0011` that no route of this release uses, and a certificate other than the agent's and its pending one is refused and flags a copy; no command or route of this release revokes, and no runbook gives a step in the database (Manuel's choice of 2026-11-22); so a stolen certificate with its key stays accepted, and can be renewed, until it ends. Its destination is SPEC-026's agents route and SPEC-025's agent half. Its sentences on the ingest server's own certificate are unchanged.
- **R5 stays open.** The Amendment 2026-11-20 (SPEC-025)'s closing of R5, and what it leaves, apply once SPEC-026's route revokes and SPEC-025's agent half renews; the commit that lands the second of them updates `:320` to that closing. Its "until F3 lands only the database's owner role revokes" holds as `:320` now states it: no code of this release writes one; that role can, and, since migration `0011`, so can the api's runtime role, whose grant no route uses; and no runbook has either do so.
- **R18**, read: the server's copy signals, which the Amendment 2026-11-20 (SPEC-025) narrows it with, are built (`services/ingest/src/agent-request.ts:93-113`, `:224-225`), and its remedy, the revocation, waits for SPEC-026's route. Until then the runbook's remedy is to purge and enroll anew each endpoint known to hold the identity, the old agent staying accepted for any copy not purged (`docs/operations/agent-identity.md`, *A copied identity*). R18's entry is not changed.

**Effect on other sections.** None is restated but the three lines updated in place. The certificates' line of the Amendment 2026-10-15 (`:311`) waits for SPEC-025's agent half, as the Amendment 2026-11-20 (SPEC-025) says, and is unchanged; R6's and R18's destinations are unchanged.

## Amendment 2026-11-30 (SPEC-026): R5 and R18 once an admin revokes

**Status.** Proposed by Claude Code on 2026-11-30; ratified by Manuel on 2026-11-30, the threat model being on his list (CLAUDE.md, *Decision authority*): "enmienda ratificada", for its text at `5093801`. It updates R5 (`:320`) of the Amendment 2026-10-15, which keeps itself current (`:278`), in place in two steps: by the commit that lands the api's revocation route, and by the commit that lands the dashboard's agents page that reaches it, the line standing as it is until each. It reads R18. It closes nothing. The threat model remains `Accepted`.

**What surfaced it.** The Amendment 2026-11-22 (SPEC-025, SPEC-026) gives R5 (`:320`) its text while neither SPEC-026's route that revokes nor SPEC-025's agent half that renews has landed, and applies the Amendment 2026-11-20 (SPEC-025)'s closing of R5 once both have, by the commit that lands the second. It gives no text for the states between them, which come first: SPEC-026's revocation is to land before SPEC-025's agent half, which waits for its SPEC-024 amendment (`docs/handoff-session-97.md`, *How Session 98 resumes*). It lands in two steps, each in its own pull request. The api's route `POST /v1/agents/:id/revoke` comes first, an admin's, which writes the revocation and its `agent.revoke` row in one transaction (SPEC-026 §Data contracts §3 and §4, §Operational §5). Then the dashboard's agents page, which calls it by a handler of its own (§Operational §9, phase 3). The api is reachable from no network outside the host (ADR-0022 §2), so no runbook step reaches the route before that page. The runbook's sentences on the revocation (`docs/operations/agent-identity.md`, *Revoking an agent*, *Undoing a revocation* and *A copied identity*) change with the same two commits, in their pull requests; their text is SPEC-026's, by its Amendment 2026-11-22 for the second step and by an amendment of SPEC-026 that lands before the route for the first step and for *Undoing a revocation*, not this document's. With the route, three statements of `:320` turn false: "the api's has by a column grant that no route of this release uses", "No command or route of this release revokes an agent", and "only ingest's owner role, or a process holding the api's runtime credential, could write one"; with the page, its "a stolen certificate with its key stays accepted, and can be renewed, until the certificate ends". Its destination names the route as pending. R18's destination says that a copied endpoint's "old certificate staying valid until it expires or its row is deleted (R5)" (`:643-652`), which a revocation then also ends.

**Amendment.**

- **R5 (`:320`), first step**, by the commit that lands the api's revocation route:
  - its title, "Certificates last 90 days, with no renewal on the endpoint; a revocation is enforced, and nothing writes one.", reads "Certificates last 90 days, with no renewal on the endpoint; a revocation is enforced, and the api writes one for an admin.";
  - "and the api's has by a column grant that no route of this release uses" reads "and the api's writes by a column grant, for an admin's session";
  - "No command or route of this release revokes an agent, and the runbooks give no step in the database (Manuel's choice of 2026-11-22, recorded by SPEC-026's Amendment 2026-11-22; `docs/operations/agent-identity.md`, *Revoking an agent*): only ingest's owner role, or a process holding the api's runtime credential, could write one, and no runbook directs either. So a stolen certificate with its key stays accepted, and can be renewed, until the certificate ends." reads "The api's route `POST /v1/agents/:id/revoke` revokes an agent for an admin's session, with a reason of 1 to 500 code points, and writes the revocation and its `agent.revoke` audit row, which holds no reason, in one transaction (SPEC-026 §Data contracts §3 and §4, §Operational §5; dashapi_ac_008). The api is reachable from no network outside the host (ADR-0022 §2), and an admin reaches the route through the dashboard's agents page, which lands after it (SPEC-026 §Operational §9, phase 3). The runbooks give no step in the database (Manuel's choice of 2026-11-22). A compromised api can revoke every agent, which the server host's administrator undoes with the owner role, for which no runbook gives a step (accepted, ADR-0022 Amendment 2026-11-20). So, until that page lands, no runbook step revokes an agent, and a stolen certificate with its key stays accepted, and can be renewed, until the certificate ends, unless a request to the api from the host revokes it.";
  - its destination, "SPEC-026's agents route (roadmap F3), which revokes, and SPEC-025's agent half, which renews; once both land, the Amendment 2026-11-20 (SPEC-025)'s closing of R5 applies.", reads "SPEC-026's agents page (roadmap F3), through which an admin revokes, and SPEC-025's agent half, which renews; once both land, the Amendment 2026-11-20 (SPEC-025)'s closing of R5 applies.".
- **R5 (`:320`), second step**, by the commit that lands the dashboard's agents page:
  - its title reads "Certificates last 90 days, with no renewal on the endpoint; an admin revokes an agent.";
  - "and an admin reaches the route through the dashboard's agents page, which lands after it (SPEC-026 §Operational §9, phase 3)" reads "and an admin revokes on the dashboard's agents page, which calls the route (SPEC-026 §Operational §9, phase 3; `docs/operations/agent-identity.md`, *Revoking an agent*)";
  - "So, until that page lands, no runbook step revokes an agent, and a stolen certificate with its key stays accepted, and can be renewed, until the certificate ends, unless a request to the api from the host revokes it." reads "So a stolen certificate with its key stays accepted, and can be renewed, until an admin revokes its agent or the certificate ends.";
  - its destination reads "SPEC-025's agent half, which renews; once it lands, the Amendment 2026-11-20 (SPEC-025)'s closing of R5 applies, and the commit that lands it updates `:320` to that closing, as the Amendment 2026-11-22 (SPEC-025, SPEC-026) says.".
- In both steps, R5's sentences on the server's refusal of a revoked agent, the write-once revocation, ingest's runtime role, the superseded certificate and the ingest server's own certificate are unchanged.
- **R18**, read, from the second step: the old agent of a copied endpoint stays accepted until an admin revokes it or its certificate expires, and the runbook's remedy is the revocation, which refuses every endpoint that holds the identity, the original included, then each endpoint purged and enrolled anew with a new token (`docs/operations/agent-identity.md`, *A copied identity*), as the Amendment 2026-11-20 (SPEC-025) narrows it. Until the first step, the Amendment 2026-11-22 (SPEC-025, SPEC-026)'s read of R18 and its statements on who writes a revocation hold; from the first step to the second, its read's "its remedy, the revocation, waits for SPEC-026's route" reads "its remedy, the revocation, waits for SPEC-026's agents page, which reaches the route", the rest of that read unchanged. R18's entry is not changed.

**Effect on other sections.** None is restated but R5, updated in place in two steps, and R18, read. R3, which states that the api revokes agents by a column grant, and the accepted threat of a compromised api that revokes every agent, are unchanged; so are R6's and R18's destinations.

## Amendment 2026-12-03 (SPEC-024): the custody verb

**Status.** Proposed by Claude Code on 2026-12-03 with SPEC-024's Amendment 2026-12-03, whose
*The threat model's entries* give the text below, and ratified by Manuel on 2026-12-03, in chat, with
it, at `babc3ed`: "Sí, apruebo babc3ed con R17 cerrado con residual". It lands with the installation
runbook's repair, that amendment's J (`docs/operations/install.md`, *Repair with the custody verb, and
no removal by hand*), as its text says. It adds to §1 and to the accepted threats, closes R17 with
its residual accepted, and reads the accepted threat *An object moved in by another account*. The
threat model remains `Accepted`.

**Context.** SPEC-024's Amendment 2026-12-03 restates `cg-setup custody`, the setup's custody verb,
for the setup's hosts: `show`, then `in-place` and `aside`, each a dry run that prints a plan and an
act on that plan, run by an elevated administrator from an inputs' directory the runbook creates
closed. Its code landed by `981e7d7` (its opens' quality of service, debt #171), `3d727f2` (`show`),
`954c11e` (the dry run), `8c00ffc` (`aside`'s act) and `2efc683` (`in-place`'s act), its `package-ci`
tests by `200aba6`, and its release asset, `cg-setup-X.Y.Z-x86_64-pc-windows-msvc.exe`, by
`cb77d3b`. Until this amendment, the Amendment 2026-11-20 (SPEC-024)'s R17 entry held that the
installation runbook gives no repair.

**Amendment.**

- **§1 Agent, Elevation of Privilege**, add to the entry on the installer's code: *the custody verb.*
  An elevated administrator repairs the product's directories on a setup's host with `cg-setup
  custody` (SPEC-024 Amendments 2026-11-19 and 2026-12-03), the setup's own executable, published as
  a release asset of its own and run from the inputs' directory, which the runbook creates closed
  before it copies the executable into it and which the verb checks and holds; it enables no
  privilege, refuses a token with the backup, restore, take-ownership or security privilege
  enabled, holds the instance lock, and acts only with the product service stopped or absent. It
  takes `%ProgramData%` and `%ProgramFiles%` on the drive the kernel's Windows directory names,
  opens `%ProgramData%\CyberGuard` one name at a time from that drive's root, refusing a reparse
  point above it, and opens every object without following a reparse point, below
  `%ProgramData%\CyberGuard` only by one name it listed, relative to a handle it holds on the
  parent, sharing no deletion. It writes no owner of an object it did not create, and no DACL but
  that of `%ProgramData%\CyberGuard` and its data root, through each one's handle, so that no child
  and no hard link's target is rewritten, and no file of the agent's is given a security it did not
  have; moves what is not the agent's, and with `aside` the whole of `%ProgramData%\CyberGuard`, into
  a directory it creates in the inputs' directory, writing nothing of its security; creates `%ProgramData%\CyberGuard` new, with its security given
  at creation, after `aside` moved it, failing when the name exists; deletes only the other names of
  the agent's files and a refused temporary, nothing recursively; and never opens beyond its owner,
  deletes, or moves but with `%ProgramData%\CyberGuard` whole, an `identity\` or `logs\` it takes for
  the service's. The operator types a mode and the 128-bit plan the verb printed, never a name, a
  path or a SID, and every name, path and DACL it prints is escaped to printable ASCII; the dry run
  names each identity the act would move and each data root it would move unlisted. `cg-agent`'s custody module opens paths with an
  identification-level quality of service (debt #171).
- **§1 Agent, Information Disclosure**, add: *what the custody verb keeps.* What `in-place` and
  `aside` move stays in the inputs' directory, unread, with its own owner and DACL: foreign entries,
  a staging or legacy directory with whatever it holds, a refused temporary, a
  `%ProgramData%\CyberGuard` an ordinary user created first with whatever its data root holds, and a
  service's `identity\` that a purge left or that `aside` moved, which may hold the current and the
  next set: up to two machine-sealed keys, which any account on the machine can unseal once it can
  read them. The accounts the moved objects' DACLs admit, and their owners, who can change those
  DACLs, can open them by path or file ID, and the owner of a moved directory can delete or rename
  what it holds. None of it is erased, and the runbook gives no removal of it: a recursive removal
  would follow the links it holds, and a security an administrator's tool writes to it would reach
  a hard link's target. A key kept there renews its certificate for whoever unseals it until its
  agent is revoked: the runbook has an admin revoke the agent whose identity the verb moved before
  the host is set up anew, so that the server refuses that key (R5, SPEC-026). A moved `agent.toml`
  may hold an enrollment token not yet used, readable to the accounts its DACL admits until it
  expires or an admin withdraws it. The verb prints the owners' SIDs on the administrator's console
  and writes them nowhere.
- **R17, the Amendment 2026-11-20 (SPEC-024)'s correction read.** Its "the installation runbook
  gives no repair of it … its repair is SPEC-024's custody verb, restated for the setup's hosts
  before it is built" reads: the installation runbook repairs it with `cg-setup custody`: `aside`
  moves a `%ProgramData%\CyberGuard` an ordinary user created first, or re-created after a purge
  that exited 0, whole into the inputs' directory, with the product service stopped or absent, and
  creates it again closed in the same run; `in-place` closes one an administrator opened and moves
  what another account put in it. **R17 is closed**, its destination, debt #166, met; its residual
  is accepted: an ordinary user can keep the setup or the service from running until an
  administrator runs the verb, and for as long as a process of that user keeps a file open beneath
  `%ProgramData%\CyberGuard`, or puts an object at its name, a moved tree of their own included,
  before `aside` creates it again, each run then adding what it moved to the inputs' directory and
  using the volume's space, with no bound the verb sets. Each fails closed. The runbook's restart and its signing out of the host's other sessions end
  such processes that a sign-in started; one that starts without a sign-in, or at that user's next
  sign-in, is the endpoint administrator's to remove, as with any account that misuses the host.
- **Threats explicitly accepted in MVP**, add:
  - **Handles opened before the repair.** A handle another account opened before the verb closed a
    directory keeps the access it was granted, on that directory or on a file of the agent's it
    leaves in place, and a file transaction opened before can commit after; a name such a holder
    adds to a file after the verb read its names the verb does not see. The verb's hold refuses a
    handle open for deletion, its plan refuses a change between its dry run and its act, the
    service's own check of each file it reads refuses a file that is not its own, and the restart
    and another administrator's session, which the runbook requires and the verb cannot check, bound
    the rest.
  - **The inputs' directory.** The verb trusts it for its own image and for what it moves; it
    refuses one another account can write, and the runbook creates it new, failing when the name
    exists, with its security given at creation, so that no account holds a handle opened on it
    before. A directory an ordinary user creates first at that name makes the runbook stop.
  - **The raw `cg-setup` asset.** It is not Authenticode-signed (ADR-0022, Open question 1), as the
    setup is not; `SHA256SUMS`, its attestation and its byte-identity with the `cg-setup.exe` the
    setup carries are its checks.
  - **What the runbook does not repair.** An administrator's tool that replaced the configuration,
    giving it another owner, or made its DACL inherit, makes `in-place` take an enrolled
    `identity\` for foreign: its plan prints it so, and the runbook stops there and purges (SPEC-024
    Amendment 2026-11-19 (second), §3). A `%ProgramData%\CyberGuard` or data root an administrator
    gave to another account, or that an administrator's own account owns on a host whose policy
    makes the creator the owner, beside the service's `identity\`, is `aside`'s, which moves the
    identity with it, and the host enrolls anew; so does a data root into which another account
    moved a file of SYSTEM's named as a console installation's. In a data root an administrator
    opened, an `identity` another account put there closed to Administrators, after moving the
    service's away, is taken for the service's and left, which the service and the purge then
    refuse; that host is installed anew. A name left in `identity\` or `logs\` that the verb takes for
    the service's keeps the purge's refusal; a next file of another security keeps the service's
    code 5 and is the purge's; a file another account keeps open beneath what the verb moves keeps
    it in place; a file of the agent's with a name outside `%ProgramData%\CyberGuard`, or in a
    directory the verb moves, a file two product names share, and a file of the agent's the service
    would refuse are printed as not repaired, and the runbook purges or installs the endpoint anew;
    and a reparse point above `%ProgramData%\CyberGuard` is refused. Each leaves the setup, the purge or the service refusing
    the endpoint, failing closed.
  - Manuel's ratification of SPEC-024's Amendment 2026-12-03 is their acceptance.
- The accepted threat *An object moved in by another account* reads with this verb as SPEC-024's
  Amendment 2026-12-03, I, gives its effects.

**Effect on other sections.** None is restated. R17's entries in the Amendments 2026-11-03,
2026-11-05, 2026-11-09, 2026-11-15 and 2026-11-20 (SPEC-024) stand as their records, read with
R17's closing above; the Amendment 2026-11-20 (SPEC-024)'s *Effect*, "R17 stays open, its
destination debt #166", reads: R17 is closed, debt #166 met. R1, R5 and R18 are unchanged.

## Amendment 2026-12-05: R6 and R7 accepted for the first release, R10 to be controlled before it

**Status.** Proposed by Claude Code on 2026-12-05. It records Manuel's answers of that day, in
chat, on the three risks that no delegation accepts (the roadmap's Part (b), §12;
`docs/handoff-session-105.md`, *After the close*): R6, "Aceptar para 1er release (Recomendado)";
R7, "Aceptar y documentar (Recomendado)"; R10, "Controlar antes del release", given once the
premise of a first "Aceptar" had been corrected (R10 below). It adds to *Threats explicitly accepted
in MVP* and reads R6's, R7's and R10's destinations. Ratified by Manuel on 2026-12-05, in chat, for
its text at `f1e74b3`: "si a la emnienda , si". The threat model remains `Accepted`.

**Amendment.**

- **Threats explicitly accepted in MVP**, add:
  - **A defect of ingest's listeners reaching the CA's key, for the first release (R6, debt #99).**
    The CA's compromise and what its holder can do are accepted with ADR-0004's Amendment
    2026-11-20 (the Amendment 2026-11-20 (SPEC-025), above), the remedy a new CA and every agent
    enrolled again. This adds the path to it: ingest's process holds both its internet-facing
    listeners and the key, so a parser defect in them reaches the key. A compromised ingest can
    already insert events and write alerts with its own credentials (R7); what the key adds is what
    outlives the defect's fix, as that acceptance names it, a server certificate the agents anchored
    on ingest's CA trust and the agents the process enrolled or took over. The product makes the new
    CA by a new installation, with every endpoint enrolled anew (`docs/operations/agent-identity.md`,
    *The compromise of ingest's CA*). The CA's separation, an ADR and a component of its own, comes
    before general availability (debt #99).
  - **Evidence rewritten before an export (R7, debt #124).** The forensic key signs what the stores
    hold when an export is requested, not what an agent captured. A compromised ingest, whose
    credentials insert the events and write the alerts, can rewrite evidence before an export,
    which then verifies. `docs/operations/forensic-verification.md`, *What it does not prove*, says
    so to whoever verifies an export. Evidence signed by the agent at its capture is after the MVP.
  - Manuel's answers of 2026-12-05 are their acceptance.
- **R10 is not accepted.** The premise first put to Manuel, that only a compromised service or the
  superuser can raise `log_parameter_max_length_on_error` and that each already holds the
  passphrase, does not hold for the superuser: one obtained without `.env`, by a Postgres-side
  compromise, can set the logging of every session's parameters
  (`deploy/docker/postgres/30-logging.sql` sets it with `ALTER SYSTEM`), and so take the passphrases
  the services send and decrypt the CA's key, the forensic key and the TOTP secrets that pgcrypto
  keeps under them. Its destination, "debt #125; destination: F4's pre-release
  database/logging control proposal, delegated in Session 48; any required ADR still needs Manuel's
  approval", reads: debt #125, controlled before the first release by moving the encryption from
  Postgres into the services, so that no passphrase travels to Postgres; its contract comes first,
  the cryptography being on Manuel's list.
- **R6's destination,** "if the CA is to leave ingest, an ADR, a component decision", reads: accepted
  for the first release above; before general availability, an ADR separating the CA (debt #99).
  The CA's acceptance "reopened by debt #99 or in the CA's ninth year" (the Amendment 2026-10-15's
  accepted threats and the Amendment 2026-11-20 (SPEC-025)) reads: reopened before general
  availability by debt #99, or in the CA's ninth year.
- **R7's** "debt #124; destination: F4's pre-release evidence-integrity control proposal, delegated
  in Session 48; any required ADR still needs Manuel's approval" reads: debt #124, accepted above.

**Effect on other sections.** None is restated but the three destinations read above. The accepted
threat *Internal CA private-key compromise is catastrophic* and the CA's acceptance with ADR-0004's
Amendment 2026-11-20 stand, R6's acceptance adding the path by which ingest's own defect reaches the
key. R6 stays open, its destination the CA's separation, and R10 open, its destination the control
before the release; R7 keeps its other statements.

## Amendment 2026-12-05 (SPEC-028): the secrets sealed in the services

**Status.** Its entries are SPEC-028's *The threat model's entries*, proposed by Claude Code on
2026-12-05 and ratified by Manuel with SPEC-028 on 2026-12-05, in chat: "Ratificó todo". They land
verbatim with SPEC-028's implementation, which closes debt #125. The threat model remains
`Accepted`.

**Context.** The Amendment 2026-12-05 above left R10 open, to be controlled before the first
release: Postgres's superuser, obtained without `.env` by a compromise on Postgres's side, can read
the passphrases the services sent to pgcrypto as SQL parameters, and so decrypt the CA's key, the
forensic key and the TOTP secrets. Manuel decided on 2026-12-05, "Controlar antes del release", to
move the encryption into the services. SPEC-028 states how, with ADR-0022's and ADR-0016's
Amendments 2026-12-05 (SPEC-028).

**Amendment.**

- **R10 is closed** by SPEC-028.
  - Ingest and the api seal the CA's key, the forensic key and the TOTP secrets in their processes, with keys they derive from the passphrases of `.env`. No passphrase, key or plaintext secret reaches Postgres.
  - A value pgcrypto wrote is read in the process and replaced at the service's start, so a value in that format written by an attacker on Postgres's side never makes a service send its passphrase.
- **§8 Storage layer:** "The application encrypts four secrets with pgcrypto, an invitation's pending TOTP secret among them, passing the passphrase as a SQL parameter (R10)" reads "The services seal four secrets in their processes, an invitation's pending TOTP secret among them; Postgres holds them sealed, and no passphrase reaches it (SPEC-028)".
- **R3:** "ingest cannot read `users`, `forensic_key` or `audit_log`, nor replace `ca`; the api writes `audit_log` and `forensic_key` and changes neither;" reads "ingest cannot read `users`, `forensic_key` or `audit_log`, nor replace `ca`, but converts the CA's private key once, from the format pgcrypto wrote to a sealed value; the api writes `audit_log` and `forensic_key` and changes neither, but converts the forensic key once in the same way; an owner's trigger allows those conversions and no other change (SPEC-028);".
- **What an attacker on Postgres's side keeps:** replacing a sealed value with one that does not open, which stops a service's start or refuses a user's logins; deleting the CA's or the forensic key's row, after which the next start makes a new key that no agent and no recorded fingerprint trusts, as before SPEC-028; and writing the rows of authorization, as before SPEC-028.

**Effect on other sections.** R10's destination, as the Amendment 2026-12-05 above reads it, is met:
R10 is closed. §8 Storage layer and R3 read as quoted above; the rest of each stands. The accepted
threats and R6's acceptance stand: a compromise of a service's process or host still holds the
keys in memory, and a leak of `.env` still yields every key.

## Amendment 2026-12-08 (SPEC-024): a file-system filter's hold of a cancellation

**Status.** Proposed by Claude Code on 2026-12-08 with SPEC-024's Amendment 2026-12-08 (debt #191),
and ratified by Manuel with it on 2026-12-08, in chat, at `ead55b7`: "Sí, apruebo ead55b7". It
adds to §1 and to the accepted threats. The threat model remains `Accepted`.

**Context.** SPEC-024's Amendments 2026-11-05, 2026-11-15 and 2026-11-19 cancel an operation that
Windows makes wait on another process once 30 seconds have passed. The entries above on the data
directory rely on that cancellation; the Amendment 2026-11-05 (SPEC-024)'s entry reads "the
service cancelling any operation that waits on it after 30 seconds rather than hanging". Session
114 found Microsoft Defender's real-time protection holding such a cancellation (debt #190).
SPEC-024's Amendment 2026-12-08 records which paths that reaches and what was measured.

**Amendment.**

- **§1 Agent, Denial of Service**, add to the entry on the data directory: *a filter's hold of a
  cancellation.*
  - At 30 seconds the product asks Windows to cancel the waiting operation, and asks again every
    100 milliseconds for 5 seconds; an operation those requests do not end is left to its thread
    and fails as in use. A file-system filter can hold one of those requests, the call itself not
    returning. With Defender's real-time protection a request was held about 9 seconds for the
    rename or move of a directory one of whose entries was just written and is held under another
    process's read-handle opportunistic lock, and no other shape measured was held; the operation
    then failed with an access denial.
  - The custody verb's moves have that shape. An ordinary user who created a directory the verb
    moves, `%ProgramData%\CyberGuard` whole or a foreign entry in it, can add about 9 seconds to a
    stop (49) that the same user can already cause at 30 seconds, within R17's accepted residual.
  - The service's purge and adoption rename no directory, and their cancellations were not held.
  - An ordinary user can hold a read-handle opportunistic lock on `%ProgramData%\CyberGuard` itself
    whatever its DACL, through a handle opened for its attributes alone, which `%ProgramData%`'s
    list right grants. Its effects are those the Amendments 2026-11-07, 2026-11-11 and 2026-11-15
    (SPEC-024) above name: the closing's code 13, a reversal that changes nothing, and a purge that
    leaves names.
- **Threats explicitly accepted in MVP**, add: **A filter that holds a cancellation longer.**
  Another vendor's file-system filter, or another version of Defender's, may hold a cancellation
  request longer, or for as long as the lock the operation waits on is held. The product sets no
  bound of its own on a request so held: the operation, and the step it belongs to, last as long as
  the filter holds that request.
  - The setup ends its own waits and reports its failure: it observes a start for 60 seconds, and
    waits 300 seconds for a purge.
  - The service's stop keeps its 60-second deadline.
  - The custody verb, an operator's command, waits.
  - Manuel's ratification of SPEC-024's Amendment 2026-12-08 is the acceptance.

**Effect on other sections.** None is restated. The Amendment 2026-11-05 (SPEC-024)'s "the service
cancelling any operation that waits on it after 30 seconds rather than hanging" reads with the
filter's hold above.

## Amendment 2026-12-15: v1's explorer, suppressions, webhook and logon detections

**Status.** Proposed by Claude Code on 2026-12-15, with the Amendments 2026-12-15 of ADR-0015,
ADR-0016 and ADR-0017, on Manuel's decisions of that day, in chat: on the scope of v1, "B ahora, C
en v1.1 (Recomendado)"; on its rules, "P1-P11 + red/logon (Recomendado)"; on people data and
evidence, "a1+b1+c1 (Recomendado)". Ratified by Manuel on 2026-12-15 ("sí, ratifico todo, adelante con el código"). It
adds to §2, §3, §4, §5, §7 and §8, to the accepted threats and to *References*; updates three lines
of the Amendment 2026-10-15, which keeps itself current (`:278`), in place, each by the commit that
lands the code it describes; restates R11, reads R13, and adds R19. What it states as built is
what v1's SPECs bring: until each lands, the lines it updates and R11 stand as written. The threat
model remains `Accepted`.

**Context.** Manuel's decisions of 2026-12-15 set v1:

- detection: the process rules P1 to P11, and single-event rules over connections (class 4001, N5)
  and logons (class 3002, L4 to L7), at honest levels, mostly medium; aggregation and the join of a
  process to its connections (L1 to L3, N1 to N4, N6) are a later contract, and B2 and B3, the
  command line, stay parked;
- suppressions of alerts: an admin's alone, each with an expiry at most 90 days away, audited, and
  the alerts they match stored and marked, never dropped;
- an event explorer (SPEC-032), and views of MITRE coverage and KPIs;
- a webhook notification, set by `INGEST_NOTIFY_WEBHOOK_URL` (ADR-0017 Amendment 2026-12-15);
- people data and evidence: by a1, an admin and an analyst see a logon's `user_name`, a viewer sees
  its uid alone, and every explorer query is audited; by b1, the api's reader serves an org-scoped,
  read-only search with row and time-range limits (ADR-0015 Amendment 2026-12-15); by c1,
  `class_uid` enters the drill's row and the sealed unit (ADR-0016 Amendment 2026-12-15).

Real response, isolating a host or killing a process over a channel from the server to the agent,
is v1.1's, under its own ADR, so the accepted *Containment is not performed* (the Amendment
2026-10-14) stands for v1. A dashboard admin is a role of the product, not the server administrator
whom *Out of scope* trusts: what an admin does through the dashboard is in scope here.

**Amendment.**

- **§3 cg-api, assets at risk**, add: the explorer's answers, which hold connections and logons;
  the suppressions and the rules' states; the audit rows of searches, of suppressions and of rule
  states.
- **§3, Information Disclosure**, add:
  - *An insider reads telemetry through the explorer.* An admin, an analyst or a viewer searches
    the org's events within their role, and pages through them. Bounded, not prevented: each
    search has a time range, a page of rows, a query timeout, a rate per user and a bound on the
    searches a user runs at once (ADR-0015 Amendment 2026-12-15, item 2), and each is recorded in
    `audit_log` before it runs, with its user, address, range and filters, or not run (its item
    5). Page by page, over time, a user still reads every row their role reaches, and the record
    shows it afterwards (accepted below).
  - *A logon names a person.* A row of class 3002 holds the user's SID, name and domain, and its
    source address and workstation. An admin's and an analyst's answer carry the name and the
    domain; a viewer's carries the SID alone, withheld by the api and not by the dashboard, and a
    viewer cannot filter on either (ADR-0015 Amendment 2026-12-15, item 4). The rule holds wherever
    a route shows a logon's user to a viewer, the drill and an alert's page included. Not withheld:
    a process's image
    path and a logon's workstation can hold a person's name, which every role sees (accepted
    below).
- **§3, Tampering**, add: *a search that injects a query.* The explorer runs one fixed query: the
  org is the session's, each filter a column and an operator from SPEC-032's closed list, its value
  a typed ClickHouse parameter and never text of the query, and no SQL, function, column, sort
  order or setting comes from the request (ADR-0015 Amendment 2026-12-15, item 3). The api's
  ClickHouse user stays `readonly = 2`, reads `cges_events` alone, and reads no system table (its
  item 6).
- **§3, Repudiation**, add: each search writes its audit row before it runs, or answers `503`; each
  creation, change of expiry and revocation of a suppression, and each change of a rule's state,
  writes one in the same transaction, holding no condition's value and no reason, and the owner's
  history keeps each change whether or not the api writes its row (SPEC-031). In the bundle
  `cg_api` appends to `audit_log` and changes none of its rows (R3).
- **§3, Denial of Service**, add: *searches that starve detection.* The explorer, the detection
  cycle and ingest's inserts share one ClickHouse, and a wide search, or many at once, slows the
  cycle's reads. Mitigated by the limits of ADR-0015's Amendment 2026-12-15, item 2, whose values
  a measurement of detection's lag under them sets (SPEC-032), and by the timeout's ceiling on the
  api's ClickHouse user, which also binds a process holding the api's credential.
- **§3, Elevation of Privilege**, add: the routes that suppress alerts and change a rule's state are
  an admin's, checked by the api on every request (SPEC-031); and a viewer's answers are built
  without the names a viewer may not see, so a dashboard that showed more would have nothing more
  to show.
- **§4 cg-pipeline, Spoofing**, add: *an agent names a person in a forged logon.* An enrolled agent,
  or whoever holds a copy of its identity (R18), can send logons of class 3002 naming any user,
  which the logon rules turn into alerts that name that person. Mitigated by the agent's identity
  (§1, §2), each alert naming the agent that reported its event, and by v1 having no response
  action, so no action follows on its own (ADR-0021 §3). Not mitigated: the server cannot tell a
  forged logon from a real one (accepted below).
- **§4, Tampering**, add:
  - *An admin silences detection with a suppression.* A suppression is an admin's alone, names one
    rule, and applies to the matches of that rule that meet its conditions, or to all of them
    without one. It carries a reason, and an expiry at most 90 days after its creation, which a
    change of expiry cannot pass and an expired or revoked one cannot renew, enforced by the
    database, not the route alone. Each creation, change of expiry and
    revocation is recorded in `audit_log` and in the owner's history (SPEC-031). A match it applies
    to is stored as an alert, marked with it, never dropped, listed, and counted apart, per rule,
    in the overview every role reads (SPEC-033), so a silence shows; it is never grouped into an
    incident, never notified, and never runs a playbook (SPEC-031). Not mitigated: during its life
    a suppression keeps the alerts it applies to out of the incidents, the notifications and the
    playbooks; when one ends, an admin can create another with the same conditions, without end,
    each with its own reason and record; and an attacker who learns a suppression's conditions can
    shape activity to fit them (accepted below).
  - *An admin disables a rule.* A rule's state, an admin's alone, with a reason, each change
    recorded in `audit_log` and in the owner's history, and shown to every role in the coverage
    view (SPEC-031, SPEC-033), turns a rule off for the org: detection evaluates no event by it
    until it is enabled again, stores no match, and the state has no expiry (SPEC-031 Open question
    1, Manuel's). It is a wider silence than a suppression. §4's "Rules are loaded only from
    `rules/` at startup; runtime rule modification is disabled in MVP" holds for a rule's content,
    which stays the image's, not for its state; and its "at startup" already reads "on every
    cycle", since R8 closed with the rules' re-reading on every cycle.
- **§4, Information Disclosure**, add: *a person's data in an alert outlives its event.* Each alert
  keeps in Postgres its matched attributes: for a logon the user's SID and the source address, for
  a connection its addresses, for a process its image paths, which can hold a user's name (SPEC-031
  §Data contracts §3). Alerts have no period there, so these outlive the event's own retention in
  ClickHouse (R19). No alert keeps a logon's user name: an alert's page reads it from the event
  while the event is kept, for an admin and an analyst alone (a1; SPEC-031 §Data contracts §5).
  No logon's SID, name, domain or address, and no connection's address, enters an alert's
  `dedup_key`, an incident's `grouping_key` or title, a notification or a playbook's record
  (SPEC-030 §Operational §2), as ADR-0020 §4 keeps a process's user SID out of the first two.
- **§2 cg-ingest, assets at risk**, add: `INGEST_NOTIFY_WEBHOOK_URL`, a credential, since the common
  receivers carry theirs in the URL's path.
- **§2, Information Disclosure**, add:
  - *The webhook's URL leaks.* Whoever holds it can post into the SOC's channel, forged
    notifications among them; it reads nothing. Ingest writes it to no log, error, execution
    record, step detail or answer, a failure logging a code or a status alone, and in the bundle it
    lives in `.env`, mode `0600` (ADR-0017 Amendment 2026-12-15, item 7). Not mitigated: whoever
    reads `.env` or the container's environment on the server host reads it, as they read every
    other secret there. The remedy is a new URL from the receiver, set in `.env`.
  - *What leaves for the receiver.* Each post carries the incident's fields known at its creation,
    its id, org, title, severity, rule, agent and first time, and, from a playbook's step, the
    playbook's rendered text; no field an endpoint writes, no host name, user name, process name,
    image path, command line or address (its item 2; SPEC-014 Amendment 2026-12-15). The receiver
    is often a third party's service, which the operator chooses when setting the URL (R11).
- **§2, Spoofing**, add:
  - *ingest posts where an attacker chose.* The URL is the operator's configuration, never a
    request's input, an event's field, a playbook's parameter or a database value (ADR-0017
    Amendment 2026-12-15, items 1 and 8). Whoever can change it already holds `.env`, and with it
    every credential of the deployment, so a URL that points into the deployment's own networks
    gives them nothing they lack. Server-side request forgery has no input to act on: nothing a
    request, an agent or a playbook sends reaches the URL.
  - *a hostile receiver.* The receiver's certificate is verified, and no setting admits plain
    HTTP; a redirect is never followed, and no proxy stands between; of the answer, no more than a
    bound is read, the status alone in SPEC-014's send, and none of it is parsed or logged (its
    items 4 to 6).
- **§2, Denial of Service**, add: *a slow receiver delays detection.* The cycle awaits SPEC-014's
  notification of each incident it creates, the email and the webhook started together, each
  within the bounded send's 15 000 ms (ADR-0017 Amendment 2026-12-15, items 3 and 4; SPEC-022
  §Operational §6). A slow or unreachable receiver or relay therefore delays the cycle by up to
  15 s per created incident, and a burst of created incidents by that much each; the webhook adds
  no delay beyond the email's, since the two run together. This delay is apart from a playbook
  run's, which *SOAR delays detection* accepts (accepted below).
- **§5 cg-soar**, add: `notify.webhook`, a reversible action run live or in dry-run, posting to the
  operator's one URL (ADR-0017 Amendment 2026-12-15, item 8; SPEC-022 Amendment 2026-12-15). A
  playbook names the action and not its destination, so whoever writes the playbooks directory
  cannot send a run's message elsewhere. The Amendment 2026-10-14's trust boundary reaches a third
  thing outside the process, the webhook's receiver, and its "the module uses two credentials"
  reads three, the webhook's URL with them, which a step's record holds no more than the others. In
  a playbook, a slow receiver delays the run as a slow relay does, within the run's 30 s bound:
  the accepted *SOAR delays detection* stands.
- **§7 cg-forensic**, add: an export or a report may seal events of classes 4001 and 3002, a logon's
  user name and domain among them, and is served to an admin or an analyst alone (ADR-0016
  Amendment 2026-12-15, item 5). A saved one holds them past their class's period, outside the
  product (its item 6; R11). A re-export after the time-to-live seals the events the store still
  holds, and says how many of the ids its alerts cite the store did not return.
- **§8 Storage layer, assets at risk**, add, in Postgres and without a period (R19): the alerts'
  matched attributes; the suppressions, with their reasons, free text every role reads, and their
  conditions, which can name a user, a path or an address; the rules' states and the owner's
  history of both (SPEC-031); and the audit rows of searches, which hold the values a user searched
  for. ClickHouse's `query_log`, which its administrator alone reads, keeps those values for seven
  days (SPEC-032 §Data contracts §5).
- **Amendment 2026-10-15, three lines to update in place**, each by the commit that lands its code:
  - §8 (`:309`), by the commit that widens `cg_api`'s row policy (ADR-0015 Amendment 2026-12-15,
    item 6): "and `cg_api` (read-only, `cges_events` alone, rows of class 1007 alone)" reads "and
    `cg_api` (read-only, `cges_events` alone, rows of classes 1007, 4001 and 3002)"; and "both
    personal data, which the api's ClickHouse credential does not read in the bundle (R11):" reads
    "both personal data, which the api reads in the bundle and shows by role (R11):".
  - R3 (`:318`), by the commit that lands SPEC-031's grants: "and changes the status and assignee
    of incidents and the status of alerts" reads "changes the status and assignee of incidents and
    the status of alerts, and writes the suppressions and the rules' states (SPEC-031)".
  - R11 (`:326`), by the commit that widens the row policy: as restated below.
- **R11, restated.** "In the bundle the api's ClickHouse user reads class 1007 alone (deploy_ac_007);
  ingest's reads every class. Destination: the DPO's record of processing (`docs/operations/`)."
  reads: "In the bundle the api's ClickHouse user reads classes 1007, 4001 and 3002
  (deploy_ac_007), and the api shows them by role, in the explorer, the drill, the export, the
  report and an alert's page: a logon's user name and domain to an admin and an analyst, its SID
  alone to a viewer
  (ADR-0015 Amendment 2026-12-15); ingest's reads every class. An export or a report a user saved
  holds the rows it sealed, user names included, past their period and outside the product
  (ADR-0016 Amendment 2026-12-15, item 6). Each post of the webhook carries an incident's fields to
  the receiver the operator chose (ADR-0017 Amendment 2026-12-15). Destination: the DPO's record of
  processing (`docs/operations/`), which names the explorer, the saved exports and the webhook's
  receiver." Its first sentence is unchanged.
- **R13, read:** the leg between the dashboard and the api also carries the search terms and the
  logons the explorer answers, a user's name among them for an admin and an analyst; its
  destination is unchanged.
- **New risk.**
  - **R19 — Data about people kept in Postgres without a period.** Postgres keeps its rows without
    a period (§8 as built), and three of v1's records can identify a person past the period of the
    event that did: an alert's matched attributes, a logon's SID and source address, a
    connection's addresses and image paths that can hold a user's name among them (§4 above); a
    suppression's conditions, which can name a user, a path or an address; and the audit row of a
    search, which keeps the values searched for. Destination: roadmap step 9's
    retention and erasure position, which gives these records a period or keeps them as they are
    (SPEC-031 Open question 4), a period being a setting of the deployment and so Manuel's; and the
    DPO's record of processing, which names them. Its debt is opened when this amendment lands.
- **Threats explicitly accepted in MVP**, add:
  - **A user reads, within their role, every row the explorer reaches.** Page by page, under the
    limits, an admin, an analyst or a viewer can copy the org's telemetry; each search's audit row
    records it, after the fact. Telling a volume of searches out of the ordinary is after v1.
  - **An admin silences detection, within the record.** An admin's suppression keeps the alerts it
    applies to out of the incidents, the notifications and the playbooks for up to 90 days, and a
    new one after it, without end, each recorded, the alerts stored, listed and counted; an attacker
    who learns its conditions can shape activity to fit them. An admin's disabled rule evaluates
    nothing until it is enabled again, with no expiry, its state shown and each change recorded
    (SPEC-031 Open question 1).
  - **A forged logon names a person.** An enrolled agent, or a copy of its identity, can report
    logons that name anyone; the alert names the reporting agent, and no action follows on its own
    in v1.
  - **Names inside other fields.** A process's image path and a logon's workstation, which every
    role sees, and an agent's host name, which an admin and an analyst see, can hold a person's
    name; a1 withholds a logon's user, not a name inside another field.
  - **What a compromised api adds.** Through `cg_api`'s widened row policy, it reads every row of
    classes 1007, 4001 and 3002, outside the explorer's limits and audit, bound only by the
    timeout's ceiling on its user; through its grants on the suppressions and the rules' states, it
    suppresses every rule, for 90 days and again with a new suppression when each ends, and
    disables every rule, each change
    kept in the owner's history whether or not it writes its audit row (SPEC-031 §Security
    considerations). This joins the acceptance of a compromised api's rights (the Amendment
    2026-11-20 (SPEC-026)).
  - **The webhook's receiver is a third party.** The incident's fields each post carries reach the
    receiver the operator chose, and its provider; the URL is readable wherever `.env` is.
  - **The notification delays detection.** Each incident the cycle creates delays it by up to one
    bounded send, 15 s, while the relay or the receiver is slow or unreachable, the email's delay
    since SPEC-022's bounded send and now the webhook's with it. Accepted, as *SOAR delays
    detection* is, until a queue separates them (ADR-0021 A7).
  - Manuel's ratification of this amendment is their acceptance.
- **References**, add: ADR-0016, ADR-0017 and ADR-0019.

**Effect on other sections.** None is restated but the three lines updated in place and R11; R13 is
read. *Out of scope*'s insider threats at server-administrator level stand: a dashboard admin is not
that administrator. The accepted *Containment is not performed* and *SOAR delays detection* stand
for v1. R9 is unchanged; a search by `time` misses an event whose agent stamped it outside the range
searched, which R9's destination, a bound ahead of arrival, would narrow. R7 is unchanged: the api
changes no alert's suppression or matched attributes (SPEC-031). R18 is unchanged.

## Amendment 2026-12-18 (SPEC-036): an agent that stops reporting

**Status.** Proposed by Claude Code on 2026-12-18, with ADR-0012's Amendment 2026-12-18 and SPEC-036, and ratified by Manuel on 2026-12-25 ("Si a A2"). It adds to §1 and §2 and to the accepted threats. What it states as built is what SPEC-036's code brings: until that code lands, nothing in this document changes. The threat model remains `Accepted`.

**Context.** An attacker with administrative rights on a host can stop or kill the agent there, block its traffic, or take the host off the network. From then on the host sends nothing, and before SPEC-036 nothing told anyone. The overview counts the silent agents (SPEC-033), but only for someone who opens it.

**The amendment.**

- **§1 Agent, Denial of Service**, add: *the agent silenced on its host.* Mitigated by a signal on the server. When an enrolled agent that is not revoked and has reported at least once sends no heartbeat for 15 minutes, by the database's clock, and ingest's health guard allows it (its §2 entry below), ingest raises one alert, `cg.agent_silent`, at severity Medium (3). The alert opens its own incident, so the email and the webhook announce it whenever they are set (ADR-0017). It is raised once for each silence. When the agent reports again, the time is recorded. The signal fires whatever caused the silence:
  - the agent's service stopped, or its process killed or crashed;
  - the host isolated from the network, its traffic to ingest blocked, or the path between them down;
  - the host shut down, asleep, hibernating or suspended;
  - the agent refused by ingest, for example a certificate past its expiry;
  It does not fire for an agent that runs but whose POSTs are answered `500` (`services/ingest/src/routes/heartbeat.ts:327-331`): `last_seen` does not move, but each `500` resets the health guard (SPEC-036 §Operational §2). An element that ingest attributes is kept apart and answered `200`, so it does not stop the agent's `last_seen` either.

  It does not tell these causes apart. The analyst does that from the incident, the host's last events and what is known of the host.
- **§1 Agent, Denial of Service**, add, not mitigated:
  - *A silence shorter than 15 minutes.* An attacker who stops the agent, acts, and starts it again within the threshold raises no signal. What the agent captured before the stop and buffered in memory is lost with the process (ADR-0009).
  - *An agent kept alive but blinded.* A process that keeps the heartbeat flowing while capture loses events raises no silence. The agent exits when its ETW session or Security log subscription fails to open (SPEC-017, SPEC-020), which this signal sees, but not when an attacker filters the events it receives.
  - *An agent that never reported.* An agent whose `last_seen` is empty raises nothing. The overview counts it as silent.
  - *A revoked agent.* It raises nothing, from its revocation on.
  - *An ingest restarted more often than every 15 minutes.* Each start resets the health guard, so no silence is raised while the restarts go on.
  - *A cloned identity.* A copy of the agent's identity that keeps reporting keeps `last_seen` fresh and masks the real host's silence; the copy raises `duplicate_signal` (`services/ingest/src/db/migrations/0010_agent_certificates.ts:58`) where SPEC-025 detects it, not a silence.
- **§2 cg-ingest, Denial of Service**, add: *ingest or a store down.* While ingest is down, or a store its heartbeat route needs (Postgres, ClickHouse, Redis), no agent's `last_seen` moves. At recovery every agent would look silent. Ingest therefore raises nothing until 15 minutes have passed since the later of its start and the last store failure its heartbeat route met: a `503` from a store, a `500` storing events, a failed update of an agent's row, a failed scan, or a gap between scans that a suspend of the server leaves (SPEC-036 §Operational §2). After that, an agent whose own last heartbeat is 15 minutes old is raised, including one that went silent before or during the outage. While ingest is down, no signal is raised at all, and the outage itself raises none: an outage of the server is the operator's to monitor.
- **Threats explicitly accepted in MVP**, add:
  - **A silence alert can be a normal shutdown.** A laptop closed for the night, a host rebooted for longer than 15 minutes, a virtual machine suspended, or a host retired without its agent being revoked: each raises an incident and a notification. When the scan first runs after SPEC-036's code lands, an agent that is already silent raises one alert (SPEC-036 Open question 2). The analyst closes the incident, or an admin revokes a retired host's agent.
  - **A site outage raises one incident per agent.** Hosts that lose the network together raise an incident each, notified one by one; a scan sends at most 100 new silences, and the rest wait for the next scans. Grouping simultaneous silences into one incident is after v1.
  - **An operator's playbook can act on a silent host.** A playbook that trusts `rule` and asks for a severity of 3 or less runs on every silence incident, and so, often, on a host shut down normally. The shipped playbook asks for 4 and does not run. Its actions reach no host in v1 (ADR-0021), but an operator who writes such a playbook gets its notifications for every normal shutdown.
  - **An enrolled agent can postpone every silence.** A client with a valid agent identity that drives ClickHouse into a state error (too many parts, the memory limit) makes the heartbeat route answer `503`. Each time, nothing is raised for 15 minutes, in every org. The rate limits bound that load, and the logs record each failure. The same holds for an element ClickHouse refuses outside its data codes, which the route answers `500`: each such POST resets the guard, and repeated within each 15 minutes it holds the signal off for as long as it goes on.
  - **No one can mute the signal in v1.** A silence alert passes through no suppression and no rule state (SPEC-031), because the built-in rule is not in the catalog. An admin who could disable it would blind the signal for every host. The cost is the noise above.
  - Manuel's ratification of this amendment is their acceptance.

**Effect on other sections.** None is restated. §1's existing Denial of Service lines stand. The accepted *Containment is not performed* stands: the signal acts on no host. ADR-0004's "offline after three consecutive missed heartbeats" (`docs/adr/0004-agent-server-protocol.md:85`) is not the signal's threshold: SPEC-036 waits 15 minutes, as SPEC-033's overview does by default.

## Amendment 2026-12-25 (SPEC-037): the server orders the agent

**Status.** Ratified by Manuel on 2026-12-25 ("Doy si a todo y sigo tus recomendaciones en lo demás").
Proposed by Claude Code on 2026-12-25 with SPEC-037 and the Amendments
2026-12-25 of ADR-0004, ADR-0011, ADR-0022, ADR-0023, SPEC-024 and SPEC-028. ADR-0023, ratified on
2026-12-16, asks for it before any code. It adds to §1, §2, §3, §5, §8 and §9 and to the accepted
threats, replaces the accepted *Containment is not performed*, reads R3, R13, R18 and R19, and adds
R20 and R21. What it states as built is what SPEC-037's code brings: until it lands, the agent takes
no order and the lines it changes stand. The threat model remains `Accepted`.

**Context.** Until now nothing on the server could change an endpoint: the agent sent, and read
nothing back. From v1.1 a person can order it, through the server, to cut the host from the network,
to restore it, or to end a process. The agent runs as LocalSystem. So the question this amendment
answers is who can give such an order, and what someone gains by taking a part of the path.

| Who takes | What they can do to an endpoint | What stops them from more |
|---|---|---|
| The network path | Delay or withhold an order; undo a new isolation by blocking the agent for its first 5 minutes | TLS, and the order's signature |
| The CA's key, on that path | The same, posing as the server, and swallow the agent's reports | The order's signature |
| Ingest | The same; lie about an order's outcome and a host's state; store an event that never happened | The command key, which it cannot read |
| A viewer's session | Nothing | The role |
| An admin's or an analyst's session alone | No order. An admin's can revoke the agent, as before, and an isolated host then needs a local release | A fresh code for each submission, and for each act that makes a user, changes a role or enables an account; five wrong ones in 15 minutes |
| That session, and the user's authenticator | Isolate, release, end processes, in their org | The record of each order; revoking the session |
| The api, or its passphrase with the database | The same, on every host | Nothing on the endpoint (accepted below) |
| An elevated administrator of the host | Lift the isolation | Nothing (accepted below) |

**The amendment.**

- **§1 Agent, trust boundary**: "Communicates outbound only with `cg-ingest`" stands: the agent opens
  every connection and nothing listens. It now acts on what an answer carries, when an order of a
  closed list of three passes its checks.
- **§1, assets at risk**, add: the pinned command key, whose replacement would hand the host to
  another commander, and the agent's `response.json`, which holds it with the last sequence.
- **§1, Spoofing**, add: *a forged order.* An order is signed by the api's command key and checked
  against the key the endpoint's administrator gave the setup, not against TLS. Neither ingest, nor
  who holds the CA's key, nor who poses as the server can make one. The pin never changes by a
  message: only the setup, run by an administrator, changes it. An agent with no pin obeys nothing.
- **§1, Tampering**, add: *an order repeated, reordered, delayed or meant for another host.* Each
  names one agent, carries a sequence that only grows, and lasts 15 minutes; the agent records it
  before it acts, so it acts once. Not mitigated: an order withheld, which the analyst sees as sent
  or expired; and, if the agent's file is lost, an order repeated within its 15 minutes.
- **§1, Repudiation**, add: an order's row, with who gave it, when and why, is written before the
  order can leave and holds the signed command itself. No runtime role can delete it, or change what
  was ordered or its first report.
- **§1, Denial of Service**, add:
  - *The response as the attack.* Whoever can order can isolate every host of an org. Mitigated by
    the fresh code, by 100 hosts per submission, by the record, and by the release on the host.
  - *An isolation that cuts its own lifeline.* Undone by the agent when no answer comes in its first
    5 minutes (SPEC-037 §Operational §6).
  - *A defect in the filters.* They are added in one transaction, belong to a provider of the
    product's own, are removed on the host by one command that needs neither the service nor the
    server, and are no longer enforced from the first start of Windows after the service is gone.
- **§1, Elevation of Privilege**: "no remote code execution capability in MVP" stands, read as: the
  agent runs nothing it receives; an order holds typed values, never a command line, a path to run or
  code. What is new is that the server's orders end processes as LocalSystem,
  which holds the debug privilege, so a process's own access list does not protect it. The agent
  refuses to end itself, the two processes with fixed ids, one that Windows marks critical, and
  `lsass.exe`;
  Windows refuses a protected process, an antivirus among them.
- **§2 cg-ingest, Tampering**, add: *a compromised ingest lies.* An order's outcome and a host's state
  are signed by the agent in its envelope, but ingest is who checks that signature and writes them.
  Whoever controls it can show a host as isolated that is not, or an order as done that it withheld.
  Not mitigated (R20).
- **§2, Denial of Service**, add: an answer carries at most 8 orders and 48 KiB, and an agent has at
  most 16 pending. A failure of the store of events does not stop an order.
- **§3 cg-api, assets at risk**, add: the command key.
- **§3, Spoofing**, add: *a stolen session orders.* Each submission, a release included, needs a code
  from the user's authenticator, which that submission uses up. So does each act that creates or
  invites a user, resets one, changes a role or enables an account: without it, a stolen admin's
  session would make an analyst with an authenticator of its own (SPEC-037 §Operational §2).
- **§3, Elevation of Privilege**, add: only an admin and an analyst order, checked by the api on every
  request and tested by a criterion that blocks CI (responseapi_ac_001). A kill names an event the
  product recorded, never a pid or a path.
- **§3, Information Disclosure**, add: the command private key is sealed in the api's process
  (SPEC-028), never exportable once loaded, and served by no route.
- **§5 cg-soar**: unchanged. The loader still refuses a live `agent.isolate`; a playbook's proposal,
  which a person confirms, comes with its own SPEC and amendment. "What a forged trigger yields in the
  MVP is an email and a dry-run record, never an action on a host" stands.
- **§8 Storage layer, assets at risk**, add, in Postgres: `command_key`, sealed; and the orders, with
  their reasons, who gave them and, for a kill, an image path (R19).
- **§9 Dashboard**, add: the order forms follow the other mutations (same origin, CSRF token), and
  state what the act does before it is confirmed. The code is typed in the form and kept nowhere.
- **The Amendment 2026-12-15, two sentences read.** "v1 having no response action, so no action
  follows on its own" (§4, *an agent names a person in a forged logon*) and the accepted *A forged
  logon names a person* stay true: a person orders every act. That person can be misled by a forged
  event into isolating the host that sent it, or into ending a process on it. An agent's forged event
  reaches no other host, since an order from an event goes to the agent the event belongs to; an
  event that a compromised ingest stores can name any host (R20).
- **R3**, read: the api also inserts orders and reads them with their reports, and changes none;
  ingest reads orders and writes their reports, and inserts none (ADR-0022's Amendment 2026-12-25).
  R3 stays closed.
- **R13**, read: the leg between the dashboard and the api also carries an order's code, and that of the
  acts on users.
- **R18**, read: a copy of an agent's identity that reports to the server receives the orders meant
  for the host, and can answer for it: the order then reads as done while the host was never reached.
  The copy signal is what tells (SPEC-025). It cannot make an order.
- **R19**, read: the orders' reasons, their authors and a kill's image path join the data about people
  kept in Postgres without a period, with the same destination.
- **New risks.**
  - **R20 — What the dashboard says of a response passes through ingest.** A compromised ingest can
    report an isolation that did not happen, hide the warning of a forged order, or store a process
    start that leads a person to end the wrong process or isolate the wrong host. The agent's own
    log says what it obeyed and refused, and an analyst with a reason to doubt checks the host
    itself. Destination: with R6's, the separation of the agents' keys from ingest (debt #99), since
    the api could check the agent's own signature only against a key ingest does not hold.
  - **R21 — An isolation is not a physical disconnection.** While isolated, a program can still put
    data in the names it asks the host's resolvers; a virtual machine bridged to the network card, a
    kernel driver, and another product's filters evaluated first can still reach it; and what the
    start of Windows lets through before its filtering is read on a real machine (E15), not proved.
    A Hyper-V machine behind the host's own address translation, WSL 2's included, escaped the
    forwarding filters. Those of its frames now cut it, by the hardware addresses Hyper-V gives and
    by that of the host's own adapter toward it, as read on hosted runners, with a machine whose
    address was set by hand among them. One with such an address is still not cut on a host that is a
    Hyper-V machine itself or whose own network goes through a virtual switch, nor when the address
    of the host's adapter toward it was changed too (SPEC-037's Amendment 2026-12-25, the third). A
    machine bridged to the network is not cut: one of VirtualBox and one of Hyper-V were read, and
    no other product's; it takes a driver in the kernel, which the agent does not have. WSL with its
    mirrored networking is not read yet: the form of an isolation names it.
    (Corrected on 2026-12-25, after the runners' readings, and again with the code of that amendment,
    with Manuel's yes each time.)
    Destination: E15's readings, and SPEC-037's Open questions.
- **Threats explicitly accepted in MVP**:
  - *Containment is not performed* reads: **Containment is a person's act.** A playbook records the
    isolation it would do, and an admin or an analyst orders it.
  - **A compromised api commands every agent that has its key.** It signs what it wants, and the fresh
    code is its own check. The record keeps every order that reaches an agent, unless the
    same attacker also controls ingest, or poses as it with the CA's key. Accepted until the
    key leaves the api (ADR-0023 A6).
  - **An administrator of the host lifts its isolation**, with the product's own verb or without it.
    An attacker who is already administrator there does the same. It contains what the attacker has
    not yet reached, not the host's owner.
  - **An isolation can stay without a remote release.** Once confirmed, it holds while the server is
    silent, by Manuel's answer of 2026-12-16; an agent revoked, or a server that moved with its
    resolvers, needs someone at the host.
  - **An order can harm the business.** The product does not know which host others depend on, nor
    which process holds unsaved work. The form says so; the person decides.
  - **The first 5 minutes of an isolation can be undone from the network path**, by someone who could
    also have withheld the order.
  - Manuel's ratification of this amendment is their acceptance.
- **References**, add: ADR-0023, SPEC-037.

**Effect on other sections.** *Root-level local compromise* stands, and covers the agent's file and its
pin. R6, R7, R9 and R11 are unchanged: the CA's key orders nothing, and the api still writes no event
and no alert.

## Amendment 2026-12-25, the second (SPEC-036): a computer that is off is not a silent agent

**Status.** Proposed by Claude Code on 2026-12-25, with SPEC-036's Amendment of the same date and those of ADR-0004, ADR-0017 and ADR-0022. Ratified by Manuel the same day ("si a las 5"). It changes what the Amendment 2026-12-18 (SPEC-036) says of the points below; the rest of that one stands, and no code of either exists yet. The threat model remains `Accepted`.

**Context.** The signal ratified on 2026-12-25 alerted on every silence of 15 minutes, a laptop shut down at night included. An alert that comes every evening is not read, and the real one is lost among them. The agent now says why it leaves, and the server judges a silence by that and by the kind of computer.

**The amendment.**

- **§1 Agent, Denial of Service**, *the agent silenced on its host*, reads:
  - A service told to stop says so. If it is not back in 5 minutes, ingest raises a High alert, on any computer.
  - A server, or a computer an admin marked as always on, that goes silent for 15 minutes without a goodbye raises a Medium alert. So does any computer with an alert of a detection rule, Medium or higher and not suppressed, in the hour before, and so do, in one alert for all, the agents of an org that go silent within 2 minutes of each other, when they are at least 5 and a tenth of those heard from in the last day.
  - A silence that ended because the agent started again, while Windows had been running all along, raises a High alert when the agent returns, whatever it had said, unless the silence already has its alert, which then stays open and shows how it ended.
  - Agents stopped together by their service give one High alert for all, by the same measure.
  - A shutdown or a suspend that was announced raises nothing.
- **§1, not mitigated**, *a silence shorter than 15 minutes* reads *shorter than 5 minutes*: from 5 on, an agent that returns with a process newer than its silence, on a Windows that never stopped, raises the alert. An agent killed and back within a minute of its last request, just as the network fails, is not told apart from that failure. Add:
  - *An agent killed on a workstation.* Its process ended without a stop of the service, with no alert in the hour before, and it never started again, or Windows was restarted first: no alert. The dashboard shows it silent, and the next daily summary lists it if it still is. Not alerting on it is what lets the product not alert on every laptop that loses its network.
  - *A laptop with Modern Standby, its display off.* Every request it makes then announces a sleep, so an agent killed at that moment raises nothing until it comes back.
  - *A computer shut down or asleep right after an alert.* Its silence was announced and raises nothing; the alert before it stands.
  - *A forged goodbye.* Whoever is SYSTEM on the host can take the agent's key and announce a suspend that did not happen. The computer then shows as asleep until it comes back; the next summary lists it if it is an always-on one, and any other after 7 days. The same attacker could keep the agent alive and blind.
- **§1 and §2, ingest's 15 minutes.** The guard after ingest's start or a store's failure is 5 minutes for a stopped agent's alert, and none for the alert on an agent's return. It stays 15 for the others.
- **§1, assets**, add: when a computer sleeps and wakes says when its user works. The agent sends the reason of a suspend and no more, the server keeps the last one on the agent's row and no list of them, but for an absence whose end shows that the agent was stopped. The heartbeats, which showed as much before, keep the period the operator sets, 30 days by default.
- **§2 cg-ingest, Tampering**, add: *an alert that closes itself.* A Medium alert of a silence is set to resolved by the server when the agent returns, had been running all along, and no one has taken the incident. One whose computer restarted, whose agent did, or that followed another alert stays open. Ingest gets no right to change a status: a function of the database does that one change. A compromised ingest could use it on a silence's incident, and could as well have raised none.
- **§3 cg-api**, add: an admin can mark a server as not always on, and its silence then goes to the summary. The act is audited, asks for no fresh code, as a suppression does not, and hides none of the High alerts.
- **§2, Information Disclosure**, add: the daily summary's email holds computers' names, which can name a person. It goes to the operator's mailbox alone and never to the webhook.
- **Threats explicitly accepted**, of the Amendment 2026-12-18:
  - *A silence alert can be a normal shutdown* is **withdrawn**. In its place: **a computer that loses its power or its network says no goodbye.** On an always-on one it raises an alert, which closes itself only after a network's failure.
  - *A site outage raises one incident per agent* is **withdrawn**: it raises one for all when they are 5 or more and a tenth of the org's heard from in the last day. Fewer raise one each, where each would raise one alone.
  - *An operator's playbook can act on a silent host* reads: the shipped playbook runs on a High alert, so on an agent that was stopped. Its actions reach no host.
  - *No one can mute the signal in v1* reads: no one can mute the High alerts, nor the one for several agents. An admin can move a server's own to the summary; and by suppressing a rule's alerts, or turning the rule off, an admin also takes away the recent alert that would have made a workstation's silence count.
  - Manuel's ratification of this amendment is their acceptance.

**Effect on other sections.** R19's data about people in Postgres without a period: rows of silences without an alert are deleted 30 days after the silence ends or the agent is revoked, and those with one stay as alerts do.

## Amendment 2026-12-25, the third (SPEC-021): four sentences on the command lines and users of processes

**Status.** Proposed by Claude Code on 2026-12-25 with SPEC-021 (its Open questions 5), and ratified by
Manuel the same day, in chat: "si a las cinco y si expreso ala 4 y 5", the 5 being this amendment. It
corrects three sentences of the Amendment 2026-10-13 and one of the Amendment 2026-10-15, and nothing
else. What it states as built is what SPEC-021's code brings, and it lands with that code. The threat
model remains `Accepted`.

**Context.** The Amendment 2026-10-13 was written from ADR-0020's design, before its SPEC and before the
production bundle. SPEC-021 now builds the capture of the two fields, takes them from what the api can
read, and closes the list of what is hidden in a line. ADR-0020's Amendment 2026-12-25 says what its
365 days mean for a backup.

**The amendment.**

- **§8, Information Disclosure, *A compromised api reads them, and more*** (Amendment 2026-10-13),
  reads: *A compromised api reads neither.* In the bundle the api's ClickHouse user is read-only, so it
  neither changes a row nor removes a time-to-live, and it may select only the columns the api's
  queries read, named one by one. `process_command_line`, `process_user_uid`, `subject_user_sid` and
  the three markers are not among them (SPEC-021 §Data contracts §7). Of a process
  event it still reads the rest, the image path among it, which can hold a user name. An installation
  from before SPEC-021's code keeps the wider right until its operator runs the step the upgrade adds,
  before the new api starts. In the dev stack the api still logs in as the ingest's user, which reads,
  writes and alters everything. No surface shows the two fields yet; the first that does states its
  access rules in its SPEC (ADR-0020 §4).
- **Threats explicitly accepted, *A secret in a form the closed list does not name leaves the
  endpoint*** (Amendment 2026-10-13): "A positional password, or a token after a flag the list does not
  know, travels as typed and is kept for 365 days" reads: The list, which Manuel ratified on 2026-12-25,
  hides a password given by its position in the programs it names, `net use` and `net user` among them.
  What still travels as typed, and is kept for 365 days, is what SPEC-021 §Data contracts §1 lists under
  *What is not hidden*: a password by position, or after a short switch with no user beside it, in a
  program the list does not name; a secret under a name that says nothing, or in the path of an address
  the list does not name; the rest of a password with a blank typed without quotes; a
  password that reads as something harmless; a name and its value apart in a form the list does not know;
  a value a shell would still have to put together; an encoding other than PowerShell's
  `-EncodedCommand`; a password written to a file or given to a stored procedure; and the few forms more
  that it gives there. The list grows by amendment, as before.
- **§8, Information Disclosure, *Command lines and SIDs kept longer than needed*** (Amendment
  2026-10-13): "and by no copy that outlives it, a backup included (ADR-0020 §Compliance)" reads, for a
  backup, as ADR-0020's Amendment 2026-12-25 has it. A backup is kept at most 365 days, whatever
  retention the operator sets for the events, and a restore applies the 365 days to what it brings back,
  the events kept apart included, before ingest or the api starts. A line can so stay in an encrypted
  archive up to about 730 days after its arrival, and whoever holds the archive and its passphrase can
  read it. Nothing in the bundle deletes a backup: that is the operator's. For every other copy the
  sentence stands.
- **§1 Agent, *Command lines and users*** (Amendment 2026-10-15), which says that they are not captured
  and that roadmap §B2 is parked, is updated in place, as that amendment keeps itself current. Roadmap
  §B2 was reopened on 2026-12-25, and an agent built from SPEC-021's code captures both. No release
  ships that capture before something reads the two fields, a rule of roadmap §B3 or the AI's triage
  (SPEC-021 §Operational §8; `docs/security/release-protection.md`).

**Effect on other sections.** None is restated. The rest of both amendments stands.

## Amendment 2026-12-26 (ADR-0024): events, filtered, go to two models outside the client's server

**Status.** Proposed by Claude Code on 2026-12-26, with ADR-0024, and ratified by Manuel the same day ("A la segunda respuesta, digo que sí"), which is also the acceptance of what it lists as accepted. It lands with ADR-0024; what it states as built is what the SPECs of the AI analyst bring.

**Context.** Until now what left the client's server was an incident's fields and the names of silent computers, to the mail relay, and an incident's fields to the webhook, both the operator's choice. The AI analyst (ADR-0024) sends a filtered description of each distinct new event, and of the events around a serious case, to two vendors under the client's own accounts. It is off as installed, and two people turn it on: the operator with the keys, an admin in the dashboard with a fresh code.

**The amendment.**

- **§6 cg-ml** stands for models that run in the client's server, none of which is built. The AI analyst is not that component: it runs no model.
- **A component is added, §6a, the AI analyst.**
  - **Trust boundaries.** Two processes. The *reader* sits with the stores and has no route to the internet. The *sender* has a route to the internet and none to the stores. Between them passes filtered text one way and an answer of a fixed form the other. Beyond the sender are the two vendors, which are third parties: each is the client's processor, chosen and paid by the client.
  - **Assets at risk:** the events of the three classes, command lines and users among them; the map that turns placeholders back into names; the vendors' keys; the public list and the questions, which decide what leaves and what is asked; the copies of what was sent.
  - **Spoofing:** *someone poses as a vendor.* The sender checks the certificate, follows no redirect and connects to the two configured addresses alone.
  - **Tampering:**
    - *An event written to deceive the model.* What an attacker writes reaches the model only as placeholders and as words of the public list, each in the place where it means something. They still choose which of those words appear, and in what order. Mitigated by the evaluation before each release, by several narrow questions in place of one, and because a low rating hides nothing: the rules' alerts stand.
    - *An answer written to deceive the person.* It is shown as plain text, marked as made by AI, with no link; an event it cites that it was not given is removed.
    - *The vendor changes the model.* A fixed set of invented events, rated every day, shows it.
  - **Repudiation:** each answer is stored with the exact text sent, the recipient, the model and the time. Turning a function on or off is an audit row that keeps the version of the text the admin accepted.
  - **Information Disclosure:**
    - *A secret, a name or an address leaves.* The filter does not look for them: it lets through only words of the public list, placeholders, and numbers of up to three digits. The sender checks each text again, with code that knows nothing of the filter, and refuses the rest.
    - *A compromised sender* has no event to send, only the filtered text that passes. *A compromised reader* has every event and no route. The sender checks the form of a text, not where it comes from, so such a reader could hide what it reads in words of the list: slowly, and only toward the vendor's account of the client's (R27).
    - *A compromised api* reads the investigations, which hold names and pieces of command lines, and asks for copies of what was sent, one by one and within a rate the reader sets, each leaving a row. It reads neither the maps nor the events' command lines.
    - *A person of the client sees what they should not.* A viewer sees the mark alone. The investigation and the copies are for analysts and admins, and reading a copy is an audit row.
  - **Denial of Service:** *a line made to break the filter* leaves its event not rated, and the dashboard says so: it is never shown as low. A vendor that is slow, down or refuses the key delays the marks and nothing else: detection, alerts and notices do not wait. What waits is bounded, and what is left unrated is counted and shown.
  - **Elevation of Privilege:** an answer cannot act. No route of the product takes an order from it (ADR-0005; SPEC-037's orders ask for a person's fresh code). The two processes hold no key of the agents', of the forensic evidence or of the orders, and write in no other service's schema.
- **§8 Storage layer, assets at risk**, add, in PostgreSQL: the schema `ai`, with pieces of command lines and names, 365 days at most, and longer in a backup, as ADR-0020 has it.
- **§9 Dashboard**, add: the form that turns a function on names the recipient, the model, what leaves and what the vendor may do with it.
- **New risks.**
  - **R22 — What the filter leaves still says something.** The kind of programs a company runs, how many, at what hours, that something serious is being investigated, and the shape of an unknown text: its length in steps and its kind. Each text goes under the client's own account, so the vendor knows whose it is. Destination: accepted; a client that cannot accept it leaves the AI off or runs its own Clef.
  - **R23 — A vendor keeps more than it says.** The client depends on the vendor's contract. Clef-flash at OVHcloud is under a contract that stores nothing. **Mistral 5, while it is in preview, may be kept by Mistral and used to train its models, under a licence that does not end**, and no zero retention applies. Destination: Mistral 5's general availability, and before it the client's choice of Mistral Large 4.
  - **R24 — A flood that costs money.** Someone who makes a computer produce acts that are all different, or a compromised api that asks for investigations, makes the client pay for each: there is no ceiling, by Manuel's choice of 2026-12-26. Destination: accepted; the notice by amount, and the limit of the client's own account where the vendor has one.
  - **R25 — The model is wrong.** It rates an attack as low, or explains a case that did not happen so. A person can believe it. Destination: the evaluation of each version, with its figures published to the client; the rules, which do not depend on it.
  - **R26 — The vendors' keys are in clear in `.env`**, as the mail relay's password is. Whoever reads them spends the client's money; they open no event, since the vendors keep none to read, Mistral's 30 days without zero retention and its preview aside. Destination: the vault this document reserves for a later SPEC.
  - **R27 — A compromised reader can write in the list's words.** What it hides there reaches the vendor and nobody else, at the sender's rate. Destination: accepted; the sender's own bound of texts an hour, and its log on the host, which the reader does not touch.
- **The Amendment 2026-12-25, the third, *A compromised api reads neither*,** stands for the events: the api's view has no command line. It reads now with this: it reads the pieces of a command line that an analyst is shown, in an investigation or in a copy of what was sent, and those copies can be of an event that nobody investigated.
- **Threats explicitly accepted in MVP**, add:
  - **Events leave the client's server, filtered,** in an installation that turned the AI on.
  - **R22, R24, R25 and R27,** as above; **and R23's Mistral 5 in preview**, for a client that turned it on after reading so.

**Effect on other sections.** R6 is not widened: the AI is not in ingest. R3 stays closed, read: in the schema `ai` the api also reads the results and adds switches, prices, amounts and requests, and changes none (ADR-0022's Amendment 2026-12-26). The Amendment 2026-12-15's *The webhook's receiver is a third party* stands beside this one. *Out of scope* stands.

## Amendment 2026-12-26, the second (SPEC-037): what E15 read of an isolation, and WSL turned off

**Status.** Proposed by Claude Code and ratified by Manuel on 2026-12-26 ("Si"). It goes with ADR-0023's
Amendment 2026-12-26 and with those of SPEC-037 and SPEC-024 of the same date. It corrects R21 of the
Amendment 2026-12-25 (SPEC-037) and adds to its accepted threats. What it says of WSL turned off is
what SPEC-037's code brings: until it lands, WSL with mirrored networking is not cut. The threat
model remains `Accepted`.

**Context.** R21 left two things for E15 to read on a real machine: WSL with its mirrored networking,
and what the start of Windows lets through. E15 was run on PE on 2026-12-26
(`docs/product/validation-plan.md`, *Results of the lab of 2026-12-26*).

**The amendment.**

- **R21, two sentences corrected.**
  - "WSL with its mirrored networking is not read yet: the form of an isolation names it" reads:
    **WSL with its mirrored networking was read, and the filters do not cut it.** Any user of the
    host can choose that networking, so an attacker with a user's rights can too. It is closed by
    turning WSL off while the isolation lasts, whatever its network is, with Microsoft's own policy
    (SPEC-037's Amendment 2026-12-26). A host where that policy is not set to off, or where WSL's
    machine still runs, reads *Partly isolated*, never *Isolated*.
  - "what the start of Windows lets through before its filtering is read on a real machine (E15), not
    proved" reads: **what the start of Windows lets through before its filtering is still not read.**
    On PE the Wi-Fi was down until Windows had run about 16 seconds, so that restart shows
    nothing of it. Once the Wi-Fi was up, PE was cut, before anyone signed in. A computer with a
    cable, whose network is up sooner, was not read.
- **R21, what this leaves open,** add:
  - WSL's own containers (WSL 3), which have a policy of their own, and the WSL that comes inside
    Windows without the Store's package: neither was read. The second reads *Partly isolated* while
    its machine runs.
  - A distribution of WSL 1, which has no machine for the agent to see. The one that was read, on a
    hosted runner, ended with the policy. Where one did not, the host would read *Isolated*.
  - What mirrored WSL sends between the filters and its end: under a second in the six rounds read on
    hosted runners. WSL's own waits allow a minute and a half and more, and until it ends the host
    reads *Partly isolated*.
  - A host whose server runs on the host itself or on a machine behind it. WSL is left alone there,
    and it reads *Partly isolated* unless WSL was off already. No supported deployment puts the
    server in the host's WSL; someone who controls the DNS and runs a program on the
    host can make it look so, and the state says it.
  - An administrator of the host, or a management policy, that allows WSL again: *Partly isolated*.
  - The other way round, WSL that stays off after a release: where the local release or the setup came
    while the agent's write was still on its way. It harms the user, not the isolation, and the
    runbook's command ends it.
- **§1 Agent, Tampering**, add: *the agent changes a policy of Windows.* It writes one value,
  `AllowWSL`, while the isolation lasts, and keeps what was there where only SYSTEM and the
  Administrators can write. Users can read that record: it says that the host is isolated, which
  they can see. A user can change neither. An administrator can change both, as they can lift the
  isolation. To see whether WSL's machine ended, it reads the names of the processes that run, and
  whose that machine is; it keeps and sends none.
- **Threats explicitly accepted in MVP**, add to the Amendment 2026-12-25 (SPEC-037):
  - *An order can harm the business*, add: **an isolation ends every Linux system of the host's
    users, with what they had not saved, and Docker Desktop when it runs on WSL.** The form says so.
    Whoever can order an isolation can cause it, a compromised api included.
  - **An isolation destroys evidence.** What an attacker had in the memory of WSL's machine is lost.
    Its disk stays. An investigation that needs the memory takes it first, with the network open.
  - **A removal of the agent that runs none of our code leaves WSL off** on a host that was isolated,
    until an administrator removes the value with the runbook's command, or an agent installed again
    gives it back, when it is released or uninstalled with its setup. The host's own network comes
    back at the next start of Windows, as before.
  - Manuel's "Si" of 2026-12-26 to this amendment is their acceptance.

**Effect on other sections.** R21 stays open: the names asked of the host's resolvers, a machine
bridged to the network, a kernel driver, another product's filters and the machines with an address
set by hand stand as they were. *An administrator of the host lifts its isolation* stands. No data
about people is added.

## Amendment 2026-12-26, the third (SPEC-039): ingest runs the function that deletes what the AI kept

**Status.** Proposed by Claude Code on 2026-12-26, with SPEC-039, on Manuel's decision of that day that what the AI kept is deleted some time after its key is removed, and with a notice. Manuel ratified it the same day ("Sigo tu recomendación").

**The amendment.**

- **R3**, read: in the schema `ai`, ingest reads the notices and runs one function, which deletes what is past its end and nothing else; it changes no row there in any other way. The AI's runtime role deletes nothing (ADR-0022's Amendment 2026-12-26, the second). R3 stays closed.
- **R6** is not widened. The function takes no argument and returns only counts, so a compromised ingest reads nothing by it and deletes nothing early.
- **§8 Storage layer.** The pieces of command lines and the names in the schema `ai` stay at most 365 days also when the client removes the AI's key: 30 days more at most, whichever ends first.

**Effect on other sections.** R22 to R27 stand as they are. R27's compromised reader loses the right to delete.

## Amendment 2026-12-29 (SPEC-041): people see command lines, and the api can read them

**Status.** Proposed by Claude Code on 2026-12-29, with the amendments of ADR-0020 and ADR-0015 of that date; ratified by Manuel the same day, in chat: "sí a los tres cambios", the three being this and the two that go with it. It is
also his acceptance of what it lists as accepted. What it states as built is what SPEC-041's code
brings: until that lands, nothing here changes. The threat model remains `Accepted`.

**The amendment.**

- **§8, *A compromised api reads neither*** (Amendment 2026-12-25, the third) reads: **a compromised api reads the command
  lines, and not the users.** Through a second view, made as the first, it reads the line and the three markers of every
  process start the store keeps: a year of them, at once, with no audit row and, if it hides its queries, none in
  ClickHouse's log. `process_user_uid` and `subject_user_sid` stay out of both views, and it still changes no row and no
  time-to-live. "No surface shows the two fields yet" ends for the line.
- **The Amendment 2026-12-26 (ADR-0024),** where it says that a compromised api does not read "the events' command lines",
  and that "the api's view has no command line", reads with this.
- **§8 Storage layer** (Amendment 2026-10-15), updated in place by the commit that lands the code: `cg_api` is read-only on
  two views of `cges_events`, one of its rows without the command line and one of the lines of process starts.
- **The sentence on which reads write an audit row,** kept current in place, gains the three readings of command lines,
  with that commit.
- **§3 cg-api, Information Disclosure,** add: *a user of the client reads command lines.* An analyst or an admin, asking for
  an alert's, an incident's or an event's, 60 times a minute at most. Each reading is recorded before it is sent, and what
  is recorded has no line. A viewer is refused.
- **§9 Dashboard, Tampering,** add: *a line written to deceive who reads it.* It is shown as text, with each hidden or
  reordering character as its code. The copy is exact, so it can harm when pasted in a console; the page says so.
- **R13,** read: the leg between the dashboard and the api also carries command lines.
- **Threats explicitly accepted in MVP,** add:
  - **A compromised api takes every command line the store keeps,** with the secrets the agent did not know. No quota that
    leaves the analysts working bounds it (SPEC-041 §Security considerations).
  - **An analyst or an admin reads what others ran without a case that calls for it.** The record shows it afterwards;
    nothing stops it.

**Effect on other sections.** None but those two sentences is restated. The email and the webhook carry no line, as before.

## Amendment 2026-12-31 (ADR-0025): the agent on Linux, its account, its key and what it does not see

**Status.** Proposed by Claude Code on 2026-12-31, with ADR-0025 and the amendments that come with it, and
ratified by Manuel the same day ("Sí, a las 8", the eight being ADR-0025's Open questions). What it states as
built is what the code of that agent brings: until it lands there is no agent for Linux, and nothing here changes. The
threat model remains `Accepted`.

**Context.** §1 was written for Windows, and defers the key's storage on Linux. ADR-0025 is an agent for Linux servers. It
says that the server is alive, and it tells, from the system's journal, who entered by SSH and who used sudo. It takes no
orders, and it sees no program start, no connection and no file.

**The amendment.**

- **§1 Agent, trust boundary**, add: on Linux the agent runs as an account that is only its own, which nobody signs in as,
  with no capability at all. The one thing it is given is the group that reads the journal (ADR-0025 §5). "Holds private
  key material in OS-protected storage" is Windows': on Linux the key is in a file, and not in storage that the system
  protects.
- **§1, Spoofing**: "mitigated by OS-protected key storage; not mitigated against root-level local compromise" reads, on
  Linux: mitigated by the file's mode, against another ordinary account of the server; not mitigated against root nor
  against the others that R28 names, a list wider than root alone.
- **§1, assets at risk**, add, on Linux: the journal, which holds what every service writes, and some write what they
  should not. The agent asks for a part of it and could read it all.
- **§1, Information Disclosure**: "Linux and macOS keyring deferred per ADR-0002 Rule 2" reads: on Linux the key is a file
  with mode `0600` in a folder `0700`, on the server's disk and not encrypted (ADR-0025 §6). That protects it from another
  ordinary account of the server, and from a program in a container that does not share the folder. R28 says from whom
  it does not. macOS's keychain stays deferred.
- **§1, Information Disclosure**, add: *a password typed where a name goes.* It happens at SSH and at sudo. The agent
  withholds the name of an account that does not exist, and the account that somebody asks sudo for when the server does
  not have it. It never sends the command given to sudo, which can hold a password: the command stands in the line that
  the agent reads, and is dropped in its memory (ADR-0025 §3).
- **§1, Tampering**, add: *a line forged in the journal.* Any local user can write one that says it is `sshd`'s or
  `sudo`'s. A line counts by the user that the kernel gives it, which was false in no try on the two systems, and by its
  program's path, which helps and does not prove; never by its own name. So one of `sshd`'s takes root to forge, and one
  of sudo's speaks only of whoever forged it. One that does not pass is counted and not sent (ADR-0025 §2).
- **§1, Elevation of Privilege**, add: on Linux, whoever finds a fault in the agent gets the journal and the agent's key,
  and not the server.
- **§1, not mitigated**, add, on Linux (R29):
  - *What an attack on a web page does.* Somebody who gets in through the application, without SSH or sudo, is not seen.
  - *A refusal by sudo-rs of somebody whom its rules do not let use it, or of an account that does not exist.* It leaves no
    trace that the agent can read.
  - *A refused key of an account that exists.* It is not told as a refusal unless every try of the connection is spent. On
    a server that takes keys alone, tries at `root` or at any other real account are hardly seen.
  - *A local user and its own lines.* It can hide its own use of sudo, classic or sudo-rs, and can forge one that speaks of
    itself. It can make the journal drop its lines by writing too many at once, which the journal does not always say. All
    of it was done on 2026-12-31, on a machine of each system (ADR-0025 Context 5).
  - *An account of a directory* (LDAP, SSSD). It is told by half, the name without the number or the number without the
    name, and is withheld when it is the one that somebody turns into.
  - *`sshd` inside a container.* It does not usually write in the server's journal, and is then not seen.
  - *Logons while the agent is stopped.* They are lost.
- **R11**, read: a logon of Linux holds the account's name and number, for SSH the address it came from, and for sudo the
  account it turned into. A viewer reads the number alone (ADR-0015 Amendment 2026-12-31). A server on the Internet has
  refused logons all day, and each is a row with an address, for the period of its class. How many is not measured.
- **R18**, read: on Linux it does not take the disk's image. A copy of the agent's files alone carries its identity (R28).
- **New risks.**
  - **R28 — On Linux the agent's key is in clear on the server's disk.** Root reads it. So does whoever may give orders to
    Docker, which is the same as root; whoever has a backup, a snapshot or an image of the disk; whoever hosts the machine;
    and whoever takes over the agent's own process. Any of them can copy it and speak as that server until it is revoked.
    Encrypting it would not change that: on a machine with no TPM, the key that opens it stays on the same disk. What
    limits the damage: each server has a key of its own, which opens nothing on the other servers nor in the dashboard; it
    is renewed; a revocation stops it at once; and a copy used beside the original is marked (SPEC-025). Destination:
    ADR-0025 Open question 4, reopened by machines that have a TPM.
  - **R29 — A Linux server is watched in part.** What the list above names is not seen, or not whole: a server can be
    taken while its page shows nothing. Destination: for programs and connections, the test and the ADR of ADR-0025 §10;
    for the rest, accepted.
- **Threats explicitly accepted in MVP**, add:
  - **R28 and R29,** as above.
  - Manuel's ratification of this amendment is their acceptance.
- **References**, add: ADR-0025.

**Effect on other sections.** The accepted *Root-level local compromise* stands, and on Linux root is also whoever may give
orders to Docker. *An agent kept alive but blinded* (Amendment 2026-12-18) and *A forged goodbye* (Amendment 2026-12-25, the
second) stand, for whoever has root on a Linux server. R20 and R21 do not reach it, since it takes no orders. *Out of
scope*'s line on build dependencies stands, with the target and the C compiler that building the package gains (ADR-0025
§7). What the Amendment 2026-10-15 says of the agent as built, and of a logon's fields, gains Linux's half in place, by the
commit that lands the code it describes.

## References

- [ADR-0001](../adr/0001-monorepo-layout.md) — Monorepo layout (defines components in scope)
- [ADR-0002](../adr/0002-language-per-component.md) — Language per component (Rust memory safety mitigates Elevation of Privilege in the agent; TypeScript, Fastify and Zod for the API in its language table)
- [ADR-0003](../adr/0003-polyglot-storage.md) — Polyglot storage (retention table for logs, MinIO immutability, Redis ephemeral with anti-replay nonces)
- [ADR-0004](../adr/0004-agent-server-protocol.md) — Agent-Server secure protocol (mitigates many agent and ingest threats)
- [ADR-0005](../adr/0005-detection-rules-and-ml-in-parallel.md) — Detection rules and ML in parallel (reversibility classes mitigate Tampering and Elevation via SOAR)
- [ADR-0015](../adr/0015-readonly-clickhouse-reader-in-api.md) — The api's ClickHouse reader, read-only in use (cited by the Amendment 2026-10-13), and the explorer's search (the Amendment 2026-12-15)
- [ADR-0016](../adr/0016-forensic-evidence-hash-chain.md) — The forensic evidence and its seal; connections and logons in it (cited by the Amendment 2026-12-15)
- [ADR-0017](../adr/0017-incident-email-notification.md) — The incident notification; its webhook (cited by the Amendment 2026-12-15)
- [ADR-0019](../adr/0019-cges-authentication-v0-1.md) — Logons of class 3002 and their retention (cited by the Amendment 2026-12-15)
- [ADR-0020](../adr/0020-process-command-line-and-user.md) — Process command line and user (the assets and mitigations of the Amendment 2026-10-13)
- [ADR-0021](../adr/0021-soar-mvp-playbook-executor.md) — SOAR for the MVP, in-process in cg-ingest (the trust boundary and mitigations of the Amendment 2026-10-14)
- [ADR-0009](../adr/0009-event-delivery-and-buffer.md), [ADR-0010](../adr/0010-agent-privilege-model-mvp.md), [ADR-0012](../adr/0012-normalize-before-correlate-pipeline.md) — the agent's in-memory buffer, its privilege model, the in-process detection (cited by the Amendment 2026-10-15)
- [ADR-0025](../adr/0025-linux-agent.md) — The agent for Linux: its account, its key and what it reads (the Amendment 2026-12-31)
- [SPEC-024](../specs/SPEC-024-agent-installer-service.md) — the agent's installer and service (cited by the Amendment 2026-11-03)
- [Foundational Blueprint](../product/blueprint.md) — §7 (protocol), §10 (RBAC roles), §17 (non-goals)
