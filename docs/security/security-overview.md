# Security overview

**Status:** written at commit `39e98c4` (`main`, 2026-12-15) and true of the code and the accepted
ADRs, SPECs and threat model at that commit, its lines on detection, the suppressions, the
explorer, the overview and the webhook restated with v1's code (SPEC-030 to SPEC-033, SPEC-014's
Amendment 2026-12-15), its lines on the orders to an agent with SPEC-037's, its lines on the
command line and the user of a process with SPEC-021's and SPEC-041's, its lines on the AI triage
with SPEC-039's, and its lines on the agent of a Linux server with SPEC-043's; a later commit can make a line untrue. No release has
been published: the release-tag freeze is active (`docs/security/release-protection.md:9-39`).
Lines marked **[Owner]** wait for Manuel's decision, and lines marked **[Counsel]** for his
lawyer's reading. It is a summary for a buyer's security lead: the authority is the
[threat model](threat-model.md), its amendments and the ADRs it cites, and where this summary and
they differ, they win.

## What the product is

CyberGuard is a self-hosted SOC/XDR platform with two parts:

- **The agent**, `cg-agent`, a Rust program that runs on Windows endpoints as the service
  `CyberGuardAgent`, under LocalSystem (`docs/specs/SPEC-024-agent-installer-service.md:144-152`),
  installed by a setup, `cyberguard-agent-<version>-x64-setup.exe`, that carries an MSI and the
  setup's own elevated helper, `cg-setup` (`docs/operations/install.md:72-83`). On a Linux server it is the service `cg-agent`, which says that the server is alive and tells who enters by SSH and who uses sudo, installed by a package, `cyberguard-agent_<version>_amd64.deb` ([ADR-0025](../adr/0025-linux-agent.md); [linux-agent.md](../operations/linux-agent.md)).
- **The server**, a Docker Compose bundle on one Linux host
  (`docs/adr/0022-single-node-production-deployment.md:27-29`): a TLS reverse proxy (Caddy), the
  Next.js dashboard, the `api` and `ingest` services (TypeScript), PostgreSQL, ClickHouse and
  Valkey. Ingest holds the agents' listeners, the internal CA, detection over processes,
  connections and logons, incidents, email and webhook notification and the SOAR playbook runner,
  and hands each agent the orders meant for it;
  the api holds human authentication, the read API, the event explorer, the triage and user
  management, the rules' states and the alerts' suppressions, the overview and its period report,
  the forensic export and report, and the orders to the agents with the key that signs them (`docs/security/threat-model.md:280-286`).
  A fifth image, `ai`, holds the AI triage, which is off as installed ([The AI triage](#the-ai-triage)).

The data the agent collects and the server keeps is in [data-inventory.md](data-inventory.md).

## Trust boundaries

| Boundary | Who is on each side | What protects it |
|---|---|---|
| Endpoint to server | The agent on a client endpoint; ingest's two published ports, enrollment (8444) and heartbeats (8443) | TLS 1.3 with the agent's configured trust anchor; mutual TLS with a per-agent certificate for heartbeats; an Ed25519 signature on each envelope; replay protection (below); on each order an answer carries, the signature of the api's command key, which the agent checks for itself |
| Browser to server | Users' browsers; the proxy on 443, with 80 redirecting | HTTPS with the operator's certificate and HSTS; the proxy forwards to the dashboard alone (`docs/adr/0022-single-node-production-deployment.md:35-38`) |
| Dashboard to api | Two containers on the internal `app` network | Plain HTTP on a network no packet leaves the host by (open risk R13, below) |
| Services to stores | Ingest and the api; Postgres, ClickHouse and Valkey on the internal `data` network | A credential per service, scoped to what its code uses (below); no TLS on the host's internal networks (`docs/adr/0022-single-node-production-deployment.md:44`) |
| Server to outside | Ingest, on the `agents` network, and the proxy, on `public`: as installed, the two networks with a route off the host | Ingest's code connects out only to the operator's SMTP relay and webhook receiver, the receiver over HTTPS with its certificate verified, no redirect followed and no proxy; the proxy's outbound requests are below. The api, the dashboard and the stores are on internal networks alone and have no egress (`docs/adr/0022-single-node-production-deployment.md:42-43`; `deploy/docker/docker-compose.yml:429-446`) |
| Server to an AI vendor | The AI's sender, on `ai-net`, which exists only with a key of the operator's; the vendor that the client chose | HTTPS to the one address of `.env`, with its certificate checked, no redirect and no proxy. The sender has no route to the stores and no event: it gets filtered texts from the reader, which has no route off the host, and checks each again. Nothing passes while the triage is off, and in this version it cannot be turned on ([The AI triage](#the-ai-triage)) |
| Host administration | Root on the server host, or anyone who can use its Docker daemon | Trusted: such a person holds every secret. The threat model accepts the insider at server-administrator level (`docs/security/threat-model.md:220`). |
| Endpoint administration | Elevated administrators and SYSTEM on an endpoint; root on a Linux server, and whoever may give orders to its Docker, which is the same | Trusted: "elevated administrative maintenance ... is not a threat boundary" (`docs/specs/SPEC-024-agent-installer-service.md:106-107`) |

The production compose publishes only the proxy's ports and ingest's agent ports
(`docs/adr/0022-single-node-production-deployment.md:150`).

The bundle does not filter egress: it sets no firewall rule (`docs/operations/install.md:54`),
and the `agents` and `public` networks let ingest's and the proxy's containers open any
connection the host routes. Limiting ingest to the relay and the webhook's receiver, and the proxy to nothing or to its
certificate's OCSP responder, is the host's firewall. The proxy runs Caddy, a third-party
program. With its internal CA it issues the certificate itself and asks no one outside. With a provided certificate
that names an OCSP responder, Caddy's documented default is to fetch a response from the
certificate's issuer and staple it, and the Caddyfile leaves that default
(`deploy/docker/proxy/Caddyfile:4-18`); that request goes to the issuer, not to the vendor. No
test of the repository reads the proxy's outbound traffic.

## Agent identity

| Step | What happens | Basis |
|---|---|---|
| Token | An admin on the dashboard, or an operator with the host's command, issues an opaque 256-bit token. The server keeps its SHA-256 alone. A token is single-use for 15 minutes, or, issued by an admin, up to 1000 uses for up to 7 days, withdrawable. The database refuses a token beyond those bounds. | `docs/adr/0004-agent-server-protocol.md:207`; `services/ingest/src/db/migrations/0010_agent_certificates.ts:34-35`, `:89-93` |
| Enrollment | Over TLS 1.3 only, trusting the configured anchor alone, never the public web roots. The agent generates its Ed25519 key pair on the endpoint and sends the public key; the private key never leaves the endpoint. The server checks the token's hash, scope, org, uses, withdrawal and expiry under a row lock before the CA signs anything. | `docs/adr/0004-agent-server-protocol.md:197`, `:207-208`; `docs/adr/0022-single-node-production-deployment.md:155` |
| Rate limit | Once ten enrollments from one address have been refused for their tokens within 15 minutes, that address is refused for 15 minutes | `docs/operations/install.md:342`; `services/ingest/src/rate-limit.ts:9-11`; `services/ingest/src/routes/enroll.ts:52-61`, the one place a failure is counted |
| Certificate | X.509, `CN` = the agent's id, 90 days, never past the CA's end | `docs/adr/0004-agent-server-protocol.md:209` |
| Key custody | DPAPI at machine scope; the identity directory SYSTEM's alone with a protected DACL, written so from its creation. On a Linux server, a file that the agent's own account alone reads, `0600` in a folder `0700`, made so and **not encrypted** (R28) | `agent/cg-agent/src/secure_storage.rs:55-89`; `docs/security/threat-model.md:292`; `docs/specs/SPEC-024-agent-installer-service.md:99`; ADR-0025 §6 |
| Each heartbeat | Mutual TLS; the envelope's agent id equals the certificate's `CN`; the agent is not revoked; the certificate is the agent's or its pending one; the send time is within 5 minutes of the server's clock; the nonce is new (kept 10 minutes in Valkey); the Ed25519 signature over the JCS-canonical envelope verifies | `docs/adr/0004-agent-server-protocol.md:63-69`, `:211`; `services/ingest/src/agent-request.ts:18-21`, `:285-294`; `agent/cg-agent/src/canonical.rs:1-3` |
| Renewal | From 45 days before the end, the agent sends a new public key, signed by its current key and by the new one. The old certificate stops being accepted at the first accepted request under the new one. | `docs/adr/0004-agent-server-protocol.md:208`, `:210`; `agent/cg-agent/src/renewal.rs:31` |
| Revocation | An admin revokes an agent on the dashboard with a reason; the revocation is write-once in the database, checked on every request, and refuses every endpoint holding that key | `docs/adr/0004-agent-server-protocol.md:211`; `docs/operations/agent-identity.md:61-71` |
| A copied identity | Ingest flags an agent whose requests present another of its certificates, or whose heartbeats come from two processes in turn; it writes no alert and revokes nothing; the operator decides | `docs/adr/0004-agent-server-protocol.md:214`; `docs/operations/agent-identity.md:77-86` |

- The TLS listeners and the agent both restrict TLS to version 1.3 and the two suites
  `TLS_AES_256_GCM_SHA384` and `TLS_CHACHA20_POLY1305_SHA256` (`agent/cg-agent/src/tls.rs:30-50`,
  `:75-76`; `services/ingest/src/server.ts:23`, `:145-146`). The heartbeat listener requires and
  verifies a client certificate (`services/ingest/src/server.ts:171-172`).
- A signature is verified and not stored, and the sequence number is informational only, so a
  stored event is not evidence non-repudiable against the agent's key
  (`docs/security/threat-model.md:295`).
- The agent sets each event's time, with no bound against its arrival (open risk R9).

## Privilege model

- **The agent's service runs as LocalSystem** (`docs/specs/SPEC-024-agent-installer-service.md:144-152`),
  because opening its kernel ETW sessions needs an elevated token
  (`docs/adr/0010-agent-privilege-model-mvp.md:22-26`). Only SYSTEM and elevated Administrators may
  change, start, stop or delete the service. **On a Linux server it runs as an account of its own, with no capability,** which nobody signs in as and which is given the group that reads the journal and nothing else; it refuses to run as root. Its unit leaves the system read-only to it but for its own folder (ADR-0025 §5; SPEC-043 §Operational §7).
- **The agent takes three orders and no other**, and on a Linux server none (ADR-0025 §8): isolate its host, release it, end one process
  (`agent/cg-agent/src/response/command.rs`; [ADR-0023](../adr/0023-response-channel-v1-1.md)). It
  opens every connection itself and nothing listens on the endpoint: an order comes in the answer to
  its own request. An order holds typed values, never a command line, a path to run or code: there is
  no remote shell, file retrieval or script execution.
  - **Off by default.** An agent takes orders only once its endpoint's administrator gives it the
    server's public command key, with the setup. No message from the server changes that key.
  - **A person gives each one**, an admin or an analyst, with a fresh code of their authenticator. A
    playbook gives none: its isolation step runs in dry-run only.
  - **Each is signed by the api's command key** and checked on the endpoint: the signature, the agent
    it is for, its 15 minutes of life, a sequence that only grows, and its form. Neither ingest nor
    whoever holds the CA's key can make one. The agent records it before it acts, so it acts once.
  - **An isolation** blocks the host's traffic with Windows' own filtering but for the agent's connection to
    its server, turns WSL off with Microsoft's policy, and lasts through a restart. The agent undoes it when
    no answer of the server comes in its first 5 minutes; after that, only an order or an administrator of the
    host lifts it, with `cg-agent.exe --release-isolation`. It is not a physical disconnection (R21, below).
  - **An end of a process** checks the process's creation time and image first, and refuses one that
    Windows marks critical, `lsass.exe` and the agent itself; Windows refuses a protected one, such as
    an antivirus.
  - What an analyst does with them, and what they do not do, is in
    [response.md](../operations/response.md).
- **The setup's helper, `cg-setup`,** runs elevated and enables no privilege
  (`docs/security/threat-model.md:401`). The setup and the MSI never take the token on a command
  line, in an MSI property or in the environment
  (`docs/specs/SPEC-024-agent-installer-service.md:129-131`).
- **The server's containers** for ingest, the api, the dashboard and the proxy run as non-root
  users, read-only, with every Linux capability dropped and `no-new-privileges`; the stores run
  their publishers' images, unprivileged, without `NET_RAW`
  (`docs/adr/0022-single-node-production-deployment.md:60-62`). The detection rules and playbooks
  are files of the ingest image the process cannot write; an admin disables a rule, or suppresses
  its alerts for up to 90 days, for the org through the api, each change recorded in the audit
  log and in the owner's history.
- **The stores**: each service has its own credential in each store. In Postgres an owner role
  migrates and a runtime role holds, table by table and column by column, the rights its code
  uses; no runtime role may delete a row; the api's runtime role cannot change or delete an
  audit row; in ClickHouse the api's user reads two views and not the table: one of the rows of process, connection and logon
  events, with only the columns its queries name, and one of the command lines of process starts, which the api
  reads for an analyst or an admin who asks, each reading recorded (SPEC-041); neither has the SID of a process's user (SPEC-021 §Data contracts §7); each query the api sends runs within 300 s, and it writes nothing; in Valkey each service reaches only its own
  key prefixes, and the default user is off
  (`docs/adr/0022-single-node-production-deployment.md:48-50`, `:189-196`;
  `deploy/docker/clickhouse/initdb/10-users.sh:42-81`, `:133-159`).

## Secrets custody

- **The server's secrets** (every store password and the four passphrases) are generated by
  `setup.sh`, 32 bytes from `/dev/urandom` each, into `.env`, mode `0600`, owned by root. The
  bundle carries no secret and no default for one (`docs/operations/configuration.md:272`;
  `docs/adr/0022-single-node-production-deployment.md:54-56`, `:153`).
- **Keys at rest in Postgres**: the CA's private key, the forensic signing key, the command key
  and the users' TOTP
  secrets are sealed in the services' own processes with AES-256-GCM, under keys derived by scrypt
  from passphrases of `.env`; Postgres never receives a passphrase, a key or a plaintext secret
  (SPEC-028; `services/api/src/sealed.ts:10-22`, `:48-50`; threat model R10 closed,
  `docs/security/threat-model.md:974-976`).
- **Stored as hashes only**: passwords (Argon2id), enrollment tokens and invitation tokens
  (SHA-256) (`services/api/src/auth/password.ts:9-11`; `docs/operations/data-protection.md:212`,
  `:150`).
- **`.env` is the master secret**: whoever holds it with a backup can decrypt the backup and the
  keys inside it (`docs/operations/backup-and-restore.md:24-30`).
- **No rotation of generated secrets.** The bundle has no procedure that rotates a store password
  or a passphrase after the first start (`docs/operations/configuration.md:274-279`). The remedy
  for a leaked `.env` is a new installation
  ([product-incident-response.md](product-incident-response.md)).
  The secrets that come from outside, the SMTP password, the webhook's URL, a credential since the
  common receivers carry theirs in its path and which ingest writes to no log, and the TLS keys,
  are the operator's to change (`docs/operations/configuration.md:458-511`).
- **Not encrypted by CyberGuard**: the stores' volumes, the container logs and `.env` itself.
  Disk encryption is the operator's (`docs/operations/data-protection.md:339-345`). The threat
  model accepts at-rest encryption at the storage layer as operational
  (`docs/security/threat-model.md:219`).
- **On the endpoint**: the agent's key is sealed with DPAPI at machine scope, so a copy of the
  system volume unseals it; the system volume's encryption, such as BitLocker, is the deployment's
  control (R18, `docs/security/threat-model.md:643-653`). On a Linux server the key is in a file that is not encrypted, which root reads, and so does whoever has a backup, a snapshot or an image of the disk, or hosts the machine; a revocation stops it at once (R28). The server's public command key, which
  decides whose orders the agent takes, is in `response.json`, which SYSTEM alone reads and writes.
- **[Owner]** No vault or HSM integration exists; the threat model reserves it for a later SPEC
  (`docs/security/threat-model.md:200`), and an HSM-backed CA is deferred
  (`docs/security/threat-model.md:215`).

## Cryptography

| Use | Algorithm | Where |
|---|---|---|
| Agent identity, envelope signatures, renewal proofs | Ed25519 | `agent/cg-agent/src/crypto.rs:1-5`; `agent/cg-agent/src/signing.rs:3`, `:10` |
| Orders to an agent | Ed25519 by the api's command key, over the order's JCS form, against the public key the endpoint's administrator gave the agent | `services/api/src/response/command.ts`; `agent/cg-agent/src/response/command.rs` |
| Internal CA, agent certificates, ingest's own server certificate | Ed25519 X.509, the CA a 10-year root with no intermediate and no scheduled rotation | `services/ingest/src/ca.ts:20-23`; `docs/adr/0004-agent-server-protocol.md:213` |
| Agent to ingest | TLS 1.3 only, two AEAD suites | `agent/cg-agent/src/tls.rs:30-50`; `services/ingest/src/server.ts:23` |
| Canonical form of what is signed | JCS, RFC 8785 | `agent/cg-agent/src/canonical.rs:1-3` |
| Agent key at rest | DPAPI, machine scope; on a Linux server, none | `agent/cg-agent/src/secure_storage.rs:55-89`; ADR-0025 §6 |
| Passwords | Argon2id, the library's defaults, a random salt per password | `services/api/src/auth/password.ts:3-11` |
| Second factor | TOTP, RFC 6238, 30 s, 6 digits, one step of tolerance, each accepted code refused again for 90 s | `services/api/src/auth/totp.ts:5-9`; `docs/operations/data-protection.md:230` |
| Sessions | An opaque random token held server-side | `services/api/src/auth/session.ts:3-8` |
| Secrets in Postgres | AES-256-GCM, scrypt-derived keys (N 32768, r 8, p 1), one context per key | `services/api/src/sealed.ts:18-50`; `services/ingest/src/sealed.ts:37`, `:98` |
| Forensic evidence | A SHA-256 chain over the canonical timeline, its head signed with a dedicated Ed25519 key | `docs/adr/0016-forensic-evidence-hash-chain.md` §3, §5 |
| Backups | `gpg`, symmetric, AES256 | `deploy/docker/backup.sh:58-59` |
| Browser to proxy | HTTPS with the operator's certificate, HSTS | `docs/adr/0022-single-node-production-deployment.md:35-37` |

**[Owner]** No FIPS 140 validation is claimed for any module the product uses.

## People: authentication and roles

- **Local accounts only.** No SSO, OIDC or external identity provider
  (`docs/adr/0014-human-authentication-model.md:23-27`).
- **Password and TOTP on every sign-in** (`services/api/src/auth/schemas.ts:43`). A new password
  has 12 to 128 code points with at least one letter and one digit
  (`services/api/src/auth/schemas.ts:23-30`).
- **Accounts are created by invitation.** An admin creates a user; the user chooses the password
  and enrolls the TOTP factor through a link valid at most 72 hours; no route shows the secret to
  the admin. A reset is an invitation too (R14, `docs/security/threat-model.md:329`). Whoever
  holds an invitation before its user completes it, the admin who issued it among them, can take
  the account; the audit log and the user's lost access reveal it.
- **A fresh TOTP code for the acts that give someone an account or a role**: creating a user,
  inviting or resetting one, changing a role and enabling an account each take a code of the
  admin's own authenticator, accepted once, so a stolen admin session alone does none of them
  (SPEC-037 §Operational §2; `services/api/src/auth/service.ts`, `requireCode`). A refused code
  writes a `denied` row of the act. Disabling a user and withdrawing an invitation take none.
  Each order to an endpoint's agent, an isolation, a release or the end of a process, takes a code
  of whoever orders it, and turning the AI on takes one of the admin's, on the same count of refused
  codes.
- **Sessions** are opaque tokens in Valkey: 480 minutes idle and 24 hours at most, both settable
  lower (`services/api/src/auth/session.ts:21-22`; `docs/operations/configuration.md:222-229`). A
  role change, a disable, a reset or a password change deletes the user's sessions
  (`services/api/src/auth/service.ts:351-377`).
- **Cookies** `__Host-cgsess` and `__Host-cgcsrf`, `HttpOnly`, `Secure`, `SameSite=Strict`; every
  mutation also passes an origin check and a CSRF token; the dashboard sends a nonce-based Content
  Security Policy, `nosniff`, `Referrer-Policy: same-origin` and a `Permissions-Policy`
  (`docs/security/threat-model.md:310`).
- **Rate limits**: 5 failed sign-ins per account and 10 per address within 15 minutes; the TOTP
  confirmation, an invitation's two routes, the password change and the codes of the acts above
  (5 refused per user) are limited too
  (`services/api/src/auth/ratelimit.ts:11-13`; `docs/security/threat-model.md:301`). There is no
  progressive back-off.
- **Not built**: WebAuthn, per-org session policy, more than three roles, more than one org.

### Roles

Three fixed roles, enforced by the api on every route
(`docs/adr/0014-human-authentication-model.md:46-50`):

| Capability | viewer | analyst | admin | Route gate |
|---|---|---|---|---|
| Sign in, sign out, change own password | yes | yes | yes | `services/api/src/auth/routes.ts:61-104` |
| Read incidents, alerts, an incident's events and playbook records | yes | yes | yes | `services/api/src/read/routes.ts:68-110`, `:169`, `:183` |
| Search the org's events and read a host's timeline, each search recorded before it runs; a logon's user name and domain, and the account that a use of sudo turned into, withheld from a viewer, who cannot search by them | yes | yes | yes | `services/api/src/explore/routes.ts:141-149` |
| Read the rules with their states, the suppressions, and an alert's detail with its matched attributes; a logon's user name and a `user_name` condition withheld from a viewer | yes | yes | yes | `services/api/src/detection/routes.ts:50-58`, `:67-74`, `:103` |
| Read the overview, the ATT&CK coverage and the org's playbook executions; download the period report, which names no person | yes | yes | yes | `services/api/src/overview/routes.ts:30-56` |
| Read the command lines of an alert's or an incident's processes, or of one event, each reading recorded before it is sent | no | yes | yes | `services/api/src/command-lines/routes.ts` |
| Forensic export and PDF report | no | yes | yes | `services/api/src/read/routes.ts:40`, `:121-168` |
| Change an incident's status or assignee, an alert's status | no | yes | yes | `services/api/src/triage/routes.ts:34`, `:48-58` |
| Read agents, their host names, revocations and silences, and the agents of a silence's incident | no | yes | yes | `services/api/src/fleet/routes.ts:34`, `:68-78`, `:98-102` |
| Order an isolation, a release or the end of a process, each submission with a fresh code; read the orders | no | yes | yes | `services/api/src/response/routes.ts:28`, `:37-67` |
| See the AI's mark on an event | yes | yes | yes | `services/api/src/ai/routes.ts` |
| Read the AI's state and its counts of events not rated; ask for a copy of what was sent for one event and read one's own | no | yes | yes | `services/api/src/ai/routes.ts` |
| Turn the AI on, with a fresh code, or off; write its price and the amount of its notice; read, with the AI's state, the recipient in force, the price, the spending and who turned it on or off | no | no | yes | `services/api/src/ai/routes.ts` |
| Revoke an agent; mark its computer as always on or as not | no | no | yes | `services/api/src/fleet/routes.ts:80-96` |
| Issue, list and withdraw enrollment tokens | no | no | yes | `services/api/src/fleet/routes.ts:43-66` |
| Create users, change roles, disable, invite, reset | no | no | yes | `services/api/src/auth/routes.ts:118-217` |
| Read the audit log and the triage history | no | no | yes | `services/api/src/triage/routes.ts:60-70` |
| Create a suppression, change its expiry, revoke it; disable or enable a rule for the org; read the detection controls' history | no | no | yes | `services/api/src/detection/routes.ts:60-62`, `:75-77`, `:87-89`, `:93-95`, `:107-109` |

The first admin is created with a command on the server host (`docs/operations/install.md:301`).

## Audit

- `api.audit_log` records sign-ins and their failures, sign-outs, password and TOTP events,
  invitations, user creation, role and status changes, token issue and withdrawal, agent
  revocation and always-on marks, each order to an agent (its id and, for a process, its event's id, never the
  reason), triage changes, each forensic export and report (with the events signed, the chain
  head and the PDF's SHA-256), each period report (its dates and the PDF's SHA-256), each search
  of the explorer (its range and filters, before it runs), each creation, change of expiry and
  revocation of a suppression and each change of a rule's state (with no condition's value and no
  reason), each switch of the AI on or off (with the model and the version of the form, and the recipient that an admin
  accepted) and each price written for it, each copy of what the AI sent, when it is asked for and before it
  is given, each read of the audit view and of the detection controls' history, and requests
  refused for their role or CSRF token (`services/api/src/auth/audit.ts:1-10`;
  `docs/operations/data-protection.md:211`).
  Each row has the time, the acting user, the action, the target, the outcome, the request id and
  the client address where the action has them.
- **Append-only by grant** for the api's runtime role, which has `INSERT` and `SELECT` and no
  `UPDATE` or `DELETE` (`docs/security/threat-model.md:302`). The triage history and the
  detection controls' history are written by triggers and refuse change or deletion
  (`docs/operations/data-protection.md:214`, `:218`).
- **Limits.** The superuser and the owner roles can change or delete rows: there is no signed or
  external mirror of the audit log (`docs/security/threat-model.md:309`). A read writes no row,
  except the audit view's, the triage history's, the detection controls' history's, the
  explorer's searches, the copies of what the AI sent and the period report. A token issued with the host's command writes
  none (`docs/operations/install.md:338`). The log has no retention period. Copy suspicion on an
  agent raises a flag, not an alert.
- **Service logs** are each container's output, rotated at 10 MB, five files per container; a
  year's retention is the operator's log shipping (`docs/operations/configuration.md:557-563`).
  The product ships no SIEM forwarding of its own audit events. **[Owner]** whether to add one.

## The AI triage

A hosted model can mark each new act on an endpoint as low, medium or high
([ADR-0024](../adr/0024-ai-analyst-on-hosted-models.md), SPEC-038, SPEC-039). What leaves and what is kept,
datum by datum, is in [data-inventory.md](data-inventory.md#what-leaves-for-the-ai).

- **Off as installed.** Each version carries the record of its own evaluation. Without one that reaches the bar,
  the program that sends ends at its start and the api refuses the switch. No setting skips the check
  (SPEC-039 §Operational §13). This version's passed on 2026-12-31, at the limit, and three things come before a
  client turns it on ([ai-triage.md](../operations/ai-triage.md#before-it-is-turned-on)).
- **Then two keys.** The operator writes the vendor's address, model and key in `.env`; an admin turns it on for
  the organisation, with a fresh code, for that recipient, that model and that kind of data. A change of any of
  the three turns it off until an admin confirms again, even if what they had confirmed comes back.
- **A closed language leaves.** Each text is made of the words of a public list, of placeholders and of short
  numbers, or the event is not sent. A second program checks each one with nothing of the filter but the list.
- **Two containers.** The reader sees the events and has no route off the host; the sender has a route and sees
  no event. The vendor's key is in the sender's environment alone, in clear in `.env` as the relay's
  password is (R26).
- **Nothing depends on it.** It changes no alert, closes nothing and orders nothing, and detection does not wait
  for it. With its schema missing or failing, its own routes answer an error and no other changes.
- **What stays open**: what a filtered text still says (R22), what a vendor keeps beyond its contract (R23), a flood
  of different acts that costs money, with no ceiling (R24), a model that is wrong (R25), and a compromised reader
  that writes in the list's words (R27) (`docs/security/threat-model.md`, its Amendment 2026-12-26 (ADR-0024)).

## Forensic evidence

- An analyst or an admin requests an incident's export or PDF report. The export orders the
  events the incident's alerts cite by `(time, event_id)`, hashes each in its JCS form into a
  SHA-256 chain, and signs the head with the api's dedicated Ed25519 forensic key, never the CA's
  (`docs/adr/0016-forensic-evidence-hash-chain.md` §2, §3, §5).
- The operator records the forensic key's fingerprint outside CyberGuard at installation, and a
  verifier the product ships checks an export against it
  (`docs/adr/0022-single-node-production-deployment.md:78-80`;
  `docs/operations/forensic-verification.md:15`).
- **What it does not prove** (`docs/operations/forensic-verification.md:173`): the key signs what
  the stores hold when the export is requested, not what an agent captured. A compromised ingest
  could rewrite events before an export, which would then verify; this is accepted for the first
  release (R7, `docs/security/threat-model.md:927-931`). Evidence signed by the agent at capture
  comes after the MVP. The PDF itself is not signed; it transcribes the export's seal.

## Supply chain and release

| Control | State at this commit | Basis |
|---|---|---|
| Dependency audit | `pnpm audit` over production dependencies fails on moderate or worse, over every dependency on critical; `cargo audit` fails on any vulnerability; the Windows package's NuGet pins are checked against NuGet's feed; on each change and every Monday | `docs/security/dependency-review.md:11-40`; `.github/workflows/dependency-audit.yml:51-53` |
| Licences | The production pnpm dependencies, the agent's runtime crates and the setup's NuGet pins against an allowlist, in CI and in the release | `.github/scripts/check-licences.mjs`; `.github/workflows/release.yml:62-98` |
| Actions | Every third-party action of every workflow pinned by commit SHA | debt #113 closed (`docs/debts.md`, *Closed*) |
| Base images | Pinned by digest; the bundle names every image by digest | `docs/adr/0022-single-node-production-deployment.md:66`, `:154` |
| Images | Built in CI for linux/amd64 with BuildKit's SBOM and provenance attestations, pushed to GHCR, and attested | `.github/workflows/release.yml:10-12`, `:101-209` |
| Agent's assets | For Windows, the agent's executable, `cg-setup`, the MSI and the setup built on a pinned runner, checked against each other; for Linux, the package, built by one recipe in a container with the pinned toolchain; each attested, and listed with the other assets in `SHA256SUMS` | `.github/workflows/release.yml:211-313`, `:390`; `docs/security/threat-model.md:461`; SPEC-043 §Operational §10 |
| WiX | The tool and its packages pinned at one release and checked against recorded SHA-512 hashes before use | `docs/security/threat-model.md:463`, `:468`; `docs/security/dependency-review.md:104` |
| Third-party notices and corresponding source | In each image, in the MSI and the setup, and as release assets; the package for Linux carries its own notices | SPEC-029; SPEC-043 §Operational §10 |
| Release guard | A repository ruleset freezes version tags until the owner approves a release | `docs/security/release-protection.md:9-39` |
| Verification by the operator | `sha256sum` and `gh attestation verify` before installation | `docs/operations/install.md:92-107` |
| Code signing | **None.** The setup, the MSI and the executables are not Authenticode-signed; SmartScreen may warn, and the elevation prompt names no verified publisher | `docs/adr/0022-single-node-production-deployment.md:67`, `:167` |
| SBOM of the Windows assets and of the package for Linux | **None published** | `docs/specs/SPEC-029-third-party-notices-and-sources.md:54` |
| Protection of `main` | **None**: no branch protection or ruleset; the CI gate before `main` is a written procedure | debt #181 (`docs/debts.md`, *Open debts*) |

## Risks the owner has accepted

Each is in the threat model with its acceptance (*Threats explicitly accepted in MVP* and its
amendments). The main ones for a buyer:

| Risk | Where |
|---|---|
| Root, or an elevated administrator, on an endpoint defeats the agent's key custody; on a Linux server so does a copy of the disk or of the agent's files, since the key is in clear (R28) | `docs/security/threat-model.md:214`, `:655-674`, and its Amendment 2026-12-31 (ADR-0025) |
| A Linux server is watched in part (R29): an attack on a web application is not seen, sudo-rs writes nothing of whoever is not allowed to use it, a user can hide its own use of sudo, and what happens while the agent is stopped is lost. A server can be taken while its page shows nothing | `docs/security/threat-model.md`, its Amendment 2026-12-31 (ADR-0025); [linux-agent.md](../operations/linux-agent.md#its-limits) |
| One CA, a 10-year root with no scheduled rotation, in ingest's process; its compromise lets its holder pose as the server to agents anchored on it; the remedy is a new installation with every endpoint enrolled anew | `docs/security/threat-model.md:713`; `docs/operations/agent-identity.md:99-115` |
| A defect in ingest's listeners can reach the CA's key (R6), for the first release; the CA's separation comes before general availability | `docs/security/threat-model.md:916-926` |
| A compromised ingest can rewrite evidence before an export (R7) | `docs/security/threat-model.md:927-931` |
| What a compromised api can do through its rights: order every agent that was given its command key, to isolate its host or end its processes, with no user and no code; enroll agents within the tokens' caps, revoke agents, withdraw tokens, close or reassign incidents, read operators' activity; and, since v1, read every row of the three event classes outside the explorer's limits, and every command line the store keeps, a year of them, at once and with no record, but not the SID of a process's user; suppress every rule for 90 days at a time and disable every rule, each such change, and each order, kept in the owner's history | `docs/security/threat-model.md:740`, `:1246-1253`, `:1428-1431`, and its Amendment 2026-12-29 (SPEC-041) |
| A secret in a form the agent's closed list does not know leaves the endpoint inside a process's command line, as typed, and is kept 365 days on the client's server; a line can stay in an encrypted backup up to about 730 days after its arrival | `docs/security/threat-model.md`, its third Amendment 2026-12-25; `docs/operations/data-protection.md`, *Which secrets are not* |
| An admin silences detection within the record: a suppression keeps the alerts it applies to out of incidents, notifications and playbooks for up to 90 days, and a new one after it; a disabled rule evaluates nothing until enabled again; the alerts stay stored, listed and counted | `docs/security/threat-model.md:1234-1239` |
| A user reads, within their role, every row the explorer reaches, page by page; each search is recorded after the fact | `docs/security/threat-model.md:1231-1233` |
| An analyst or an admin reads what others ran without a case that calls for it, up to 60 readings a minute; the audit log shows it afterwards and nothing stops it | `docs/security/threat-model.md`, its Amendment 2026-12-29 (SPEC-041) |
| The webhook's receiver is a third party: each post's incident fields reach the receiver the operator chose and its provider | `docs/security/threat-model.md:1254-1255` |
| In an installation that turned the AI on, filtered events leave the client's server for the vendor the client chose; what they still say, what a flood of acts costs, a wrong rating and what a compromised reader could write in the list's words are accepted with it (R22, R24, R25, R27) | `docs/security/threat-model.md`, its Amendment 2026-12-26 (ADR-0024) |
| The insider at server-administrator level | `docs/security/threat-model.md:220` |
| A token for several uses is readable wherever it is distributed until it expires, is used up or is withdrawn | `docs/security/threat-model.md:714` |
| Network-layer DDoS, dashboard phishing, at-rest encryption of the stores: the deployment's | `docs/security/threat-model.md:216-219` |
| The setup's interactive route: its engine before elevation and its dialog on the administrator's desktop | `docs/security/threat-model.md:431`, `:449` |
| A WiX release compromised upstream at its pinned version, or an unpublished vulnerability of it | `docs/security/threat-model.md:359`, `:432` |
| Containment is a person's act: a playbook records the isolation it would do, and an admin or an analyst orders it. An order can harm the business: the product does not know which host others depend on | `docs/security/threat-model.md:1426-1427`, `:1438-1439` |
| An administrator of a host lifts its isolation, and so does an attacker who is one there; a confirmed isolation holds while the server is silent, and then needs someone at the host; whoever blocks the agent on the network in an isolation's first 5 minutes undoes it | `docs/security/threat-model.md:1432-1437`, `:1440-1441` |
| SOAR can delay detection by up to 30 s per run | `docs/security/threat-model.md:270` |
| An ordinary user can keep the setup or the service from running until an administrator repairs the directory (R17's residual) | `docs/security/threat-model.md:852-856` |

## Open risks and open work

| Item | State |
|---|---|
| R9, the agent sets each event's time | Open: no bound against arrival (`docs/security/threat-model.md:324`) |
| R11, logons and connections are personal data | Open: kept 365 days by default; detection, the explorer, the drill, the forensic export and report, and an alert's page read them, a logon's user name and domain, and the account that a use of sudo turned into, shown to an admin or an analyst alone (`docs/security/threat-model.md:326`) |
| R19, data about people kept in Postgres without a period | Open: an alert's matched attributes, a suppression's conditions, an explorer search's audit row, and an order's reason and the image path of a process ordered ended outlive the event; a period is roadmap step 9's (`docs/security/threat-model.md:1221-1229`) |
| R20, what the dashboard says of a response passes through ingest | Open: a compromised ingest can show a host as isolated that is not, or hide the warning of a forged order, which the agent's own log keeps; with R6's destination, debt #99 (`docs/security/threat-model.md:1403-1408`) |
| R21, an isolation is not a physical disconnection | Open: names asked of the host's resolvers, a virtual machine bridged to the network, one with a hardware address of its own in the three cases of the runbook (`docs/operations/response.md`, *Virtual machines, WSL and containers*), a kernel driver and another product's filters can still carry traffic; the filters do not cut WSL with its mirrored networking, as read on a real machine (`docs/product/validation-plan.md`, *Results of the lab of 2026-12-26*, E15), so an isolation turns WSL off with Microsoft's policy, and a host where that policy is not set to off, or where WSL's machine still runs, reads *Partly isolated*; WSL's own containers, the virtual machines of other products than Hyper-V but for a bridged VirtualBox one, which is not cut, and what the start of Windows lets through are not read (`docs/security/threat-model.md:1409-1424`, `:1590-1618`) |
| R12, not every dependency is audited to the same bar | Open: development dependencies fail only on critical; one allowed `cargo audit` warning (`docs/security/threat-model.md:327`; debts #110, #159) |
| R13, the dashboard–api leg is plain HTTP | Open, on an internal single-host network; TLS when a deployment spans hosts (`docs/security/threat-model.md:328`) |
| R18, an imaged or cloned enrolled endpoint carries its identity, and on a Linux server a copy of the agent's files alone does (R28) | Open: detected by the copy flag, not prevented; to be read on the isolated machines (`docs/security/threat-model.md:643-653`, `:708`) |
| The CA inside ingest (debt #99) and no CA replacement (debt #173) | Accepted for the first release; an ADR separating the CA before general availability |
| Authenticode signing | **[Owner]** Not yet: Manuel chose to buy it before the release (`docs/product/roadmap.md:878-879`) |
| Penetration test | **[Owner]** Not yet done (`docs/product/roadmap.md:803-806`, `:882-883`) |
| Validation on isolated machines, Windows 10 and Server 2019 included | In preparation: roadmap step 7 (`docs/product/validation-plan.md:17-36`; debt #59) |
| Protection of `main` | Open: debt #181, before the first release |
| SBOM of the Windows assets and of the package for Linux | **[Owner]** Not published; Manuel's to decide |
| A signed mirror of the audit log, a vault, TLS to the stores, high availability | Not in the MVP (`docs/adr/0022-single-node-production-deployment.md:163`) |
| Certifications (ISO 27001, SOC 2), FIPS | **[Owner]** None claimed |

## Reporting a vulnerability

[`SECURITY.md`](../../SECURITY.md) gives the private channel and the response times. How the
product handles a report, and its own compromise, is
[product-incident-response.md](product-incident-response.md).
