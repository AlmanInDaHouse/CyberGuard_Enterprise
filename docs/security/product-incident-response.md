# Incident response for CyberGuard itself

**Status:** written at commit `39e98c4` (`main`, 2026-12-15) and true of the code and the accepted
documents at that commit; a later commit can make a line untrue. Lines marked **[Owner]** wait
for Manuel's decision, and lines marked **[Counsel]** for his lawyer's reading; the notification
duties below are questions for counsel, not legal advice. The commands here come from the
operations runbooks or are plain Docker commands; unlike the commands of
`docs/operations/install.md`, no test of the repository runs them.

This runbook covers an incident in which CyberGuard is the victim or the cause: a compromised
server, a leaked agent key or CA, a malicious insider, a stolen operator account, or a
vulnerability reported in the product. It is not the response to the incidents CyberGuard
detects on the client's endpoints. The threat model left this runbook to the operations
documents (`docs/security/threat-model.md:206-208`).

## Who acts

- **The client's operator** runs the installation: the server host, its `.env`, the dashboard's
  admins and the endpoints. Every containment step below that touches an installation is theirs.
  CyberGuard is self-hosted, and the product gives the vendor no access to an installation;
  whether the vendor is given access for support, and on what terms, is an open point for the
  owner and counsel ([data-inventory.md](data-inventory.md#who-is-responsible-for-the-data)).
- **The vendor** receives vulnerability reports, fixes the product, publishes releases and informs
  the clients.
- **[Owner]** Who the vendor's incident contact is beside `contacto@cyberguard.es`, how a client
  reaches the vendor during an incident, and what support the vendor commits to are contract
  terms the owner sets.

## What the product shows: detection signals

The product raises no alert about its own compromise. These are the records an operator reads:

| Signal | Where | What it can mean |
|---|---|---|
| `agent duplicate suspected`, and **Copy suspected** on the agents page | Ingest's log; the dashboard's agents page (admin, analyst) | An agent's identity on two endpoints, a stolen key, or a certificate signed with the CA's key outside a renewal (`docs/operations/agent-identity.md:77-84`) |
| `heartbeat rejected` or `renewal rejected` with `agent_superseded` | Ingest's log | The same, or a restore from an older backup (`docs/operations/agent-identity.md:21-29`) |
| `enroll rejected`, `rate_limited` among them | Ingest's log | Someone trying tokens |
| An agent you did not enroll; a token's uses higher than the endpoints you enrolled | The agents page lists each agent with the token that enrolled it; the tokens page lists each token's uses (admin) | A leaked token (`docs/operations/install.md:340`) |
| `auth.login.fail`, `access.denied`, `invitation.totp`, `user.reset`, `role.change`, `user.create`, `token.issue`, `agent.revoke`, `agent.always_on`, `audit.read`, `command_line.read` | The dashboard's audit view (admin) | Account attacks, an insider, a compromised api (`docs/operations/forensic-verification.md:78-86`) |
| `command_signature_refused`, and *An order with a false signature reached this host* on the host's page | Ingest's log; the dashboard (admin, analyst); on the host, the agent's own log, which ingest cannot hide | Someone gives orders as the server, from the network path or from ingest; or the endpoint's command key was changed while an order waited (`docs/operations/response.md`, *The warning of a false signature*) |
| `response.isolate`, `response.release` or `response.kill` with the outcome `denied`, or an order nobody admits to | The dashboard's audit view (admin); its **Response** page (admin, analyst) | A session in the wrong hands, guessing the code; with the order given, the user's authenticator too, or a compromised api |
| A change of an incident's status or assignee with no matching audit row | The triage history beside the audit log | The api's credential used outside the api: the history keeps each change whether or not the api writes its audit row (`docs/adr/0022-single-node-production-deployment.md:203`) |
| A user who cannot sign in, or whose authenticator stopped working | The user | Someone completed their invitation or reset first (R14, `docs/security/threat-model.md:329`) |
| `server_cert_expiring`, `server_cert_expired` | Ingest's log | An operator-provided server certificate near its end (`docs/operations/configuration.md:480`) |

Read ingest's lines with the command of `docs/operations/agent-identity.md:31-35`. The container
logs keep five files of 10 MB per container; anything older is only in the installation's log
shipping, if the operator set one up (`docs/operations/configuration.md:557-563`). **[Owner]** A
forwarding of the audit log and of these lines to the client's SIEM is not built.

## First steps in any incident

1. **Record** the time, who noticed what, and every action taken from now on, outside the
   CyberGuard server.
2. **Preserve before you change anything** (next section). A `docker compose down`, a container
   recreated by `docker compose up`, or an upgrade removes evidence: Docker deletes a container's
   logs with the container, and the ClickHouse server's own log lives only in its container
   (`docs/operations/data-protection.md:309`).
3. **Scope**: which of the scenarios below applies. When in doubt between a compromised process
   and a compromised host, treat it as the host.
4. **Contain** with the steps the scenario gives.
5. **Notify**: start the clock of the notification duties at once ([Notification](#notification)).

## Preserving evidence

On the server, as root in the bundle's directory, before any change:

- Copy every container's log off the host, with timestamps:

  ```sh
  docker compose logs --no-color --timestamps > cyberguard-logs-<time>.txt
  ```

- Read the audit log as the host operator, without the api, with the api's schema-owner role, as
  `docs/operations/forensic-verification.md:66-74` does for the export rows. For the whole log:

  ```sh
  docker compose exec -T postgres sh -c 'export PGPASSWORD="$CG_PG_API_OWNER_PASSWORD"; exec psql -h 127.0.0.1 -U cg_api_owner -d cyberguard -v ON_ERROR_STOP=1' <<'SQL' > cyberguard-audit-log-<time>.txt
  SELECT id, occurred_at, user_id, action, target_id, outcome, source_ip, correlation_id, detail FROM api.audit_log ORDER BY id;
  SQL
  ```

- Take a backup with `sh backup.sh` while the stores run (`docs/operations/backup-and-restore.md:33-45`),
  and copy the two files and `.env`, apart from each other, off the host. On a host you believe
  compromised, keep the backup as evidence of the compromised state and never restore it into a
  new installation (below).
- Stop rather than remove: `docker compose stop` keeps every volume and container
  (`docs/operations/agent-identity.md:110`).
- What the evidence is worth: the audit log has no signature and no copy outside the server, and
  the api's schema-owner role and the Postgres superuser can change it
  (`docs/operations/forensic-verification.md:88`); the triage history's refusal of a change is a
  trigger that ingest's owner role holds
  (`docs/adr/0022-single-node-production-deployment.md:193`), which binds the running services,
  not whoever holds that role or the superuser; ClickHouse keeps its query logs 7 days
  (`deploy/docker/clickhouse/config.d/cyberguard.xml:34-88`). A forensic export signed before the
  compromise stays verifiable against the fingerprint recorded at installation
  (`docs/operations/forensic-verification.md:166-171`).

On an endpoint, before a purge or a reinstallation, as an elevated administrator:

- copy `%ProgramData%\CyberGuard\agent\logs\` (the agent's log and its archives), the Application
  log's entries of the source `CyberGuardAgent`, and the setup's Burn log
  (`docs/operations/data-protection.md:45`; `docs/operations/install.md`, *Burn's log*);
- the purge removes the agent's own logs, and the threat model accepts that it leaves no local
  evidence but Burn's log and the Application log (`docs/security/threat-model.md:487`).

## Scenarios

### A leaked enrollment token

- A token the host's command issued is for one use and 15 minutes; a token for several uses,
  issued by an admin, lasts until it expires, is used up or is withdrawn
  (`docs/adr/0004-agent-server-protocol.md:207`).
- **Contain**: an admin chooses **Withdraw** on the token's row of the tokens page; every later
  enrollment with it is refused (`docs/operations/install.md:340`).
- **Find what it enrolled**: the agents page's **Token id** filter shows the agents a token
  enrolled (`docs/operations/agent-identity.md:67`). Revoke each one you did not enroll.

### A leaked or copied agent identity

The agent's key is sealed with DPAPI at machine scope on its endpoint: a copy of that endpoint's
disk, an image taken after the setup, an unencrypted volume read offline, or a dump of the agent's
process yields it (R18, `docs/security/threat-model.md:643-653`; `:655-660`). On a Linux server it is a file in clear: root, a backup, a snapshot or an image of the disk yields it (R28).

1. **Revoke** the agent on the dashboard's agents page, with a reason
   (`docs/operations/agent-identity.md:61-71`). Ingest refuses every request under that identity,
   from the original and every copy, and stores none of their events.
2. **Re-enroll** each endpoint that held the identity: purge it, then run the setup with a new
   token (`docs/operations/agent-identity.md:86`); a Linux server, as `docs/operations/linux-agent.md`, *Enroll a server again*, says. A revocation cannot be undone in the product
   (`docs/operations/agent-identity.md:73-75`).
3. **Review** what the identity sent: its events stay on the server, with no mark of which copy
   sent which.
4. Endpoints are imaged before the setup runs, and a Linux server before its enrollment, never after; the system volume's encryption is the
   deployment's control against an offline read.

### A stolen operator account or session

- **Contain**: another admin disables the user on the users page; that deletes the user's
  sessions and withdraws the open invitation (`docs/operations/data-protection.md:398`). A role
  change or a reset deletes the sessions too (`services/api/src/auth/service.ts:351-377`).
- **Recover the account**: an admin resets it, which issues a new invitation; hand the link over
  a private channel (`docs/operations/install.md`, *Later users*).
- **When no admin can sign in**, the host's command creates an admin
  (`docs/operations/install.md:301-314`).
- **Limits**: the product cannot list sessions or end every session at once. Lowering
  `CG_SESSION_MAX_HOURS` to 1 ends, at their next request, the sessions older than an hour
  (`docs/operations/configuration.md:222-229`). **[Owner]** A global session revocation.
- **Review** the account's rows in the audit view, filtered by its user id.

### A malicious insider

- **An admin of the dashboard** can create users, change roles, reset accounts and take them
  through the invitation, issue tokens and enroll agents, revoke agents, triage incidents,
  export evidence, and, as an analyst can, isolate hosts and end processes on them. Each of those actions writes an audit row naming the admin, and the admin
  cannot delete or change a row through the product (`docs/security/threat-model.md:302`). Another
  admin disables the account and reviews the rows. The product cannot stop a sole admin; keep at
  least two admins and read the audit view.
- **An administrator of the server host**, or anyone who can use its Docker daemon, holds `.env`
  and every key, can read every store and change the audit log. The threat model accepts this
  insider (`docs/security/threat-model.md:220`). The controls are the client's: separate the
  host's administrators from the dashboard's, ship the container logs off the host
  (`docs/operations/configuration.md:557-563`), and keep `.env` and the backups under separate
  custody. If such an insider acted, treat it as a compromised host.

### A compromised api process

What its credentials allow, accepted by the owner: order every agent that was given its command key,
to isolate its host or end its processes, since it holds the key that signs the orders
(`docs/security/threat-model.md:1428-1431`); enroll agents within the tokens' caps, revoke
every agent, withdraw every token, close or reassign incidents, change alerts' status, read the
operators' activity and addresses and the host name each agent sends
(`docs/security/threat-model.md:740`; `docs/adr/0022-single-node-production-deployment.md:198-204`); and read every process event, connection and logon the store keeps, with the command line of every process start of the last year, at once and with no audit row (`docs/security/threat-model.md`, its Amendment 2026-12-29, SPEC-041).
It cannot read the SID of a process's user or the CA, or write events.

- Rebuild the host's trust first: if root or the Docker daemon may have been reached, it is a
  compromised host.
- Otherwise: revoke every agent it enrolled; review the triage history against the audit log;
  issue new tokens. Take the command lines as read: the agent hides the secrets it knows, and not every one (`docs/operations/data-protection.md`, *Which secrets are not*), so have the passwords and keys that may have been typed in one changed. The `command_line.read` rows show what was asked through the api, not what it read by itself.
- Review the orders on the **Response** page against the audit log: an order's row is kept whether or
  not the api wrote its audit row. Release the hosts it isolated, on the host itself when the server
  is not trusted (`docs/operations/response.md`, *Release on the host itself*).
- If the command key may have left the process, take it from every endpoint, by running the setup
  there with `CG_COMMAND_KEY=none`: the bundle has no command that replaces the key on the server.
- A revocation the api made in error can be undone only by the host's administrator through
  ingest's owner role, for which no runbook gives a step (`docs/operations/agent-identity.md:73-75`).
  **[Owner]** A documented procedure for it.

### A compromised ingest process, or a leaked CA key

Ingest holds the agents' listeners and the CA's key in one process (R6), and its credentials
insert events and write alerts (R7) (`docs/security/threat-model.md:916-931`). It cannot make an
order an agent obeys, and neither can the CA's key; but it can withhold one, and show a host as
isolated that is not (R20, `docs/security/threat-model.md:1403-1408`): check at the host. Whoever holds the
CA's key can pose as the server to every agent anchored on it, read their tokens and events, and
make them refuse the real server after a forged renewal
(`docs/security/threat-model.md:713`; `docs/operations/agent-identity.md:99-107`).

The product cannot replace its CA (debt #173). The remedy is the runbook's
(`docs/operations/agent-identity.md:108-115`):

1. Keep the compromised installation for the investigation: `docker compose stop`, its volumes,
   backups and `.env` kept apart.
2. Install the server anew on a host the compromise did not reach, with a `.env` that `setup.sh`
   fills anew. Do not copy the old `.env` or restore its backups.
3. Record the new CA's and forensic key's fingerprints and the new command key, and create the users again.
4. Purge every endpoint and enroll it anew against the new installation.

The old installation's events, alerts, incidents and audit log stay in it. Exports signed before
the compromise verify under the old fingerprint. Events received since the compromise may have
been rewritten before any export (`docs/operations/forensic-verification.md:177`).

### A compromised server host, or a leaked `.env`

`.env` holds every store's password and the passphrases that open the CA's key, the forensic key,
the command key and the TOTP secrets (`docs/operations/configuration.md:280`). The bundle cannot rotate a
generated secret (`docs/operations/configuration.md:274-279`), so the response is that of a leaked
CA key, above, with these additions:

- the users' TOTP secrets, the forensic key and the command key open for whoever holds `.env` with the
  database or one of its backups: the new installation enrolls each user anew by invitation, exports signed
  after the leak prove nothing against that holder, who can also order the agents given the old command key
  (`docs/operations/forensic-verification.md:178`);
- the secrets that come from outside: change the SMTP password at the relay, and replace the
  dashboard's TLS pair and any operator-provided ingest pair, revoking the old certificates at
  their issuer (`docs/operations/configuration.md:458-511`);
- a backup with its `.env` is readable by whoever holds both: treat backups copied elsewhere as
  exposed (`docs/operations/backup-and-restore.md:24-30`).

A backup stolen without `.env` is encrypted with `gpg` AES256 under a 256-bit generated passphrase
(`deploy/docker/backup.sh:58-59`; `docs/operations/configuration.md:272`).

### A vulnerability reported in the product

1. **Intake**: reports go privately to `contacto@cyberguard.es`. `SECURITY.md` commits to
   acknowledging within 5 business days and to an initial impact assessment within 10 business
   days of acknowledgement (`SECURITY.md:16-18`). **[Owner] [Counsel]** Confirm these as contract
   terms; set who reads the mailbox and the cover for absences.
2. **Triage**: reproduce; name the component, the versions affected and the threat-model entry it
   breaks or adds; assess severity. **[Owner]** A severity scale and target times to fix per level.
3. **Fix**: through the repository's normal path, a branch, a pull request and CI green
   (`CLAUDE.md`, *Integration path*), with a contract amendment first when the fix changes one.
4. **Release**: a version tag publishes. The tag freeze stops it until the owner approves the
   release and the smallest change that permits it (`docs/security/release-protection.md:51-56`).
   Operators upgrade the server with `docs/operations/upgrade.md` and each endpoint with the newer
   setup (`docs/operations/upgrade.md:378`). Agents do not update themselves, and the server does
   not refuse an older agent version: ADR-0004's minimum supported version
   (`docs/adr/0004-agent-server-protocol.md:89-93`) is not built in `services/ingest/src/`. A
   client can only revoke and re-enroll an endpoint it cannot upgrade.
5. **Disclose**: agree the timeline with the reporter; credit them in the release notes unless
   they decline (`SECURITY.md:44-46`). **[Owner]** A list of clients to notify, an advisory channel
   (GitHub security advisories, email), and the supported-versions table of `SECURITY.md`, which
   says "no releases yet" (`SECURITY.md:22-28`).

A dependency's advisory found by `dependency-audit` follows `docs/security/dependency-review.md`
(*When the run is red*).

## Notification

**[Counsel]** Every item here is a question for counsel; none is a statement of what the law
requires of a given party.

- **The client as controller (GDPR).** A personal-data breach in an installation (the endpoints'
  logons and connections, operators' accounts, the audit log) may oblige the client to notify its
  supervisory authority within 72 hours of becoming aware of it (Art. 33) and, at high risk, the
  people concerned (Art. 34). The client decides and notifies; this runbook's records are its
  evidence. [data-inventory.md](data-inventory.md) lists what each store holds.
- **The vendor.** Should the vendor ever act as a processor for a client, it would have to notify
  that client without undue delay after becoming aware of a breach (Art. 33(2)); the
  data-processing agreement sets the channel and the time.
- **A vulnerability or incident in the product itself.** Counsel to confirm whether the EU Cyber
  Resilience Act's reporting duties for actively exploited vulnerabilities and severe incidents
  apply to CyberGuard as sold, and from when, and what the vendor reports to whom.
- **Sector rules on the client's side**: NIS2 where the client is an essential or important
  entity; PCI DSS requirement 12.10 where the installation is in a cardholder-data environment;
  the client's contracts. These are the client's to apply; counsel to say what the vendor must
  supply to support them.
- **[Owner] [Counsel]** The contractual notification commitments between the vendor and its
  clients, in both directions.

## After the incident

- Record what happened, the evidence kept, the actions and their times, and what changes: a
  threat-model amendment for a new threat or a changed acceptance, a debt with a destination for
  each gap found, and a correction to this runbook.
- Re-read [security-overview.md](security-overview.md) and the threat model's accepted risks: an
  accepted risk that materialised goes back to the owner.
