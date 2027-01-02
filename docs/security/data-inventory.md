# Data inventory

**Status:** written at commit `39e98c4` (`main`, 2026-12-15) and true of the code and the accepted
ADRs and SPECs at that commit, its lines on the api's reads restated when the api's ClickHouse user
widened to connections and logons (SPEC-032 §Data contracts §7), its lines on detection, the
alerts, the suppressions, the explorer, the period report and the webhook restated with v1's code
(SPEC-030 to SPEC-033, SPEC-014's Amendment 2026-12-15), its lines on a process's name and
image restated for an end (SPEC-017's second Amendment 2026-12-24), its lines on the orders to
an agent written with SPEC-037's code, its lines on the silent agents with SPEC-036's, its
lines on the command line and the user of a process with SPEC-021's, SPEC-040's and SPEC-041's, its lines on the AI triage
with SPEC-038's and SPEC-039's, and its lines on the platform of an agent and of an event, and on a logon of Linux, with SPEC-042's and, on what the agent of a Linux server reads and keeps, SPEC-043's; a later commit can make a line
untrue, and the commit that changes what the product collects or keeps changes this document too. Lines marked **[Owner]** wait for
Manuel's decision, and lines marked **[Counsel]** for his lawyer's reading. Nothing here is legal
advice, and nothing here is a contractual commitment until counsel has turned it into one.

This document is for a buyer's data-protection officer and security lead. It lists, datum by
datum, what `cg-agent` reads on a Windows endpoint and on a Linux server, what it sends, what the server stores, for how
long, and who can read it. The installation's own record of processing, written for the operator
who runs the bundle, is [`docs/operations/data-protection.md`](../operations/data-protection.md);
where the two overlap this document cites it, and where they differ the code wins and both are to
be corrected.

## Who is responsible for the data

- **[Owner] [Counsel]** CyberGuard is self-hosted. The server runs on one Linux host the client
  operates (ADR-0022 §1, `docs/adr/0022-single-node-production-deployment.md:27-29`), and the
  agents send only to the server they are configured for: the agent "does not initiate outbound
  traffic beyond the server" (`docs/adr/0004-agent-server-protocol.md:98`). On the server, the
  api, the dashboard and the three stores sit on internal networks alone, from which no route
  leaves the host, so neither their code nor the third-party images they run can reach outside
  it. As installed, two containers have a route out: ingest, whose code connects only to the SMTP relay and the
  webhook's receiver the operator configures
  ([data-protection.md](../operations/data-protection.md#notifications)), and the proxy, whose Caddy may fetch an OCSP response from the issuer of a
  certificate the operator provides (`docs/adr/0022-single-node-production-deployment.md:42-43`;
  `deploy/docker/docker-compose.yml:429-446`;
  [security-overview.md](security-overview.md#trust-boundaries)). A third, the AI's sender, exists
  only once the operator has written a key for it ([What leaves for the AI](#what-leaves-for-the-ai)).
  The bundle sets no firewall
  rule, so limiting that egress is the host's firewall (`docs/operations/install.md:54`). The
  dashboard's image turns Next.js's telemetry off (`dashboard/Dockerfile:22`, `:77`), and the
  product writes, collects and sends no crash dump (`docs/security/threat-model.md:355`; the
  host's own dump policy is another matter, below). The sources of ingest, the api, the
  dashboard, the AI's two programs, `cg-agent` and `cg-setup` name no address outside the installation that
  they connect to: the AI's address is the operator's to write.
  On that reading of the sources and the networks, not a measurement of a host's traffic, nothing
  reports to the vendor, the client organisation is expected to be the controller of everything
  listed below, and the product gives the vendor no access to it.
  Whether the vendor becomes a processor, for example when it gives support with access to an
  installation, and what data-processing agreement covers that, is for the owner and counsel.
- **[Counsel]** The purposes, the legal basis, the information given to employees, the
  consultation of their representatives where the law asks for it, and any data-protection impact
  assessment are the client's to record; `data-protection.md` already says so
  (`docs/operations/data-protection.md:3`). The product supplies the facts in this document.

## How the data moves

1. On the endpoint, the agent reads four Windows sources, or on a Linux server its journal (below), and keeps what it captures in
   memory only, in one ring of at most 65 536 events (`agent/cg-agent/src/lib.rs:642`), 8 192 on Linux (`agent/cg-agent/src/linux/service.rs`), sent in
   batches of at most 1024 events (`agent/cg-agent/src/delivery.rs:93`). It writes no event to
   disk (`docs/operations/data-protection.md:45`): ADR-0004's encrypted disk buffer is superseded
   by the in-memory ring of ADR-0009 and not built (`docs/adr/0004-agent-server-protocol.md:167`).
   An event still in memory when the agent stops is lost. When the ring is full, as while the
   server is unreachable, each new event drops the oldest (`agent/cg-agent/src/etw/ring.rs:117-120`),
   and a batch the server refuses repeatedly is dropped (`agent/cg-agent/src/delivery.rs:974-988`);
   the agent counts what it dropped in its own memory and tells the server nothing of it.
2. Each batch travels inside an envelope signed with the agent's Ed25519 key, over TLS 1.3 with
   mutual authentication, to ingest ([security-overview.md](security-overview.md)).
3. Ingest writes each event as one row of ClickHouse's `cges_events` table, with the agent's id,
   the org, the platform the agent enrolled as and the time the row arrived (`services/ingest/src/routes/heartbeat.ts:113-200`).
   Detection reads those rows and writes alerts and incidents to Postgres.
4. People reach the data through the dashboard, which calls the api; the api reads Postgres and,
   from ClickHouse, the events of classes 1007, 4001 and 3002 (below).
5. The other way, an answer of ingest's to the agent can carry an order a person gave from the
   dashboard: to isolate the host, to release it or to end a process. In what it sends next the agent
   reports how the order ended and the state of its host's isolation ([below](#orders-to-the-agents)).

## What the agent reads on the endpoint

On Windows, the agent opens four sources and no other:

| Source | What it delivers | Where the code opens it |
|---|---|---|
| ETW provider `Microsoft-Windows-Kernel-Process` | A process start (event 1) and a process end (event 2) | `agent/cg-agent/src/etw/session.rs:67`, `:218` |
| The kernel's own process events, in a second ETW session, `CGAgent-KernelTrace` | The command line and the user's SID of a process start; every other record of theirs is dropped as it arrives | `agent/cg-agent/src/etw/` (SPEC-021 §Operational §1) |
| ETW provider `Microsoft-Windows-Kernel-Network`, IPv4 and IPv6 keywords | A TCP connection the host opened or accepted | `agent/cg-agent/src/etw/session.rs:80-84`, `:230-231` |
| The Windows `Security` event log, events 4624 and 4625, written after the agent subscribes | A successful or a failed logon | `agent/cg-agent/src/logon/subscription.rs:55-56` |

- Whether 4624 and 4625 are written at all is the host's audit policy, which the product neither
  reads at installation nor changes (`docs/specs/SPEC-024-agent-installer-service.md:124-125`); a
  host that does not audit logons sends none (`docs/operations/data-protection.md:49`).
- For its heartbeats it also asks Windows whether the computer is a server or a workstation, how
  long it has been running, whether it has Modern Standby and, as a service, when it goes to
  sleep, to hibernate or, with Modern Standby, turns its display off
  (`docs/specs/SPEC-036-agent-silence-alert.md`, Amendment 2026-12-25, §1).
- A logon written while the agent is not running is not reported: the subscription takes only
  events written after it opens, and keeps no position on disk
  (`docs/adr/0019-cges-authentication-v0-1.md:89`).
- On a Linux server the agent opens one source and no other, the system's journal, of which it asks for the
  lines of SSH and of sudo alone (`agent/cg-agent/src/linux/journal.rs`; ADR-0025 §2). At its start it also asks for one line of root's and for the last line, and takes their place in the journal and not their text. It reads the list of accounts, `/etc/passwd`, to know
  an account's number and whether it is there; for its heartbeats, how long the system has been running; and it always says that the computer is a server.
  What it makes of them is [below](#a-logon-of-a-linux-server).
- **[Owner]** The agent has no setting that turns one of the four sources off: its configuration
  holds the server, the identity, the heartbeat, the log, enrollment, TLS and envelope sections
  alone (`agent/cg-agent/src/config.rs:8-42`). A buyer who wants processes without logons,
  connections or command lines cannot have it today.

## The events, field by field

Every row of `cges_events` carries, beside its class's fields:

| Column | What it holds | Source |
|---|---|---|
| `agent_id` | The agent the server assigned at enrollment | The server, from the agent's client certificate |
| `org_id`, `platform` | The organisation; always `default` in the MVP, which has one org (`docs/security/threat-model.md:305`). The platform the agent enrolled as: `windows`, or `linux` on a logon of a Linux server. An agent that enrolled as any other sends no event (SPEC-042 §Data contracts §3) | The server, from the agent's row |
| `event_id` | A UUIDv7 the agent generates when it captures the event | The agent |
| `class_uid`, `activity_id` | The class and the activity, below | The agent |
| `time` | The event's time, in nanoseconds, as the endpoint's clock gave it | The source's timestamp |
| `arrived_at` | When ingest wrote the row; every retention period counts from it | The server |

### Process activity (class 1007)

| Wire field | Column | Source on the endpoint | Notes |
|---|---|---|---|
| `activity_id` | `activity_id` | The event id | 1 a start, 2 an end |
| `process.pid` | `process_pid` | `ProcessID` | |
| `process.uid` | `process_uid` | Built by the agent | `<agent_id>:<pid>:<creation time>` (`agent/cg-agent/src/etw/uid.rs:13-15`) |
| `process.name` | `process_name` | The last segment of the image path | (`agent/cg-agent/src/paths.rs:127-129`) |
| `process.image_file_name` | `image_file_name` | `ImageName` | On a start, the full path, turned from the device form into the `C:\...` form; on an end, the base name alone, which Windows cuts to 14 characters and the agent restores whole when it saw the start and the cut name begins that start's (`agent/cg-agent/src/etw/types.rs:56-61`). A path can hold a user's name, such as a profile folder (`docs/operations/data-protection.md:37`). |
| `process.created_time` | `process_created_time` | The start's timestamp | On an end, the start's time if the agent saw the start, else empty. A start also carries `process.cg_kernel_created_time` (column `process_kernel_created_time`), from `CreateTime`: the process's creation time as Windows records it, a fraction of a millisecond earlier, by which an order to end the process finds it (SPEC-037). No page and no export shows it |
| `process.parent_pid` | `process_parent_pid` | `ParentProcessID` | Empty when Windows gives 0 |
| `process.exit_code` | `process_exit_code` | `ExitCode` | On an end only |
| `process.command_line` | `process_command_line` | `CommandLine` of the kernel's process events | On a start only: the text the process was started with, at most its first 1024 UTF-16 units, with `<redacted>` in place of what the agent's closed list takes for a secret (below) |
| `process.user.uid` | `process_user_uid` | `UserSID` of the same events | On a start only: the SID of the account the process runs as; no name and no domain |
| `process.cg_cmd_line_redacted`, `process.cg_cmd_line_possibly_truncated`, `process.cg_kernel_record_unavailable` | `process_cmd_line_redacted`, `process_cmd_line_possibly_truncated`, `process_kernel_record_unavailable` | Set by the agent | Whether something in the line was replaced; whether its end may be missing; whether the start was sent without its line and its user, which are then unknown, as they are for an agent older than SPEC-021's code |
| `process.subject_user_sid` | `subject_user_sid` | None | **Always empty.** Only an older agent sends it, and the server stores nothing of it |

- **Purpose.** Detection: 44 of the 69 rules read a process's image path, its parent's or both, and
  23 its command line (`services/ingest/src/detect/read-model.ts:165-175`; `rules/windows/`); an alert
  one raises keeps the process's image path and its parent's (below); the incident's timeline,
  forensic export and report, which show the events an incident's alerts cite; and the explorer,
  which searches the org's events for every role, each search recorded in the audit log
  (`services/api/src/explore/routes.ts:141-149`).
- **Command lines and users are personal data** (ADR-0020 §Context 7): the text names files, folders,
  addresses, accounts and people, and the SID ties it to an account. What limits them (SPEC-021):
  - **Secrets are replaced on the agent**, before the line leaves the endpoint, by a closed list of
    rules that errs toward hiding. It does not know every form: a secret it misses is sent as typed
    and kept with its line. `docs/operations/data-protection.md`, *Which secrets are not*, names the
    forms, and SPEC-021 §Data contracts §1 gives an example of each.
  - **Both are emptied 365 days after their arrival**, whatever `CG_RETENTION_PROCESS_DAYS` says. The
    encrypted backups can hold them longer ([Retention](#retention-as-implemented)).
  - **Detection reads them**, in memory: 23 rules look for words in the line (SPEC-040), and none reads
    the SID. The AI's triage reads both in an installation where it is on, which it cannot be in this version
    ([What leaves for the AI](#what-leaves-for-the-ai)). No alert, incident, order,
    notification, audit row or log line holds either. An analyst or an admin who asks reads a line, each
    reading recorded before it is sent (SPEC-041), and nobody the SID, which the api's ClickHouse user
    cannot read. A copy of what the AI sent can show them a piece of a line too.
  - **They are kept for** detection's rules over the line (SPEC-040 §Data contracts §4), for an analyst's
    investigation, the line alone (SPEC-041), and for the triage of events with an AI model, the one use of
    the SID. The triage is off as installed; its evaluation passed on 2026-12-31 (SPEC-039 §Operational §13), and no
    client turns it on yet (its second Amendment of that day). No release ships the two before something reads each: met for the line, open
    for the SID (`docs/security/release-protection.md`). Neither leaves the server as it is, but for a line shown to
    who asks: with the triage on, a filtered text made from the event leaves ([below](#what-leaves-for-the-ai)).

### Network activity (class 4001)

| Wire field | Column | Source on the endpoint | Notes |
|---|---|---|---|
| `activity_id` | `activity_id` | | Always 1, a connection opened (`docs/adr/0018-cges-network-activity-v0-1.md:28`) |
| `src_endpoint.ip`, `src_endpoint.port` | `src_ip`, `src_port` | The provider's addresses | The side that opened the connection |
| `dst_endpoint.ip`, `dst_endpoint.port` | `dst_ip`, `dst_port` | The provider's addresses | The side that accepted it |
| `connection_info.protocol_name` | `net_protocol` | | Always `tcp` |
| `connection_info.direction` | `net_direction` | The provider's event id | `outbound` or `inbound`, from the host's point of view |
| `actor.process.pid` | `process_pid` | `PID` | The local process the connection belongs to |
| `actor.process.uid` | `process_uid` | Built by the agent | Only when the agent knew the process's creation time |

- The agent does not report its own connections (`agent/cg-agent/src/lib.rs:594`;
  `docs/adr/0018-cges-network-activity-v0-1.md:71-76`).
- Not kept: the payload, the byte counts, the connection's end, TCP options, UDP and DNS
  (`docs/adr/0018-cges-network-activity-v0-1.md:67-69`, `:105-111`).
- **Purpose.** Telemetry for detection and investigation. One detection rule reads it, a remote
  administration port reached from a public address
  (`rules/windows/inbound_remote_admin_from_public_ip.yml`), and an alert it raises keeps the
  connection's two addresses (below). The api's ClickHouse user reads the rows of classes 1007,
  4001 and 3002 (`deploy/docker/clickhouse/initdb/10-users.sh:47`), and the api returns a
  connection, to every role, where an incident's alert cites it and to the explorer's searches;
  the server's administrator reads it with `clickhouse-client`.
- **[Owner] [Counsel]** Collecting every connection's addresses, which nine rules and the explorer
  read, is a data-minimisation question for the buyer's DPO. The threat model records it as open
  risk R11 (`docs/security/threat-model.md:326`).

### Authentication (class 3002)

| Wire field | Column | Source in the Security log event | Notes |
|---|---|---|---|
| `status_id` | `status_id` | The event id | 1 for 4624 (success), 2 for 4625 (failure) |
| `user.uid` | `user_uid` | `TargetUserSid` | The account's SID |
| `user.name`, `user.domain` | `user_name`, `user_domain` | `TargetUserName`, `TargetDomainName` | As written, or `<withheld>` on a failure (below) |
| `logon_type_id` | `logon_type_id` | `LogonType` | Mapped to OCSF's numbers (`agent/cg-agent/src/logon/mod.rs:226-232`) |
| `auth_protocol`, `auth_protocol_id` | `auth_protocol`, `auth_protocol_id` | `AuthenticationPackageName` | |
| `src_endpoint.ip` | `src_ip` | `IpAddress` | Only when the event has an address |
| `src_endpoint.hostname` | `src_hostname` | `WorkstationName` | Only with an address, and when the name is neither `-` nor empty (`agent/cg-agent/src/logon/mod.rs:253-268`) |
| `status_code`, `status_detail` | `status_code`, `status_detail` | `Status`, `SubStatus` | On a failure only |
| `cg_elevated_token` | `elevated_token` | `ElevatedToken` | On a success, when the event carries it |

What the agent leaves out before anything leaves the endpoint
(`agent/cg-agent/src/logon/mod.rs:134-182`):

- **Accounts that are not a person's.** A successful logon of `SYSTEM`, `LOCAL SERVICE`, `NETWORK
  SERVICE`, a service, an application pool, a virtual machine, a user-mode driver, the Window
  Manager, the Font Driver Host or a computer account (a name ending in `$`) is not reported
  (`agent/cg-agent/src/logon/mod.rs:195-206`; ADR-0019 §3,
  `docs/adr/0019-cges-authentication-v0-1.md:33-41`). Every failed logon is reported, as every
  other successful one is, unless its record names no account SID or is dated before 1970
  (`agent/cg-agent/src/logon/mod.rs:140-149`; `docs/operations/data-protection.md:51-54`).
- **A failed logon's typed name.** A person sometimes types a password into the name field. On a
  4625, the name and the domain are kept only when the failure code says the account exists (a
  wrong password, an account locked, disabled or expired, and the other codes of
  `agent/cg-agent/src/logon/mod.rs:44-54`); otherwise both become `<withheld>`
  (`agent/cg-agent/src/logon/mod.rs:155-158`). No length or other trace of a withheld name is kept
  (`docs/adr/0019-cges-authentication-v0-1.md:65-74`).
- **Every other field of the event**: the subject, the logon ids and GUID, the process, the source
  port, the event's XML (`docs/adr/0019-cges-authentication-v0-1.md:61`). The agent reads only
  the values it maps (`agent/cg-agent/src/logon/mod.rs:59-74`).

- **Purpose.** Detection of attacks against accounts and investigation
  (`docs/adr/0019-cges-authentication-v0-1.md:40`). Eight detection rules read it: logons from
  a public address, on a locked-out or restricted account or with new credentials, and bursts of
  failures (`rules/windows/`). Two of them count by the account's name; an alert one raises keeps
  the logon's SID and source address, never its user name (below). Detection also reads the
  account's SID and name, outside the rules, to compare them with a suppression's conditions, and
  keeps the name in memory alone (`services/ingest/src/detect/read-model.ts:171`). The api
  returns a logon where an incident's alert cites it and to the explorer's searches, the user's
  name and domain to an analyst or an admin alone and its SID to every role, and, on the page of
  an alert it raised, the user's name to an analyst or an admin alone; the server's administrator
  reads it with `clickhouse-client` (`docs/operations/data-protection.md:70`).
- **[Owner] [Counsel]** Each row ties an account, and through it a person, to a host, a time and,
  for a network logon, a source address. The threat model records the logons as personal data
  (R11, `docs/security/threat-model.md:326`).

#### A logon of a Linux server

What the server takes from an agent that enrolled as `linux`, and nothing else but its heartbeats: a
logon by SSH or a use of sudo, accepted or refused (SPEC-042 §Data contracts §4,
`services/ingest/src/schemas.ts:195-256`; what the agent may send, ADR-0025 §3). An installation with no agent
on a Linux server holds none.

| Wire field | Column | What it holds |
|---|---|---|
| `status_id` | `status_id` | 1 accepted, 2 refused |
| `service.name` | `logon_service` | `ssh` or `sudo` |
| `user.uid` | `user_uid` | The account's number, or `-` when it is not known |
| `user.name` | `user_name` | The account's name; `-` when it is not known; `<withheld>` when the account does not exist, since people type passwords there: the server refuses the request of an agent that says so and sends a name |
| `user.domain` | `user_domain` | Always `-` |
| `logon_type_id` | `logon_type_id` | 10 for SSH, 99 for sudo |
| `auth_protocol`, `auth_protocol_id` | `auth_protocol`, `auth_protocol_id` | For SSH, the method: a key, a password |
| `src_endpoint.ip` | `src_ip` | For SSH, the address it came from |
| `cg_logon_outcome` | `logon_outcome` | On a refusal, one word of four: there is no such account, the credential was wrong, it is not allowed, or the reason is not known |
| `cg_target_user.name` | `logon_target_user` | For sudo, the account it turns into; `-` when it is not known; `<withheld>` when the server has no such account |

- **What is never sent** (ADR-0025 §3): the command given to sudo, its directory and its terminal, the
  fingerprint of a key, the source port, and any other line of the journal.
- **All accounts are reported,** those of services too. An account of a directory (LDAP, SSSD) is told by half: by its name from SSH and by its number from sudo.
- **Purpose.** Who entered a server, from where, and who became whom. In this version no detection
  rule reads it, since each rule reads the events of its own platform alone, so no alert cites one. The
  explorer and an incident's timeline show its number, its service and its outcome to every role, and
  the account's name and the one that sudo turned into to an analyst or an admin alone, for whom alone
  the api reads them. The AI's triage leaves it out ([below](#what-leaves-for-the-ai)).
- **[Owner] [Counsel]** Each row ties an account, and through it a person, to a server and a time and,
  for SSH, to an address; a refused try, the address of whoever made it. They are kept as Windows'
  logons are.

### Heartbeats and the endpoint's description

| Datum | Where it is stored | Retention |
|---|---|---|
| Each heartbeat that passes the server's checks: agent id, sequence number, the agent's two send times, its status, its uptime, its nonce and its arrival | ClickHouse `heartbeats` (`services/ingest/src/db/clickhouse-bootstrap.ts:47-59`) | `CG_RETENTION_HEARTBEAT_DAYS`, 30 days by default |
| The endpoint's host name, its platform (`windows` or `linux`) and the agent's version, sent at enrollment and with every heartbeat; and, apart, the platform it said when it enrolled: `windows`, `linux`, or `other` for any other text. Nothing changes that one later: the server takes from an agent that enrolled as `windows` the three classes of events, from one that enrolled as `linux` its logons, and from any other its heartbeats alone, and ingest's log names an agent that says another platform in a heartbeat it takes, and the agents' pages show both | The agent's row in Postgres, the last values only, each cut to 255 characters (`services/ingest/src/routes/heartbeat.ts:476-483`); the platform of the enrollment as that word alone (`enrolled_platform`) | No period |
| What the agent says of the computer with every heartbeat (`host_state`): whether it is a server or a workstation (`host_kind`), and, when it may not be heard again, why: a stop of its service, a shutdown of the system or, on Windows alone, a suspend (`leaving`). The whole seconds since the system and since the agent's process started come with them, are compared on arrival and are not kept | The agent's row in Postgres, the last values only (`services/ingest/src/silence/reading.ts`) | No period |
| The agent's last silence of 5 minutes or more: when it began and ended, what the agent had said before it, how it ended (the system had restarted, the agent had, neither, or not known), and whether the scan for silent agents took it (`last_silence_*`) | The agent's row in Postgres, the last one only | No period |
| Whether an admin marked the computer as always on or not (`always_on`), and the silence last listed in each part of the daily summary (`summary_*_since`) | The agent's row in Postgres | No period |
| The start of the agent's process, from its last heartbeats, for the copy signal | The agent's row in Postgres | No period |
| What the agent says of the orders it takes: the id of the command key it was given (`command_key_id`), the last order it accepted (`command_sequence`), whether its host is isolated (`isolation`) and since when (`isolation_since`); with the time the server last recorded a change of these (`command_state_at`), and when the agent last refused an order for its signature (`command_signature_refused_at`) | The agent's row in Postgres, the last values only | No period |

A host name can name a person (`docs/operations/data-protection.md:33`). When a computer sleeps and
wakes says when its user works: the agent sends the reason of a suspend and no more, not the time
asleep, the lid, the battery or who is there, and the server keeps the last one alone, but for the
silences below. The heartbeats show as much while they are kept
(`docs/security/threat-model.md`, its second Amendment 2026-12-25).

### Events kept apart (`cges_quarantine`)

An event that ClickHouse refused to store is kept apart, whole, as its JSON text in base64, with
its agent, org, sequence number, id, class and the error
(`services/ingest/src/db/clickhouse-bootstrap.ts:199-215`). It is kept as long as its class's
events are (`:278-281`), and a process event, whose text holds its command line and its user, 365
days at the most; only the server's administrator reads it.

## Retention as implemented

| Data | Kept | Setting |
|---|---|---|
| Process events (1007) | 365 days after arrival | `CG_RETENTION_PROCESS_DAYS` |
| A process's command line and its user's SID | 365 days after arrival, or until their event is deleted, if sooner | None |
| Connections (4001) | 365 days after arrival | `CG_RETENTION_NETWORK_DAYS` |
| Logons (3002) | 365 days after arrival | `CG_RETENTION_LOGON_DAYS` |
| Events kept apart | As their class; class 1007, 365 days at the most | Those of the three classes above |
| Heartbeats | 30 days after arrival | `CG_RETENTION_HEARTBEAT_DAYS` |
| What the AI's triage keeps: each text it asked about, its answer, its names and the marks | 365 days from the arrival of the text's event when the rating was medium or high, 30 otherwise; the period of the event's class, if shorter ([below](#what-leaves-for-the-ai)) | Those of the three classes above |

- The defaults and the bounds, 7 to 3650 days, are
  `services/ingest/src/db/clickhouse-bootstrap.ts:12-21`; the rules are ClickHouse time-to-live
  rules per class (`:262-283`), applied to rows already stored when a period changes
  (`:293-312`).
- ClickHouse deletes a row at a merge, so a row can outlive its period by the time a merge takes
  (`docs/operations/data-protection.md:282`).
- **What has no period:** every Postgres row (users, invitations, the audit log, alerts,
  incidents, the triage history, playbook records, agents, enrollment tokens, the rule catalog,
  the rules' states, the suppressions, the detection controls' history and the orders to the
  agents), but for an agent's silence that raised no alert, 30 days after it ended, and what the AI's
  triage keeps of an event (above); nothing in the product deletes any other Postgres row (`docs/operations/data-protection.md:270`, `:285`). An alert keeps
  the ids of the events it cites and its matched attributes, a logon's SID and source address or a
  connection's addresses among them, after the events are deleted; a suppression keeps its
  conditions, an explorer search's audit row the values searched for, and an order its reason and,
  for the end of a process, the image path (threat model R19).
- Nothing in the product deletes a backup. The operator keeps each one 365 days at the most, whatever
  the periods set, and no longer than the longest of them where every one is shorter
  (`docs/operations/data-protection.md:369`). A line can so stay in an encrypted archive up to about
  730 days after its arrival, and whoever holds the archive and its passphrase can read it.
- **[Owner] [Counsel]** Whether 365 days is the right default for each class, and whether Postgres
  records about people (the audit log, users) need a period, is the buyer's decision with counsel;
  the product offers no period for them.

## Who can read the events

| Reader | What it reads | Basis |
|---|---|---|
| Detection, in ingest | Events of classes 1007, 4001 and 3002; of a logon, also its SID and user name, for the suppressions' conditions and for the two rules that count by the name; of a process's start, also its command line, which 23 rules read, and its user's SID, which none does | `services/ingest/src/detect/read-model.ts:165-175` |
| A signed-in user of any role (viewer, analyst, admin) | The events of the three classes an incident's alerts cite, and the org's events the explorer finds, by a search or a host's timeline, each search recorded in the audit log before it runs: ids, agent, class, activity and time, and each class's members; of a logon, its SID, or its number on Linux, and its user's name and domain to an analyst or an admin alone; in the explorer, of a Linux logon, its service and its outcome, and the account that sudo turned into to an analyst or an admin alone | `services/api/src/read/routes.ts:100`; `services/api/src/explore/routes.ts:141-149`; `docs/operations/data-protection.md:256` |
| An analyst or an admin | The same events an incident's alerts cite, in a signed forensic export or a PDF report that leaves the server, each one recorded in the audit log; on the page of an alert a logon raised, the user name of that logon; and, when they ask, the command lines of the process starts an alert or an incident cites, or of one event, never the user, each reading recorded in the audit log before it is sent | `services/api/src/read/routes.ts:40`, `:121-168`; `services/api/src/detection/routes.ts:103`; `services/api/src/command-lines/routes.ts` |
| The api, when an analyst or an admin orders the end of a process | Of that process's start: the agent, the process id, the creation time the kernel recorded and the image path, which it signs into the order | `services/api/src/response/launch.ts` |
| The AI's reader, where the triage is on, which it cannot be in this version | A view of `cges_events` of its own: the rows of classes 1007, 4001 and 3002, with a process's command line and its user's SID, a logon's user, its name and its domain, and each event's platform, by which it leaves out what is not of Windows; each query within 60 s; and each agent's host name. It writes in the schema `ai` alone, and has no route to the internet | SPEC-039 §Data contracts §3; `deploy/docker/clickhouse/initdb/10-users.sh:94-132` |
| An analyst or an admin, of what the AI sent | One copy at a time, for an hour, with two audit rows: the text that left, and the same with its names back, which can hold a user's name and pieces of a command line. A viewer sees the mark alone | `services/api/src/ai/routes.ts` |
| The api's ClickHouse user | Two views of `cges_events`, and not the table: rows of classes 1007, 4001 and 3002 alone, and of them the columns the api's queries read, not a process's command line, its user's SID or the marks about them, nor an event's platform; and, of each process's start, its org, agent, id and time, its command line and those marks, not the SID; each query within 300 s; no heartbeat; no write | `deploy/docker/clickhouse/initdb/10-users.sh:44-80`, `:133-159` |
| Ingest's ClickHouse user | Every row of its tables, read and insert | `deploy/docker/clickhouse/initdb/10-users.sh:43`, `:81` |
| The server's administrator (root on the host, or anyone who can use its Docker daemon) | Everything, including every store's credentials in `.env` | `docs/operations/data-protection.md:258` |
| Whoever holds a backup and its passphrase | Every record and every event the backup holds, the command lines and the users of processes among them | `docs/operations/data-protection.md:356-373` |

No product role reads heartbeats or events kept apart.

## What the agent does not collect

Based on the four sources above and the fields the agent renders
(`agent/cg-agent/src/cges/emit.rs:53-59`, `:261-317`); on a Linux server, none of this either, nor any process or connection (ADR-0025 §1):

- the name and the domain of the account a process runs as, whose SID alone is sent, and the text of
  a command line past its first 1024 units;
- file activity: the schema has a file class (`schemas/cges/v0.1/classes/1001_filesystem_activity.json`),
  the agent emits none, and ingest accepts the three classes above and no other
  (`services/ingest/src/schemas.ts:264-270`);
- network content: payloads, byte counts, DNS queries, UDP, TLS contents, URLs (but one in a command line);
- file contents, documents, email, browser history or other application data;
- keystrokes, clipboard, screenshots, screen or camera recordings;
- registry, services, scheduled tasks or installed software;
- memory or crash dumps: the product writes, collects and sends none, and does not turn the
  host's off. A host whose dump or Windows Error Reporting policy keeps or sends a dump of the
  agent's process keeps or sends what that memory holds, the agent's private key and the events
  not yet delivered among it; the product neither prevents nor reads it
  (`docs/security/threat-model.md:355`);
- any Security log event other than 4624 and 4625, and the fields of those two listed above as
  left out.

The server cannot ask the agent for more. Since SPEC-037 it can order it three things, to isolate its
host, to release it and to end a process, each given by a person, and none of them collects anything:
the agent answers with how the order ended and with the state of the isolation, in words of a closed
list, and with no path, name or address (`docs/specs/SPEC-037-response-channel.md`, §Data contracts §2).
It takes no order until its endpoint's administrator gives it the server's command key, and on a Linux server it takes none (ADR-0025 §8).

## Data the agent keeps on the endpoint

| Datum | Where | Who can read it |
|---|---|---|
| The agent's private key (Ed25519), sealed with DPAPI at machine scope, its certificate and identity file | `%ProgramData%\CyberGuard\agent\identity\`. On a Linux server, `/var/lib/cg-agent/identity/`, where the key is not encrypted (ADR-0025 §6) | SYSTEM alone (`docs/specs/SPEC-024-agent-installer-service.md:94-100`). On a Linux server, the agent's own account and root, and with it whoever may give orders to its Docker, hosts it or holds a copy of its disk |
| The configuration, and the enrollment token until the agent has enrolled and removed it; on a Linux server, the configuration alone, since the token is in no file there | `%ProgramData%\CyberGuard\agent\agent.toml`; `/etc/cyberguard/agent.toml` | SYSTEM and Administrators; every account of the Linux server, since it holds no secret |
| What the response channel remembers: the server's public command key; the last orders the agent took, by id and sequence, with how each ended; the host's isolation, with the server's addresses and the host's resolvers; no process, path or account | `%ProgramData%\CyberGuard\agent\response.json` | SYSTEM alone (`docs/specs/SPEC-037-response-channel.md`, §Operational §7). An agent run from a console, for development and tests, keeps it in the file that the `[response]` table of its own configuration names (`state_path`, beside `command_key`), with the access that file's directory gives it; the service refuses a configuration with that table |
| The agent's log: host name, server URL, agent id, key fingerprint, certificate end, heartbeat outcomes, when the computer went to sleep and was back, and each order taken or refused, by its id, with what it asked and how it ended; no process or path of an order; no command line and no user of a process; no user, SID, domain, workstation or logon address; on a Linux server, its name, the server URL, the agent id, a renewed certificate's end, the heartbeat outcomes and counts of the journal's lines that gave no event; no account, no logon address and no line of the journal | `%ProgramData%\CyberGuard\agent\logs\agent.jsonl`, at most five archives of about 10 MiB; on a Linux server, its journal | SYSTEM writes, elevated Administrators read (`docs/operations/data-protection.md:45`); on a Linux server, whoever may read its journal |
| The service's starts and stops | The Application event log, source `CyberGuardAgent` | The host's interactive users |

What a default uninstallation and the purge leave behind is in
`docs/operations/data-protection.md:45` and `docs/operations/install.md`, *What the purge is
not*; on a Linux server, in `docs/operations/linux-agent.md`, *Take the agent away*.

## Records the server derives from the events

| Record | What can be personal in it | Store and retention |
|---|---|---|
| Alerts | The ids of the events they cite, none for an alert of ingest's own that an agent stopped or went silent (SPEC-036), whose key names the agent and the time; a deduplication key that names a process, or a connection's direction and port, or a logon's type and status; the agent; the matched attributes: a process's image path and its parent's, which can hold a user name, a connection's two addresses, a logon's SID and source address, never a user name nor a word of a command line; the suppression that marked it, if any | Postgres `ingest.alerts`, no period |
| Incidents | The agent; the assignee, as a user id | Postgres `ingest.incidents`, no period |
| Triage history | Each change of an incident's status or assignee, or an alert's status, with old and new values and the Postgres role that made it | Postgres `ingest.triage_history`, no period; the database refuses to change or delete a row |
| Suppressions | Their rule and conditions, each optional: an agent, an image path or its parent's, a source or destination address or network, a logon's user name, which a viewer never reads; a reason, free text every role reads; the admins who created and revoked them, as user ids | Postgres `ingest.alert_suppressions`, no period; each applies at most 90 days after its creation |
| Rules' states | A rule disabled or enabled again for the org, with the last change's reason and the admin, as a user id | Postgres `ingest.rule_states`, no period |
| Detection controls' history | Each change of a rule's state, with its reason, and each creation, change of expiry and revocation of a suppression, with the Postgres role that made it; no condition's value | Postgres `ingest.detection_control_history`, no period; the database refuses to change or delete a row |
| Agents' silences (SPEC-036) | When a computer stopped being heard and when it came back, which can say when its user was at it: each silence of 15 minutes the agent had not announced, each of 5 after its service was told to stop, and each that ended with the agent started again while the system had not restarted; with what the agent had said, how it ended, whether an alert came before it, and the alert and the incident it raised. An announced shutdown or suspend has none otherwise. An admin or an analyst reads an agent's last 20 and those of an incident's agents; a viewer reads none | Postgres `ingest.agent_silences`: without an alert, deleted 30 days after it ended or the agent was revoked; with one, no period |
| The daily summary's record | Nothing: the org, the day and whether it was sent | Postgres `ingest.silence_summaries`, no period |
| The record of the AI's notices | Nothing: a notice's number, when its email was first and last tried, a failure's code, and when it was sent or given up | Postgres `ingest.ai_notice_sends`, no period |
| Playbook records | Each step's outcome, an isolation's always in dry run; a dry-run email step stores its rendered subject | Postgres `ingest.playbook_executions`, no period |
| Notification emails | An incident's id, severity, title and agent id, never for an alert a suppression marks; and, once a day, the silent computers of an org: each one's host name, which can name a person, cut to 64 characters, its agent's id, when it was last heard and what its agent said then; and the five notices about the AI's triage, with times, an amount or a day, and no data of an event. Sent to `CG_NOTIFY_RECIPIENT` through the operator's relay | Leaves the server; the supplied templates hold no account name, address or event body |
| Webhook posts | An incident's id, org, title, severity, rule id, agent id and the time of the event that raised it, and, from a playbook's step, its rendered text, posted to `CG_NOTIFY_WEBHOOK_URL`; never for an alert a suppression marks | Leaves the server for the receiver the operator chose, often a third party's service; no field an endpoint writes: no host name, user name, process name, image path or address |
| Period reports | None: an org's figures over a range of days, its top rules, its high-severity incidents with their titles, its coverage, its agents' and playbook executions' counts; no requester, assignee, email, user name or host name | Leaves the server with the user who downloaded it, any role; CyberGuard keeps no copy and records each in the audit log with its dates and SHA-256 |

### Orders to the agents

What a person orders an endpoint's agent (SPEC-037), and what the agent answers:

| Record | What can be personal in it | Store and retention |
|---|---|---|
| The order: its id, org and agent, what it asks, the signed command as sent, the reason, who gave it, its times, and the outcome the agent reported, with when | The reason, free text every admin and analyst reads; the person who gave it, as a user id, shown by email; for the end of a process, the event it was ordered from and, in the command, the process's id, its creation time and its image path, which can hold a user name | Postgres `ingest.response_orders`, no period; the database refuses to change an order or its first outcome, and to delete one |
| The order's audit row | The person, their address, the agent, the order's id and, for a process, its event's id; no reason and no path | Postgres `api.audit_log`, no period |
| The command key, which signs the orders | Nothing | Postgres `api.command_key`, its private half sealed by the api (SPEC-028); no route returns it, and `command-key.js` on the server prints the public half |

An analyst or an admin reads the orders, on the dashboard's **Response** page and on a host's; a viewer
reads none (`services/api/src/response/routes.ts:28`, `:57-67`).

Sources: `docs/operations/data-protection.md:213-218`, `:222`, `:256`, `:311-328`.

## Data about CyberGuard's own users and the people who reach it

| Datum | Where | Retention | Who reads it |
|---|---|---|---|
| Each user's email address (the sign-in name), role, status and times | Postgres `api.users` | No period; a user is disabled, never deleted | An admin (users page); analysts see the emails of assignable admins and analysts; every role sees an incident's assignee's email |
| Password | `api.users`, as an Argon2id hash (`services/api/src/auth/password.ts:9-11`) | As the user | No route returns it |
| TOTP secret | `api.users`, sealed by the api with AES-256-GCM (SPEC-028) | As the user | No route returns it |
| Invitations and resets | `api.invitations`: the token's SHA-256 only, at most 72 hours valid, and the pending TOTP secret sealed | No period | The api |
| The audit log: time, acting user, action, target, outcome, request id, client address, and a detail (a role, a status change, a token's uses, an audit view's filters, an explorer search's range and filters, which can hold an address, a path or a logon's user name and domain, how many command lines a reading gave and of what, a suppression's rule and the names of its conditions, an order's id, a period report's dates and SHA-256, the AI's recipient, model and time zone as an admin confirmed them, a price, the ids of a copy of what the AI sent...) | Postgres `api.audit_log`, append-only to the api's runtime role | No period | An admin, through the audit view; each read is itself recorded |
| Sessions: user id, org, role, CSRF token, sign-in and last-use times | Valkey `cgsess:*` | 480 minutes idle and 24 hours at most, both configurable lower | The api |
| Sign-in counters by email address and by client IP address; each user's counters of TOTP confirmations, password changes and refused codes, by user id | Valkey `rl:*` | 15 minutes, restarted by each failure | The api |
| Accepted TOTP codes | Valkey `totp:replay:*` | 90 seconds | The api |
| Client IP addresses of refused enrollments | Ingest's memory, at most 100 000 addresses | 15 minutes, and never past a restart | Ingest |
| The notification recipient's address | `.env` | As set | Root on the host |
| Request lines: the proxy's (client IP address, URI), the api's (its peer is the dashboard), ingest's (each endpoint's IP address) | Docker's `json-file` container logs | Five files of 10 MB per container, unless the operator ships them elsewhere | Root on the host |
| The text of the api's queries, an explorer search's values among them; not the row of an event ClickHouse refused, which ingest and the bundle's configuration keep out (SPEC-021 §Operational §5) | ClickHouse's `query_log`, `text_log` and related tables; the ClickHouse server's own log inside its container | 7 days for those system tables (`deploy/docker/clickhouse/config.d/cyberguard.xml:34-88`); the server log until its rotation by size or the container's removal | ClickHouse's administrator |
| An email address quoted by a Postgres error (a duplicate user) | The Postgres container log | As the container logs | Root on the host |
| Two cookies, `__Host-cgsess` and `__Host-cgcsrf` | The user's browser | Until the browser session ends or the user signs out | The browser |

Sources: `docs/operations/data-protection.md:22`, `:204-235`, `:287-309`. The audit log holds no
email address, password, TOTP code, invitation link or enrollment token
(`docs/operations/data-protection.md:211`).

## Backups

`backup.sh` writes two files, both encrypted with `gpg` (AES256) under `CG_BACKUP_PASSPHRASE`
(`deploy/docker/backup.sh:58-59`): a dump of Postgres, with every record above and what the AI's triage
keeps, and an archive of
ClickHouse's database, with every event of every class, the command lines and the users of processes
included. They do not hold Valkey, the logs or `.env`
(`docs/operations/data-protection.md:356-373`). Keeping and deleting them is the operator's, 365 days
each at the most ([Retention](#retention-as-implemented)). A restore applies the retention periods to
the events it brings back before any service starts.

## Erasure and data-subject requests

- The bundle has no command or route that exports or deletes one person's data
  (`docs/operations/data-protection.md:398`). A user of CyberGuard is disabled, which ends their
  sessions and keeps their rows.
- An endpoint's events leave ClickHouse at the end of their period, and a process's command line and
  user 365 days after their arrival at the latest. The one lever that removes
  them sooner is a shorter period for the whole class, 7 days at the least, which applies to every
  person alike (`docs/operations/data-protection.md:400`). What Postgres keeps of an endpoint's
  people, an alert's matched attributes, a suppression's `user_name` condition, an explorer
  search's audit row and the image path of a process ordered ended, stays without a period (above).
- The whole installation is erased with `docker compose down -v` and the removal of the backups,
  `.env` and shipped logs (`docs/operations/data-protection.md:377-392`); that is logical
  deletion, not a secure erasure of the media.
- **[Owner] [Counsel]** How a client answers a request of access or erasure by an employee whose
  logons or processes are stored, given that the product can neither export nor delete one
  person's events, needs a documented position before the sale (roadmap step 9,
  `docs/product/roadmap.md:803-806`).

## What leaves for the AI

**The AI triage is off as installed.** Its evaluation passed on 2026-12-31 (SPEC-039 §Operational §13), and three
things come before a client turns it on (`docs/operations/ai-triage.md`, *Before it is turned on*). This section
says what it does once it is on.

**Two people turn it on.** The operator writes the vendor's address, the model and the client's own key in
`.env`; with no key, neither of the AI's two containers runs and the network with their way out does not
exist. Then an admin of the organisation turns it on in the dashboard, with a fresh code, on a form that
names the recipient, the model and what leaves. Another address, another model or a new kind of data turns
it off until an admin confirms again, even if what they had confirmed comes back. The vendor is one the
client chooses and pays; CyberGuard receives nothing. **[Counsel]** The vendor is then the client's processor, and the client will very probably need an
impact assessment (ADR-0024 §Context 6).

**What leaves** is one text for each different act of the processes, connections and logons of Windows that arrive
while it is on: the same act is not sent again for 30 days, or for the period of its class when that is shorter.
The text is made of the words of a public list that ships with the product, of placeholders and of short
numbers, and of nothing else
(SPEC-038 §Data contracts §1 to §3).

- **The filter does not look for secrets or names.** It lets through what the list knows and describes the
  rest: a user is `<user-1>`, a computer `<host-1>`, an address its kind, an unknown program or text its
  length in steps and its kind of characters. A SID says its kind and, for one of the groups that every Windows
  or every domain has, which group it is; those name nobody.
- **An event leaves whole through the filter or not at all.** One whose command line was cut or not read, is
  too long, or gives a text that the checker refuses is not sent, and reads *not rated* with why. A second
  program, which knows only the list and the form of the placeholders, checks each text again before it sends it.
- **Nothing of an event that is not of Windows** is read by the filter, sent or kept, but for its mark, which
  reads *not rated* with why: the evaluation was of Windows' events alone (SPEC-042 §Data contracts §6).
- **What it can still say** (R22 of the [threat model](threat-model.md)): the kind of programs in use, how many
  and at what hours, and the shape of an unknown text, under the client's own account with the vendor. A word of
  the list, or a short number, that is part of a password can leave where nothing in the line says that it is one
  (SPEC-038, F5).
- **With it go** whether the act was seen before in the organisation (never, here, few, many) and the part of
  the day. No event, no original line and no id of an organisation, an agent or an event goes.

**What comes back** is a probability for each of a few questions, from which the product works out a mark: low,
medium or high. It judges acts and not people, and may not be used to evaluate workers. It changes no alert,
closes nothing and orders nothing, and a low mark hides nothing.

**What the server keeps**, in Postgres's schema `ai`:

| Record | What can be personal in it | Kept |
|---|---|---|
| Each text asked about, with its recipient, its model, its answer and its rating | The computer and the time of the event it was made from; the text itself holds no name | Rated medium or high, 365 days from the arrival of the oldest event it holds; else 30; or the period of the event's class, if shorter |
| The map of a text, from its placeholders to what they stand for | Users' names, SIDs, addresses, host names and pieces of command lines. The AI's reader alone reads it | As its text |
| The mark of each event read, or why it has none | The agent and the event, by id | As its text; 30 days, or the class's period, with none |
| When each act was last seen, and on which computers, at most six | The agent, by id; the act is a hash | The class's period, 365 days at most |
| A copy of what was sent, asked for by an analyst or an admin | The text with the names back | One hour |
| Each switch, price and request for a copy, each day's spending, the notices and the daily checks | The person who acted, by user id | No period, as the audit log |

What is past its end is in no answer of the api, and is deleted within minutes, with the AI on or off. When the
operator removes the key, what was kept goes 30 days later, and a key put back before then keeps it. A backup can
hold it longer, as it holds the events ([Backups](#backups)).

## Open points

- **[Owner] [Counsel]** The controller and processor roles, the data-processing agreement, and the
  vendor's access for support, if any.
- **[Owner]** A switch per source on the agent (logons, connections, command lines), which the code
  does not have.
- **[Owner] [Counsel]** The default periods, and a period for the Postgres records about people.
- **[Owner] [Counsel]** A per-person export and erasure, or the documented position that stands in
  for it.
- **[Counsel]** Whether the employee-monitoring rules of the client's jurisdiction ask for more than
  the facts above (notice to staff, consultation, proportionality); this document does not decide
  it.
