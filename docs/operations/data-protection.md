# Data protection

This document is for the data protection officer who keeps the record of processing of an organisation that runs CyberGuard. It lists the personal data one installation of the bundle holds: where it is kept, who reads it, how long it stays, what is encrypted, what leaves the server, what the backups hold, and how it is erased. The purposes and the legal basis of the processing are the organisation's to record; the periods it decides are applied by the settings this document names, which [configuration.md](configuration.md) describes with the other bundle variables.

A command runs as root in the bundle's directory. `<project>` is the installation's project name: `cyberguard-enterprise`, unless `.env` sets `COMPOSE_PROJECT_NAME` ([configuration.md](configuration.md)). Each volume of the installation is named `<project>_<name>`.

## Whose data

- The people who use the Windows endpoints an agent runs on: the logons to their accounts, and the processes and network connections of those hosts, with the command line each process was started with and the account it runs as.
- The people with an account on a Linux server an agent runs on: their logons by SSH and their uses of sudo; and whoever tries to enter it, by the address they try from. An installation with no agent on a Linux server holds none of these.
- The hosts at the other end of a connection or a network logon, and the people who use them: their IP addresses and workstation names.
- CyberGuard's users, who sign in to the dashboard: their accounts, their sign-ins and their actions.
- The clients that reach the dashboard, by IP address.
- The recipient of the incident notifications, by email address.

## Where it is kept

| Place | What it holds |
|---|---|
| `<project>_ch_data` | ClickHouse's database `cyberguard`: `cges_events`, the endpoints' events, `cges_quarantine`, the events ClickHouse refused to store, and `heartbeats`. The ClickHouse server also keeps its system log tables there ([ClickHouse's own logs](#clickhouses-own-logs)). |
| `<project>_pg_data` | Postgres's database `cyberguard`: ingest's schema `ingest` (agents and their silences, enrollment tokens, the CA, alerts, incidents, the triage history, playbook records, the rule catalog, the rules' states, the suppressions, the detection controls' history and the orders to the agents), the api's schema `api` (users, invitations, the audit log, the forensic key, the command key) and the AI's schema `ai` ([The AI triage](#the-ai-triage)), empty until the triage is on. |
| Ingest's memory | The IP addresses from which ingest refused enrollments for their tokens, with the refusals' times, for its limit on refused enrollments: at most 100 000 addresses, each counted for 15 minutes and held, at the longest, until ingest restarts. The limiter writes them to no store and no backup; ingest's request lines hold the same addresses in the container logs ([Logs](#logs)). |
| `<project>_redis_data` | The key-value store, Valkey (the compose's service `redis`), which runs with its append-only file on: sessions, rate-limit counters, TOTP replay keys and heartbeat nonces. |
| `<project>_ch_backups` | ClickHouse's backup disk: a backup's archive, in clear, while `backup.sh` or `restore.sh` runs. |
| `<project>_ingest_certs`, `<project>_proxy_data`, `<project>_proxy_config` | Ingest's server certificate and key, and the proxy's state. Certificates/configuration can identify deployment hosts; these are not stores of endpoint events. Private keys require protected custody. |
| The container logs | Each container's output, written by Docker's `json-file` logging driver and rotated by size ([Logs](#logs)). |
| The `clickhouse` container | The ClickHouse server's own log, in files that no volume holds ([ClickHouse's own logs](#clickhouses-own-logs)). |
| `CG_BACKUP_DIR` | The encrypted backups: the directory `backups` of the bundle's directory, unless `.env` names another ([Backups](#backups)). |
| `.env` | The secrets, the relay's credentials, the notification recipient's address, the webhook's URL and, when the operator writes them, the address, the model and the key of the AI's vendor. |

## The endpoints' events

Ingest writes each event an agent delivers as one row of `cges_events`. Every row carries the agent's id, the platform the agent enrolled as, the event's id and class, the event's time as the endpoint's clock gave it, and the time it arrived at the server (`arrived_at`). The enrollment request and each heartbeat carry the endpoint's host name, which can name a person, its platform and the agent's version. Ingest keeps the last of each on the agent's row in Postgres ([Postgres](#postgres)); a row of `cges_events` names its endpoint by the agent's id alone. Ingest accepts the three classes below and no other: the three from an agent that enrolled as `windows`, logons alone from one that enrolled as `linux`, and none from any other.

| Class | What a row holds |
|---|---|
| Process activity, 1007 | A process's start or end: its id and its parent's, its unique id, its name, its image path, its creation time, on a start as the kernel records it too, and, on an end, its exit code. The image path can hold a user name. On a start, also its command line, with the secrets the agent knows replaced, the SID of the account it runs as, and three marks about them ([The command line and the user of a process](#the-command-line-and-the-user-of-a-process)). The column `subject_user_sid` exists and is empty. |
| Network activity, 4001 | A TCP connection a process of the endpoint opened or accepted, over IPv4 or IPv6: the source and destination IP addresses and ports, the direction, and the process's id. The agent does not report its own connections. |
| Authentication, 3002 | A logon to an account on the endpoint, successful or failed ([The logon telemetry](#the-logon-telemetry)); on a Linux server, one by SSH or a use of sudo ([The logons of a Linux server](#the-logons-of-a-linux-server)). |

`heartbeats` holds one row per heartbeat that passes ingest's checks of its agent, its time, its nonce and its signature: the agent's id, the heartbeat's sequence number, the times the agent sent it, its status, the agent's uptime, its nonce, and its arrival. A heartbeat refused after those checks, because its events could not be stored, keeps its row.

`cges_quarantine` holds each event that ClickHouse refused to store when ingest inserted it alone, and that ingest kept apart rather than have its agent resend it without end (SPEC-017 Amendment 2026-12-08, the second): the agent's id and org, the heartbeat's sequence number, the event's id and class, ClickHouse's number and name for the error, the time it arrived, and the event as the agent sent it, its JSON text in base64, a process's command line and its user's SID in it. Detection and the api read none of it; the administrator reads it with `clickhouse-client`.

On the endpoint, the agent keeps the events it has not yet delivered in memory and writes none to disk. What it keeps on a Linux server is [below](#the-logons-of-a-linux-server); the rest of this paragraph is Windows'. Installed as a service, it writes its log to `C:\ProgramData\CyberGuard\agent\logs\agent.jsonl`, rotated into at most five archives of about 10 MiB each ([install.md](install.md#the-agents-exit-codes) gives the bounds); only SYSTEM writes these files and only elevated Administrators read them. The log carries the endpoint's host name, which can name a person, and the server's URL at each start, the agent's id, its key's fingerprint, the end of its certificate, its heartbeats' outcomes, when the computer went to sleep and was back, which can say when a person was at it (on one with Modern Standby nothing is written, since that would be each time its display turns off), and, of each order it took or refused, the id, what it asked and how it ended, never the process or its path (SPEC-037 §Operational §11), and names no user, SID, domain, workstation or address of a logon (SPEC-020 §Operational §11), nor a process's command line or its user (SPEC-021 §Operational §5). Beside `agent.toml`, `response.json` keeps what the agent has to remember of the orders: the server's public command key, the last orders by id with how each ended, and the host's isolation, with the server's addresses and the host's resolvers; it names no process, path or person, SYSTEM alone reads it, a default uninstallation keeps it and the purge removes it. Run by hand, the agent writes its log to its standard output and keeps no log file. The Application log keeps the service's starts and stops under the source `CyberGuardAgent`, readable by the host's interactive users; after an uninstallation Windows keeps the entries and their strings, which hold each entry's text, without the source's message table. A default uninstallation keeps all of these and the agent's identity and configuration, with its token until the agent has enrolled and removed it, and a staged `agent.toml.setup` the service never adopted, which holds the token; the purge removes the log and the agent's identity, configuration and token from `C:\ProgramData\CyberGuard`, erases none of them securely, and leaves what the setup's custody verb moved out of that directory into an inputs' directory, an identity among it ([install.md](install.md#repair-with-the-custody-verb-and-no-removal-by-hand)), the Application log's entries, Burn's and Windows Installer's logs of the setup, which hold the setup's variables, properties and command lines and have not been read for the account or the computer's names they may hold, and the inputs' directory, with a bootstrap file not yet deleted; backups, shadow copies, the page file and dumps keep what they hold, and the server keeps the agent and its events ([install.md](install.md#what-the-purge-is-not)).

## The logon telemetry

The agent reads its host's Windows Security log and reports each logon written there while it runs: a successful one (event 4624) or a failed one (event 4625). A host whose audit policy does not log logons sends none, and the agent cannot tell that from a host where nobody signed in. A logon while the agent is not running is not reported.

- A record that names no account SID, or whose time is before 1970, is not reported, whether its logon succeeded or failed.
- A successful logon is not reported when its account is not a person's: `SYSTEM` (`S-1-5-18`), `LOCAL SERVICE` (`S-1-5-19`), `NETWORK SERVICE` (`S-1-5-20`), a service SID (`S-1-5-80-…`), an application pool (`S-1-5-82-…`), a virtual machine (`S-1-5-83-…`), a user-mode driver (`S-1-5-84-…`), the Window Manager (`S-1-5-90-…`), the Font Driver Host (`S-1-5-96-…`), and a computer account, whose name ends in `$`.
- Every other successful logon is reported, the anonymous logon (`S-1-5-7`) included.
- Every other failed logon is reported.

Each logon row holds, beside the agent's id and the time:

| Column | What it holds |
|---|---|
| `user_uid` | The account's SID. |
| `user_name`, `user_domain` | The account's name and domain as the event wrote them. On a failed logon both are `<withheld>` unless its failure code names an existing account: a wrong password; an account locked out, disabled or expired; a password expired or that must change; a logon outside the account's hours, from a workstation it may not use, or of a type it is not granted. A person sometimes types a password into the name field; no length or other trace of a withheld name is kept. |
| `logon_type_id` | The logon type. |
| `status_id`, `status_code`, `status_detail` | Success or failure and, on a failure, its two codes. |
| `auth_protocol`, `auth_protocol_id` | The authentication package. |
| `src_ip`, `src_hostname` | The source's IP address and workstation name, when the event has an address. |
| `elevated_token` | On a success, whether the token was elevated. |

No other field of the event is kept: not the logon's ids, its process, the source port, or the event as written.

The logon telemetry is personal data: each row ties an account, and through it a person, to a host and a time, and a network logon to the address it came from. The threat model records the logons, and the connections, as personal data. The api's ClickHouse user reads them, as it reads the process events, and the api returns a logon or a connection as an event an incident's alerts cite, as an event the explorer finds, and, on the page of an alert a logon raised, that logon's user name, to an admin or an analyst alone ([Who reads what](#who-reads-what)). Detection reads them: nine rules read connections and eight read logons. Two of these eight count logons by the account's name, and no alert of theirs holds it. Detection also reads a logon's SID and user name, to compare them with a suppression's conditions, and keeps the name in memory alone. An alert a logon raised keeps the logon's SID and source address, and an alert a connection raised the connection's two addresses, never a user name ([Postgres](#postgres)). Logons are kept for `CG_RETENTION_LOGON_DAYS`, 365 days by default ([Retention](#retention)).

### The logons of a Linux server

An agent that enrolled as `linux` sends its logons by SSH and its uses of sudo, accepted or refused, and no process and no connection (SPEC-042 §Data contracts §4; ADR-0025 §3). [linux-agent.md](linux-agent.md) installs it, and has what the people who enter that server are told first. Beside the agent's id and the time, a row holds:

| Column | What it holds |
|---|---|
| `logon_service` | `ssh` or `sudo`; empty in every row of Windows. |
| `user_uid` | The account's number, or `-` when it is not known. |
| `user_name` | The account's name, or `-` when it is not known. When the account does not exist it is `<withheld>`: people type passwords in that field, and ingest refuses the whole request of an agent that says that the account does not exist and sends a name. `user_domain` is always `-`. |
| `status_id`, `logon_outcome` | Accepted or refused and, when refused, one word: `no_such_account`, `wrong_credential`, `not_allowed` or `unknown`. |
| `logon_target_user` | For sudo, the account it turns into; `-` when it is not known, and `<withheld>` when the server has no such account, since what is typed there is any text. |
| `auth_protocol`, `auth_protocol_id` | For SSH, the method, such as `publickey` or `password`. |
| `src_ip` | For SSH, the address it came from. |
| `logon_type_id` | 10 for SSH and 99 for sudo. |

The command given to sudo, its directory and its terminal, the fingerprint of a key, the source port and the rest of the journal are never sent. On the Linux server itself, the agent keeps the logons it has not delivered in memory and writes none to disk. Its folder, `/var/lib/cg-agent`, holds its key, which is not encrypted, its certificate and its id. Its log goes to that server's journal: it carries the server's name, which can name a person, the URL of the CyberGuard server and the agent's id, and no account, no address of a logon and no line of the journal. A removal of the package keeps the folder; a purge deletes it, and leaves the log's lines until the journal drops them ([linux-agent.md](linux-agent.md#purge-it)).

These rows are personal data as Windows' logons are, and are kept for the same period: each ties an account, those of services among them, to a server and a time, and a logon by SSH to an address. A server on the internet is tried all day by strangers, whose addresses are kept with each try. **In this version** no rule of detection reads them, since a rule reads the events of its own platform alone. So no alert cites one, and no forensic export or report holds one. The explorer shows them, and an incident's timeline those of its computer: the account's number, the service and the outcome to every role, and the account's name and `logon_target_user`, which is a name too, to an admin or an analyst alone. For a viewer the api does not ask the store for either. The AI's triage leaves them out ([What leaves the server](#what-leaves-the-server)).

## The command line and the user of a process

Of each process that starts on its host while it runs, the agent also reports the text the process was started with and the account it runs as (ADR-0020, SPEC-021). An agent from before this capture reports neither, and its rows say so.

| Column | What it holds |
|---|---|
| `process_command_line` | The command line: the program and its arguments, as the person, the script or the program that started it wrote them, with its secrets replaced as below. Windows gives the agent at most its first 1024 characters (UTF-16 units); the rest reaches nobody. |
| `process_user_uid` | The SID of the account the process runs as. The agent asks for no name or domain. A logon of the same account, when one was reported, holds its name, for whoever may read it. |
| `process_cmd_line_redacted` | Whether the agent replaced something in the line. |
| `process_cmd_line_possibly_truncated` | Whether the line filled those 1024, so that its end may be missing. |
| `process_kernel_record_unavailable` | Whether the process was reported without its line and its account: both are then unknown, not empty. |

The end of a process carries neither.

Both are personal data. A command line names files, folders, addresses, accounts and people, in text that whoever starts the process writes freely, and a SID ties it to an account, and through it to a person. Together, with the host and the time, they say who ran what, and when.

### Which secrets are replaced

Before a command line leaves the endpoint, the agent puts `<redacted>` in place of what a fixed list of rules takes for a secret. The rules hide:

- what follows a name that says it is a secret, such as `password=`, `--token` or `DB_PASSWORD:`, and what the HTTP headers `Authorization` and `Cookie` carry;
- the password in a web address or in `user:password@host`;
- a key or a token known by its form, such as a private key, a JSON web token or the access keys of some cloud services;
- the password that a program the list names takes by its position or after a short switch, `net use`, `net user`, `schtasks`, `cmdkey`, `psexec`, `mysql` and `sqlcmd` among them;
- in any program, the password in `user:password` after a user's switch, and what follows `-p` beside a user;
- what a command writes through a pipe into a program that reads a password;
- the same inside a script given to `cmd`, to PowerShell or to a Unix shell, the encoded script of PowerShell's `-EncodedCommand` included.

They err toward hiding: some words that are no secret go too, such as the word after `password` in a search. The mark in the text and the column `process_cmd_line_redacted` show that something was hidden.

### Which secrets are not

The list lowers the number of secrets that reach the server. It does not promise that none does. A secret it does not know is sent as it was typed and kept as long as its line:

- a password given by its position, or after a short switch with no user beside it, in a program the list does not name;
- a secret under a name that says nothing, or in the path of an address the list does not name;
- the rest of a password that holds a blank and was typed without quotes;
- a password that reads as something else: a switch, a harmless word such as `none`, the address of a file, a short number that reads as a port;
- a name and its value apart, or joined by a sign other than `=` or `:`, in a form the list does not know;
- several words that a command writes into a program not known to read a password;
- a value that a shell puts together only when it runs, or that is quoted many times over;
- a secret in an encoding other than `-EncodedCommand`'s;
- a password written to a file or given to a database's stored procedure;
- a secret that only what came after the first 1024 characters would have shown to be one.

SPEC-021 §Data contracts §1 gives every rule, and an example of each form that is not hidden (*What is not hidden*). Nothing else in a line is filtered: the names of people, documents and folders in it stay.

### Who reads them

- **Detection**, in ingest, reads both with each start of a process, in memory alone. 23 of its rules look for words in the line (SPEC-040), and none reads the SID.
- **The AI's reader** reads both where the triage is on, which it cannot be in this version. What it keeps of them, and what an analyst or an admin can be shown, is in [The AI triage](#the-ai-triage).
- **An analyst or an admin who asks** reads the line, never the account, of the processes that an alert or an incident cites, or of one event of the explorer or of a host's timeline (SPEC-041). A viewer is refused. Before a line is sent, the audit log records who asked, of what and how many lines, and none of the text. The product keeps no copy of what it showed. An incident's list of events, a search, an export and a report still carry neither ([Who reads what](#who-reads-what)).
- **Nothing else holds them**, but the events kept apart, the backups and, once the triage has been on, the pieces of them that the schema `ai` keeps. No alert, incident, notification, playbook record, suppression, order, audit row or log line of the product carries a command line or the SID of a process's user. The alert of a rule that read a line names the rule, whose title says what kind of command it was.
- **Who else can read them:** whoever holds the credential of ingest's ClickHouse user or of its administrator, and so whoever administers the server; whoever holds the api's, the lines and not the accounts, with no record of it; and whoever holds a backup and its passphrase.

On the endpoint, the line as it was typed, its secrets in it, stays in the agent's memory until its event is made ready to send or is dropped, which an outage of the server delays without a limit, and passes through the memory of Windows' own event tracing, which an elevated program of the endpoint can read too. The agent writes no command line and no SID of a process's user to its log or to any file. It does not clear the memory it frees, and Windows may write that memory to its page file or to a dump.

### How long they are kept

Both columns are emptied 365 days after their row arrived. No setting changes that, nor the list of rules. A shorter `CG_RETENTION_PROCESS_DAYS` deletes the whole row sooner; a longer one keeps the row and its three marks, with both columns empty. ClickHouse empties them as it deletes a row, at a merge, so either may outlive its 365 days by the time a merge takes. An event of a process kept apart, whose text holds both, is deleted at the end of its class's period and 365 days after its arrival at the latest. A backup can hold them longer ([Backups](#backups)).

### What they are kept for

For three uses: detection's rules, the triage of events with an AI model, and an analyst's investigation, which reads the command line of a process when a person asks for it (SPEC-041). **The rules read the command line.** 23 of them look in it for the commands of ten kinds of attack: a command that a deception has a person paste, hidden or encoded PowerShell, downloads with Windows' own tools, backups deleted, the antivirus, the firewall or the logs turned off, theft of the system's passwords, programs set to start by themselves, accounts created, movement to other computers, and data sent out or tunnels (SPEC-040). They compare text, and a match raises an alert that a person reads. **No rule reads the SID** (`docs/product/roadmap.md`, §B3): the triage alone would. The triage is built, and it is off: in this version it cannot be turned on, and it does not count as a reader until its evaluation has passed ([The AI triage](#the-ai-triage)). No release that captures the two is published before something reads each: that is met for the command line, and open for the SID (`docs/security/release-protection.md`). Neither leaves the server as it is, but for a line that an analyst or an admin asks for, which goes to their browser. With the triage on, what leaves is a text made from the event, with the words of a public list, placeholders and short numbers alone.

## The AI triage

A model outside the server can mark each new act on an endpoint as low, medium or high (ADR-0024, SPEC-038, SPEC-039).

**It is off as installed.** While it is off nothing is sent, and nothing below is kept. Its evaluation passed on 2026-12-31, and three things come before a client turns it on ([ai-triage.md](ai-triage.md#before-it-is-turned-on)). The rest of this section is what the record of processing needs before the organisation does.

### Who turns it on

Two people. The operator writes the vendor's address, the model and the organisation's own key in `.env` ([configuration.md](configuration.md#the-ai-triage)). Then an admin turns it on in the dashboard, with a fresh code, on a form that names the recipient, the model, what leaves and what the vendor may do with it. If the address, the model or the kind of data changes, it goes off until an admin confirms again, even if what the admin had confirmed comes back. Turning it off takes no code, and what waited is dropped. The audit log has each switch, with the model and the version of the form, and with the recipient when it was turned on.

The vendor is one the organisation chooses and pays, under its own account and contract, and so its processor. CyberGuard receives nothing. The organisation will very probably need an impact assessment before it turns the triage on: that is its counsel's to confirm.

### What leaves the server

One text for each different act of the processes, connections and logons of Windows that arrive while it is on. The same act is not sent again for 30 days, or for the period of its class when that is shorter. A text holds the words of a public list that ships with the product, placeholders and short numbers, and nothing else:

- a user is `<user-1>`, a computer `<host-1>`, an address `<address-1 private>`, a SID its kind and, for one of the groups that every Windows or every domain has, which group it is;
- a program, a domain or a text that the list does not hold is described: its length in steps, its kind of characters, whether it looks random and which known name it resembles;
- two facts of the server's go with it: whether the act was seen before in the organisation (never, here, few, many), and the part of the day.

The filter does not look for secrets or for names: it lets through what the list knows, and describes the rest. An event leaves through it whole or not at all. One whose command line was cut or could not be read, is too long, or gives a text the check refuses is not sent and reads *not rated*, with why. So does every event of a computer that is not of Windows, which the filter does not even read: its evaluation was of Windows' events alone. A second program checks each text again before it sends it, over HTTPS, to the one address of `.env`.

What a text can still say: the kind of programs the organisation runs, how many and at what hours, and the shape of an unknown text, all under the organisation's own account with the vendor. A word of the list, or a short number, that is part of a password can leave where nothing in the line says that it is one (SPEC-038, F5).

### What it does with people's data

It judges acts and not people: no answer scores or ranks a person, and it may not be used to evaluate workers. A mark changes no alert, closes nothing and orders nothing, and a low one hides nothing.

### What the schema `ai` keeps

| Table | What it holds | Kept |
|---|---|---|
| `ai.texts` | Each text asked about, the event it was made from with its agent and its time, the recipient, the model, the answer and the rating | Rated medium or high, 365 days from that event's arrival; else 30; or the period of the event's class, if shorter |
| `ai.maps` | What each placeholder of a text stands for: names of users and computers, SIDs, addresses and pieces of command lines | As its text |
| `ai.event_marks` | For each event read, its agent and its id, and its text or why it has none | As its text; with none, 30 days, or the class's period if shorter |
| `ai.acts` | A hash of each act, and when each computer, of six at most, last had it | The class's period, 365 days at most |
| `ai.copies` | A copy of what was sent that an analyst or an admin asked for, with the names back | One hour |
| `ai.switches`, `ai.prices`, `ai.copy_requests` | Who turned it on or off, wrote a price or asked for a copy, by user id, and when | Without a period |
| `ai.usage`, `ai.notices`, `ai.daily_checks`, `ai.functions`, `ai.cursors`, `ai.installation` | The texts and tokens of each day, the notices, the checks with invented events, and the state of the service. No personal data | Without a period |

What is past its end is in no answer of the api, and ingest deletes it within minutes, with the triage on or off. When the operator removes the key, what the first five rows hold goes 30 days later; a key put back before that day keeps it.

### Who sees it

- **The mark**: every role.
- **A copy of what was sent**, one event at a time: an analyst or an admin, for an hour, and only the one who asked. It shows the text that left and the same text with the names back. The request and the reading are two rows of the audit log. The AI's reader gives at most 30 an hour for each organisation.
- **The maps**: the AI's reader alone. The api's credential cannot read them, nor a text but in a copy.

## Accounts, records and sessions

### Postgres

| Table | What it holds |
|---|---|
| `api.users` | Each user's email address, which is the sign-in name; the password as an Argon2id hash; the TOTP secret, encrypted, and whether it is confirmed; the role and the status; when the user was created, last changed and last signed in. A user an admin creates or resets holds no password and no secret until the user completes the invitation. |
| `api.audit_log` | Authentication, account-management, enrollment-token, agent-revocation, always-on-mark, agent-order, triage, refusal, forensic-document, period-report, event-search, command-line-reading, detection-control and audit-read records: time, acting user when available, action, target, outcome, request id and client address where the action has them, and details: a user's role, or a change of a role or a status with its old and new value; an invitation's kind and end; a token's uses and end; an order's id and, for the end of a process, its event's, never the order's reason or the process's path; an agent's always-on mark before and after; an incident's old and new assignee, as user ids; a refusal's reason and route; what the forensic key signed; a period report's two dates and the SHA-256 of the PDF sent; for each search of the explorer and each read of a host's timeline, written before it runs, its range, its page size, its agent and every filter it gave, which can be an address, an image path, a process's uid, a logon's SID, or a logon's user name and domain; for each reading of command lines, written before they are sent, whether it was of an alert, an incident or an event, the agent, and how many events and lines were given, never a line; a suppression's rule, the names of its conditions and its expiry, or its old and new expiry, never a condition's value or a reason; for the AI, the recipient, the model, the versions and the time zone an admin confirmed, or the price written, and the ids of an event and its agent whose copy someone asked for or read, never the text; and, for each read of the audit view or of the detection controls' history, the view and the filters the admin gave, a user's id among them. A revocation's reason is not in it. An admin's creation of a user names the admin; the host's command creates a user with no authenticated acting user or HTTP client address; an invitation's own steps name the invited user; a failed sign-in for an unknown account has no user id. It holds no email address, password, TOTP code, invitation link or enrollment token. |
| `api.invitations` | Each invitation and password reset of a user: the user's id, the org, which of the two it is, the token as its SHA-256 alone, when it was issued and when it expires, at most 72 hours later, and when it was completed or withdrawn. Once its holder has asked for it, the TOTP secret its completion enrolls, encrypted, which its completion, its withdrawal or a new invitation of the user clears; an invitation that expires keeps it. The token itself is not kept. |
| `ingest.alerts`, `ingest.incidents`, `ingest.playbook_executions` | Alerts, incidents and playbook execution records name agents/rules and cite events by id; an alert's deduplication key names a process, or a connection's direction and port, or a logon's type and status. Each alert detection writes keeps its matched attributes, the values a suppression's conditions can read: a process's image path and its parent's, which can hold a user name; a connection's source and destination addresses; a logon's SID and source address, never its user name. An alert of a rule that reads the command line keeps the two paths and no word of the line. An alert a suppression marked names it, and is kept, listed and counted like any other. An incident's `assigned_to` is a user's id, which an admin or an analyst sets through the api, as they set an incident's status and an alert's, each change recorded in the audit log and the triage history. A dry-run email step stores its rendered subject in its detail, so operator-supplied templates can add personal data to these records. |
| `ingest.triage_history` | Each change of an incident's status or assignee, and of an alert's status: the incident or alert, the field, its old and new value, the time, and the Postgres role that made the change, not the person. An assignee is a user's id. The database writes a row on each such change and refuses to change or delete one. The audit log's row of the same change names the user. |
| `ingest.detection_rules` | The catalog of the rules ingest loaded: each rule's id, title, level, category, severity, class and ATT&CK tactics and techniques, whether the last start loaded it, and when it was first and last loaded. It holds no personal data. |
| `ingest.rule_states` | Each rule an admin disabled for the org, or enabled again: the state, the last change's reason, a text of the admin's that can name a person, its time, and the admin's user id. |
| `ingest.alert_suppressions` | Each suppression an admin created: its rule; its conditions, each optional: an agent, an image path or its parent's, which can hold a user name, a source or destination address or network, and a logon's user name; its reason, a text of the admin's that can name a person and that every role reads; its expiry, at most 90 days after its creation, which the database enforces; its creation and its revocation, with their times and the admins' user ids. A viewer never reads a `user_name` condition's value. |
| `ingest.detection_control_history` | Each change of a rule's state, with its reason, and each creation, change of expiry and revocation of a suppression: the object, the field, its old and new value, the time, and the Postgres role that made the change, not the person. The database writes a row on each such change and refuses to change or delete one; it holds no condition's value. The audit log's row of the same change names the admin. |
| `ingest.agents`, `ingest.enrollment_tokens` | Each enrolled agent's id, org, public key, certificates and times; the host name, platform and agent version the endpoint last sent, each cut to 255 characters; the platform it enrolled as, `windows`, `linux` or `other`; the identifier of the token that enrolled it; its revocation, with its time and its reason, a text of the operator's that can name a person; its copy flag, with the starts of its process that its last heartbeats gave ([agent-identity.md](agent-identity.md#what-the-server-holds-of-an-agent)); and what the agent last reported of the orders it takes: the id of the command key it was given, the last order it accepted, whether its host is isolated and since when, the time the server last recorded a change of these, and when the agent last refused an order for its signature; whether the endpoint is a server or a workstation, why the agent last said it was leaving (a stop of its service, a shutdown or a suspend), when its last silence of 5 minutes or more began and ended, how, and what it had said before; whether an admin marked it as always on or not; and the silence last listed in each part of the daily summary. When a computer sleeps and wakes says when its user works: the row keeps the last silence alone. Each enrollment token as its SHA-256 alone, under an identifier, with its org, scope, state, uses and times: the token itself is not kept. Who issued or withdrew a token on the dashboard is in the audit log's `token.issue` and `token.withdraw` rows; the host's command records no issuer. |
| `ingest.agent_silences`, `ingest.silence_summaries` | Each silence of 15 minutes that the agent had not announced, each of 5 after its service was told to stop, and each that ended with the agent started again on a system that had not restarted: the agent, when it began and ended, how it ended, what the agent had said, whether an alert came before it, and the alert and the incident it raised, if any. No other announced shutdown or suspend has a row. And, for each org and day, whether the daily summary was sent. |
| `ingest.ai_notice_sends` | For each notice about the AI's triage, its number, when its email was first and last tried, the code of the last failure, and when it was sent or given up. |
| `ingest.response_orders` | Each order an admin or an analyst gave an agent: the agent, whether to isolate its host, release it or end a process, the signed command as sent, the order's reason, a text of the person's that can name another, the person's user id, its times, and the outcome the agent reported. For the end of a process, the event it was ordered from and, in the command, the process's id, creation time and image path, which can hold a user name. The database refuses to change an order or its first outcome, or to delete one. |

### The key-value store

| Keys | What they hold | Expiry |
|---|---|---|
| `cgsess:*` | A session: the user's id, org and role, its CSRF token, its sign-in time and its last use. | `CG_SESSION_IDLE_MINUTES` after its last use, 480 minutes by default, and `CG_SESSION_MAX_HOURS` after its sign-in at the latest, 24 hours by default. |
| `rl:*` | The sign-in counters, by the email address a sign-in gives and by the client's IP address, which the invitation's page counts too; each user's counters of TOTP confirmations, of password changes and of the codes refused to their acts on users and to their orders; and each invitation's counter, by the SHA-256 of the token presented. | 15 minutes after the first attempt a counter counts, restarted by each failure. |
| `totp:replay:*` | Each accepted TOTP code, by user id. | 90 seconds. |
| `nonce:*` | Each heartbeat's nonce. | 10 minutes. |

The backups leave the key-value store out ([Backups](#backups)).

The browser holds two cookies of the dashboard's, `__Host-cgsess` (the session) and `__Host-cgcsrf` (its CSRF token), `HttpOnly`, `Secure` and `SameSite=Strict`, until the browser's session ends or the user signs out.

## Who reads what

Each service reaches each store with its own credential, granted what its code uses.

| Store | Credential | What it reads and writes |
|---|---|---|
| ClickHouse | `cg_ingest`, ingest | Reads and inserts every row of `cges_events`, `cges_quarantine` and `heartbeats`. |
| ClickHouse | `cg_api`, the api | Reads two views of `cges_events`, and nothing of the table. `cyberguard_api.cges_events` has the rows of classes 1007, 4001 and 3002 alone, and of them the columns its queries use, which are neither a process's command line, nor the SID of its user, nor the three marks about them, nor an event's platform. `cyberguard_api.process_command_lines` has, of each process's start alone, its org, agent, id and time, its command line and the three marks, never the SID of its user. Writes nothing; no heartbeat. Each view reads the table with the rights of a user of its own, `cg_api_view` and `cg_api_line_view`, as whom nobody signs in. An installation from before each view has it once its operator runs the upgrade's step ([the first](upgrade.md#the-apis-clickhouse-user-reads-no-command-line), [the second](upgrade.md#the-apis-clickhouse-user-reads-the-command-lines-in-a-second-view)), and a Linux logon's service, outcome and target in the first once it runs [theirs](upgrade.md#the-apis-clickhouse-user-reads-what-a-linux-logon-adds). |
| ClickHouse | `cg_ai`, the AI's reader | Reads a view of its own, `cyberguard_ai.cges_events`, and nothing of the table: the rows of classes 1007, 4001 and 3002, and of them the columns the filter needs, a process's command line and the SID of its user among them, a logon's user, its name and its domain, and the event's platform, by which the reader leaves out what is not of Windows. Writes nothing. The view reads the table with the rights of `cg_ai_view`, as whom nobody signs in. Nobody uses this credential while `.env` holds no key of the AI's. |
| ClickHouse | `cg_admin`, the administrator | Everything. Used by the store's initialisation, the `ingest-migrate` one-shot, `backup.sh` and `restore.sh` alone. |
| Postgres | `cg_ingest`, ingest | Reads, inserts and updates enrollment tokens, playbook records and the detection cursor. Reads and inserts agents, and of an agent updates its key, its certificates and their end, its last contact, what its endpoint last sent, what the agent reports of the orders it takes, what the endpoint says as it leaves, its last silence, the one each part of the daily summary last listed, and its copy flag, never its revocation nor an admin's always-on mark. Reads and inserts the agents' silences and the summaries' record, and deletes neither; of a silence it updates how it ended, whether an alert came before it and, once, the alert and the incident it raised, never when it began; of a summary, its outcome. Reads the notices of the AI's schema and nothing else there, and runs its function that deletes what is past its end; inserts its own record of each notice's email, and of it updates the outcome. Reads and inserts incidents, and of an incident updates its alerts, its severity, its techniques and the time of its change, never its status or its assignee. Two functions of the database, which it alone may call, do two more things and no other: one resolves an incident of silent agents that all came back as they were, and its alert, and one deletes the silences past their time. Reads and inserts the CA and alerts, and does not change them; an alert's suppression and matched attributes are written at its insert alone. Reads, inserts and updates the rule catalog. Reads the rules' states and the suppressions, and changes neither. Reads the orders to the agents, and of an order writes when it was first sent and its outcome, once each; it makes none. No user, invitation, audit row, forensic key, command key, triage history or detection controls' history. |
| Postgres | `cg_api`, the api | Users, which it reads, inserts and updates. Invitations, which it reads and inserts, and of which it writes the pending TOTP secret and the completion or withdrawal. The forensic key and the command key, which it reads and inserts. The audit log, which it reads and appends to. Alerts, incidents, playbook records and the triage history, which it reads; of an incident it updates the status and the assignee, and of an alert the status, each with the time of its change. Enrollment tokens, which it reads but for their hash, inserts and withdraws. Agents, which it reads but for their keys, their certificates, their process starts, the silence each part of the daily summary last listed and, of their last silence, all but how it ended; and of which it writes the revocation and the always-on mark. The agents' silences, which it reads. The rule catalog and the detection controls' history, which it reads. The rules' states, which it reads, inserts and updates, and the suppressions, which it reads and inserts, and of which it writes the expiry and the revocation alone; never an alert's suppression or matched attributes. The orders to the agents, which it reads and inserts, never their sending or their outcome. Of the schema `ai`: the state, the marks, the copies, the spending, each text's facts and which confirmation of an admin's a change has ended, which it reads, never a text itself or a map; and the switches, the prices and the requests for a copy, which it reads and inserts. No CA. |
| Postgres | `cg_ai`, the AI's reader | The schema `ai`: it reads every table and writes them, but for the switches, the prices, the requests for a copy and the installation's row, which it only reads. Of ingest's, each agent's id and host name. It deletes no row. Nobody uses this credential while `.env` holds no key of the AI's. |
| Postgres | `postgres`, the superuser | Everything. Used by the store's initialisation, `backup.sh` and `restore.sh` alone. |
| Valkey | `cg_ingest`, ingest | The nonces alone. |
| Valkey | `cg_api`, the api | The sessions, the rate-limit counters and the TOTP replay keys alone. |

The api reads the audit log for an admin's audit view alone, each read recorded in it (SPEC-026), and the detection controls' history for an admin alone, each read recorded too (SPEC-031). No runtime role in Postgres has the right to delete a row, but through two functions that ingest alone may call: the one that deletes the silences past their time, and the one that deletes what the schema `ai` holds past its end; and neither ingest's nor the api's ClickHouse user reads the server's system log tables. The three migration one-shots run as each service's Postgres owner role.

The api reads the events an incident's alerts cite, of classes 1007, 4001 and 3002: of each, its id, class, agent, activity and time; of a process event, the process id, the process's unique id, its name, image path and parent process id, never its command line or its user; of a connection, the process's id and unique id, the source and destination addresses and ports, the protocol and the direction; of a logon, the account's SID, the logon type, its status and codes, the authentication package, the source address and workstation name, whether the token was elevated, and, for an admin or an analyst alone, the account's name and domain. Detection's rules read the three classes, so an alert can cite a connection or a logon. The api reads the same members of the org's events for the explorer's searches and a host's timeline, each search recorded in the audit log, with what it searched for, before it runs; a viewer can search neither by a logon's name nor by its domain, and reads neither. Of a logon of a Linux server it reads there also the service, the outcome and, for an admin or an analyst alone, the account that sudo turned into. For the page of an alert a logon raised, the api reads that logon's user name, for an admin or an analyst alone. When an admin or an analyst asks for them, and for nobody else, it reads the command lines of the process starts that an alert or an incident cites, at most 500 at once, or of one event, with their marks and never their user, which it cannot read; each reading is recorded in the audit log before it is sent (SPEC-041). To order the end of a process it reads, of the process's start, the agent, the process id, the creation time the kernel recorded and the image path. Through the api, a signed-in user of any role reads the incidents, with the email of each one's assignee, the alerts, with each one's matched attributes and suppression, an incident's events and its playbook records; searches the org's events and reads a host's timeline; reads the rules, each with its state, the reason of its last change and the email of the admin who made it, and the suppressions, each with its conditions, a `user_name` condition withheld from a viewer, its reason and the emails of the admins who created and revoked it; reads the overview's figures, the ATT&CK coverage and the org's playbook executions; and downloads the period report of a range of days, which names no person, no requester, assignee, email, user name or host name, and leaves the server with the user who requested it, CyberGuard keeping no copy and recording each in the audit log with its dates and its SHA-256; an admin creates, extends and revokes suppressions and disables and enables rules, each with a reason, and reads the detection controls' history; an admin or an analyst changes an incident's status and assignee and an alert's status, choosing the assignee from a list of the org's active admins and analysts who hold a password and a confirmed authenticator and no open invitation, with their email addresses; an admin reads the audit log, with the email of each row's acting user, its source address, its target and its detail, and the triage history, with the emails of the users it names as assignees, each read recorded in the audit log; an admin or an analyst reads the org's agents, with the host name, platform and version each endpoint sends, the platform each enrolled as, whether each agent is reporting, asleep, shut down, stopped or silent and since when, what kind of computer it is and whether an admin marked it as always on, each agent's last 20 silences and the agents of a silence's incident, each revocation's reason, whether each agent takes orders and its host's isolation, orders an agent to isolate its host, to release it or to end a process, with a reason and a code of their authenticator, and reads the org's orders, with each one's reason, outcome and, for a process, image path, and the email of the person who gave it; an admin marks an agent's computer as always on or as not, and revokes an agent with a reason; an admin issues and withdraws enrollment tokens; an admin or an analyst requests an incident's forensic export or report, which leaves the server with the user who requested it, CyberGuard keeping no copy and recording each in the audit log; an admin lists the users, with their email addresses, roles and statuses, whether each one's authenticator is confirmed and the kind and end of each open invitation, and manages them from the dashboard's users page, a new user or a reset completed by the user through the invitation's link. An api route the dashboard does not call reaches no browser (SPEC-023 §Operational §8).

Root on the host reads `.env`, and with it every store's credentials. So does whoever can use the host's Docker daemon, without `.env`: the compose gives each container, in its environment, the credentials and passphrases it uses, the relay's password among them. The host's administrators are trusted: the threat model accepts the insider at server-administrator level in the MVP.

## Retention

| Data | Kept | Setting |
|---|---|---|
| Process events, class 1007 | 365 days after their arrival | `CG_RETENTION_PROCESS_DAYS` |
| The command line of a process and the SID of its user | 365 days after their arrival, or until their event is deleted, if sooner | None |
| Connections, class 4001 | 365 days after their arrival | `CG_RETENTION_NETWORK_DAYS` |
| Logons, class 3002 | 365 days after their arrival | `CG_RETENTION_LOGON_DAYS` |
| Events kept apart (`cges_quarantine`) | As the events of their class; one of class 1007, 365 days at the most | The settings of the three classes above |
| Heartbeats | 30 days after their arrival | `CG_RETENTION_HEARTBEAT_DAYS` |
| Users, invitations, the audit log, alerts with their matched attributes, incidents, the triage history, playbook records, agents, enrollment tokens, the rule catalog, the rules' states, the suppressions, the detection controls' history, the orders to the agents, the agents' silences that raised an alert, the summaries' record | Without a period | None |
| The agents' silences that raised no alert | 30 days after they ended, or after the agent was revoked | None |
| What the AI's triage keeps of an event | 365 days from its arrival when it was rated medium or high, 30 otherwise, or the period of its class if shorter; a copy, one hour ([What the schema `ai` keeps](#what-the-schema-ai-keeps)) | The settings of the three classes above |
| Sessions, rate-limit counters, TOTP replay keys, nonces | Until their expiry ([The key-value store](#the-key-value-store)) | `CG_SESSION_IDLE_MINUTES`, `CG_SESSION_MAX_HOURS` |
| ClickHouse's system log tables, `query_log` and `text_log` among them ([ClickHouse's own logs](#clickhouses-own-logs)) | 7 days | None |
| ClickHouse server's own log | Until its rotation by size drops it, or its container is removed or recreated | None |
| Container logs | Five files of 10 MB per container | None |
| Backups | The operator's: 365 days at the most, or the longest retention set where every one is shorter ([Backups](#backups)) | None |

- Each period is a whole number of days from 7 to 3650, written in decimal digits. A value outside it stops the `ingest-migrate` one-shot and ingest, with the variable named ([configuration.md](configuration.md)).
- A period counts from the row's arrival at the server, not from the event's time, which the endpoint's clock sets.
- ClickHouse deletes a row at its time-to-live merges, so a row may outlive its period by the time a merge takes.
- An event an agent delivers twice is stored twice. Once the table has merged, it keeps the copy that arrived last; until then each copy's period counts from its own arrival.
- A changed period takes effect when `ingest-migrate` next runs and applies it to rows already stored, which on a large table takes time and I/O. With both the periods and this release's TTL rules unchanged, it changes no TTL. Follow [upgrade.md](upgrade.md#a-change-of-retention) when applying a release or retention change.
- Nothing in the product deletes a Postgres row, but for the agents' silences that raised no alert and what the schema `ai` keeps of an event. An alert keeps the ids of the events it cites, and its matched attributes, a logon's SID and source address or a connection's addresses among them, after those events are deleted; a suppression keeps its conditions, a user name among them, an explorer search's audit row the values searched for, and an order its reason and, for the end of a process, the image path (the threat model's R19). A suppression stops applying at its expiry, and its row stays.

## Logs

### Container logs

The compose gives every container Docker's `json-file` driver, in five files of 10 MB, the oldest lines discarded as the files rotate. The threat model asks for a year of service logs: keeping them that long is the installation's log shipping, set by a compose override file that [configuration.md](configuration.md#logs) gives. Among the lines it ships are these:

- **The proxy** writes a JSON line per request, which names, among its fields, the IP address the proxy saw the client at (`request.remote_ip`) and the request's URI. The bundle sets no format for that line: its other fields are those the proxy writes by default.
- **The api**, at `info`, the default `CG_LOG_LEVEL`, writes a line when a request arrives and one when it is answered, with the request's method, URL, status and request id and its peer's IP address (SPEC-008). A browser's request reaches the api from the dashboard, so that peer is the dashboard; the client's IP address is in the audit log.
- **Ingest**, at `info`, writes the same two lines for each request. Its peer is the address the agent connected from, so these lines record each endpoint's IP address as the server sees it, except where Docker loses a client's address on its way in ([configuration.md](configuration.md#client-addresses-and-the-docker-daemon)).
- In both services, these request lines also carry the host the request named and its peer's port. They are the defaults of the web framework this release ships, Fastify 5.12: no SPEC fixes ingest's request lines, nor those two fields of the api's.
- **Ingest** also writes a line for each enrollment, heartbeat and renewal it accepts or refuses, with the agent id the request names and a refusal's reason, a line for each certificate it makes an agent's and each copy it suspects, with the agent id and, for a certificate, the serial numbers, and lines for its playbook runs and its server certificate. A failed insert of events is logged with the error's name, code and type, not its message, which can quote the row, and so are the ClickHouse client's own lines; an event kept apart is logged with its agent, org, sequence number, id and class and the error's code and type, and nothing of its content; a failed notification with the error's code, not its message, which can quote the recipient. A detection pass that fails is logged with the error's name, code and type, never its message, which can quote a command line or a SID. A store ingest cannot reach is logged with the error's text.
- **Postgres** logs a statement, on an error or when an operator turns statement logging on, without its parameters, with two exceptions:
  - A session can raise `log_parameter_max_length_on_error` for itself, which only a compromised service or the superuser would do; its failed statements are then logged with their parameters (threat model R10, debt #125).
  - An error is logged with its detail, which can quote the key it concerns: a user created with the email address of another user of the org logs that address.

The dashboard, ClickHouse, Valkey, the three migration one-shots and, with a key of the AI's, its two containers write to their container logs too. The dashboard writes its start-up check's line, and a one-shot that fails one line with the error's message. The AI's reader writes counts and the names and codes of errors, and its sender, for each text it sends, the time, the size and the outcome: neither writes a text, a name or the key. The rest of what these containers write is their programs' own, which the bundle does not set and this document does not list.

### ClickHouse's own logs

- The ClickHouse server applies a seven-day TTL to each of its system log tables, with deletion at merges: `query_log`, `query_thread_log`, `query_views_log`, `part_log`, `text_log`, `trace_log`, `metric_log`, `asynchronous_metric_log`, `error_log`, `processors_profile_log`, `asynchronous_insert_log`, `backup_log`, `blob_storage_log`, `s3queue_log`, `crash_log` and `opentelemetry_span_log`. `query_log` keeps the text of each query the api ran, an explorer search's among them with the values it searched for: an address, a path, a process's uid, or a logon's SID, user name or domain.
- **The events ingest stores leave no row in them**, no command line, logon or connection, accepted or refused. Ingest asks ClickHouse to keep its inserts of events out of `query_log`. ClickHouse's error for an event it refuses can quote the row, and the bundle's configuration replaces that text with `[hidden]` in the two messages found to quote one, so neither the server's own log below nor the table `errors`, which keeps each error's last message until the server restarts, holds it. `text_log` takes the server's fatal lines alone. What is left is an operation of ClickHouse's own that fails on a stored row, such as the step of a restore that applies the retention: its reason can quote the row, in the table `mutations`, which the administrator alone reads, and in the server's own log ([backup-and-restore.md](backup-and-restore.md)). What an earlier version wrote there goes at the end of its seven days, and at the rotation of the server's own log.
- The service runtime credentials cannot read the query/text logs; some system metadata, such as visible tables and columns, remains accessible. The administrator can read the logs, and the backups do not hold them.
- The server writes its own log, at `warning` or above, to files inside the `clickhouse` container, which no volume holds. The log is rotated by size: the bundle's ClickHouse configuration sets `size` to `100M` and `count` to `5`. It can hold a failed query's text, an explorer search's values among them, for as long as its rotation keeps it (SPEC-023 §Operational §4), and not the row of an event ClickHouse refused (above). It goes with the container when the container is removed or recreated, and it is not in the container logs or the backups.

## Notifications

With the relay set (`CG_SMTP_HOST`, `CG_SMTP_PORT`, `CG_SMTP_USER`, `CG_SMTP_PASS`, `CG_SMTP_FROM` and `CG_NOTIFY_RECIPIENT`, all six or none), ingest emails `CG_NOTIFY_RECIPIENT` through the relay:

- for each new incident: its id, its severity, its title, which names its tactics and its agent's id, and its org;
- by the playbook the image carries, for a new incident of severity 4 or more that a rule raised: the incident's title, id and severity, its agent's id, the playbook's and the execution's ids, and the outcome of the steps run before the email;
- once a day, for each org with silent computers to list: each one's host name, which can name a person, cut to 64 characters, its agent's id, when it was last heard and what its agent said then ([agent-identity.md](agent-identity.md#an-agent-that-stops-reporting)). The webhook does not carry it.

With `CG_NOTIFY_WEBHOOK_URL` set, ingest also posts to the receiver that URL names, often a third party's service such as Teams or Slack ([configuration.md](configuration.md#the-webhook)):

- for each new incident: its id, its org, its title, its severity and the severity's name, the id of the rule that raised it, its agent's id, and the time of the event that raised it;
- by the playbook the image carries, for the same incidents as its email: the same members, the playbook's text, which holds what its email holds, and the playbook's, the execution's and the step's ids.

`CG_NOTIFY_WEBHOOK_FORMAT` changes the shape of what is posted, a Teams card or a Slack message, not what it holds.

An alert a suppression marks creates no incident and joins none, so neither the email, the webhook nor a playbook follows it.

The supplied notification templates include no account name, IP address or event body, and the webhook's body holds no field an endpoint writes: no host name, user name, process name, image path or command line. Review any operator-supplied playbook's email or webhook template separately; a playbook names no destination, and its webhook steps post to `CG_NOTIFY_WEBHOOK_URL` alone. The send authenticates to the relay only over TLS; a message to a relay that asks no credentials and offers no TLS travels in clear. `CG_SOAR_PLAYBOOKS_DIR=/app/playbooks-none` leaves the playbooks idle ([configuration.md](configuration.md)).

## Encryption

### At rest

Encrypted:

- In Postgres, sealed by the services in their own processes (AES-256-GCM), each under a key derived from a passphrase of `.env` that Postgres never receives: the CA's private key (`CG_INGEST_CA_PASSPHRASE`), each user's TOTP secret and an open invitation's pending one (`CG_API_DB_ENC_PASSPHRASE`) and the forensic and command private keys (`CG_API_FORENSIC_PASSPHRASE`, which gives each its own key) (SPEC-028). Passwords are stored as Argon2id hashes.
- The backups, with `gpg` (AES256) under `CG_BACKUP_PASSPHRASE`.

Not encrypted by CyberGuard:

- The stores' volumes: the events, the users' email addresses, the audit log and the sessions are on the host's disk as Docker keeps them. Encrypting that disk is the operator's.
- A backup's ClickHouse archive, on `<project>_ch_backups` while `backup.sh` or `restore.sh` runs.
- The container logs, and the logs shipped from them.
- The ClickHouse server's own log, in its container.
- `.env`, a plain text file of mode `0600`, owned by root.

### In transit

- Agents reach ingest over TLS 1.3, each trusting the server by its configured trust anchor alone: the enrollment over TLS, and the heartbeats, which carry the events, over mutual TLS.
- Browsers reach the proxy over HTTPS, its responses for the dashboard's hostname carrying HSTS; the HTTP port answers with a redirect.
- Inside the host, the proxy reaches the dashboard, the dashboard the api, and the services the stores, in plain text, on the compose's internal networks. The leg from the dashboard to the api carries the session token, a sign-in's password and TOTP code, and the TOTP code of an act on users or of an order to an agent. The bundle deploys to one host alone.
- The relay, as [Notifications](#notifications) says.
- The webhook's receiver over HTTPS, its certificate verified against Node's built-in roots and the URL's host name.
- The AI's vendor, when the triage is on, over HTTPS to the one address of `.env`, its certificate verified, no redirect followed. The reader reaches the sender in plain text, on an internal network of the compose, with filtered texts alone.

## Backups

`backup.sh` writes two files into `CG_BACKUP_DIR`, mode `0700`, named by the time of the backup in UTC:

- `cyberguard-postgres-<stamp>.dump.gpg`, a dump of the Postgres database `cyberguard`: the users with their password hashes and their TOTP secrets encrypted, the invitations, the audit log, the alerts, the incidents, the triage history, the playbook records, the rule catalog, the rules' states, the suppressions and their history, the agents, their silences, the orders to them, the enrollment tokens, the schema `ai` with its maps, and the CA's, the forensic key's and the command key's private keys, encrypted;
- `cyberguard-clickhouse-<stamp>.zip.gpg`, an archive of the ClickHouse database `cyberguard`: every event of every class, past its period too while no merge has deleted it, the events kept apart, and the heartbeats.

They hold personal data, and they do not hold the key-value store, the certificates' and the proxy's volumes, the ClickHouse server's system log tables, the logs or `.env`. Each is encrypted as it leaves its container; the ClickHouse archive exists in clear on `<project>_ch_backups` until the script deletes it. When that delete, the last step of a run, fails, the script names the file to remove; a run that fails earlier deletes the archive as it exits and reports nothing of it. After any failed run, this command lists what the backup disk holds, and prints nothing when no archive is left:

```sh
docker compose exec clickhouse ls -A /backups
```

- Nothing in the product deletes a backup. **Keep each one 365 days at the most**, whatever the retention periods set, since it holds command lines and the SIDs of processes' users; where every period of `.env` is shorter than that, no longer than the longest of them ([Retention](#retention)). Removing the files past that age, on the host and wherever they are copied, is the operator's.
- A backup holds lines of every age up to 365 days on the day it is taken. A line can so stay in an encrypted archive up to about 730 days after its arrival, and whoever holds the archive and its passphrase can read it.
- An archive that a script could not delete from the backup disk is a copy in clear that no period reaches. Remove it as soon as the script names it or the command above lists it ([backup-and-restore.md](backup-and-restore.md)).
- A backup opens only with the `CG_BACKUP_PASSPHRASE` of the `.env` it was written under. Keep `.env` apart from the backups ([backup-and-restore.md](backup-and-restore.md)): a backup copied with `.env` beside it is readable by whoever holds both.
- A restore brings back Postgres and ClickHouse as they were at the backup, and applies the retention periods to the events before any service starts: `restore.sh` empties the command lines and SIDs past their 365 days and deletes the events, those kept apart included, past their period. If it cannot, it says so and starts nothing, and what it restored is not to be started ([backup-and-restore.md](backup-and-restore.md)). The heartbeats past their period stay until the next time-to-live merge; the Postgres rows come back as they were then.

## Erasure

### The whole installation

This command, in the bundle's directory, removes the installation's containers and networks and its volumes, with the events, the accounts, the audit log, the sessions and the ClickHouse server's system log tables, and, with the `clickhouse` container, the server's own log:

```sh
docker compose down -v
```

Run it before removing `.env`: a `docker compose` command in the bundle's directory reads the compose's variables, and the project name when one is set, from it. Then remove what lives outside the volumes:

- the backups, in `CG_BACKUP_DIR` and every copy made off the host;
- `.env`, and every copy kept apart;
- the logs the installation's log shipping sent elsewhere;
- the forensic exports and reports users requested, wherever they keep them, and the period reports, which name no person.

Volume/file removal is logical deletion, not a secure-erasure guarantee for the underlying media, snapshots or storage-provider backups. The organisation's decommissioning process must account for those copies and the externally managed certificate keys too.

### One person's data

A user of CyberGuard appears in `api.users` by email address; in `api.invitations` and `api.audit_log` by user id, as the acting user or the target, and in the detail of an audit read filtered by that user or of an incident's change of assignee; in `ingest.incidents` and `ingest.triage_history` by user id, as an assignee; in `ingest.rule_states` and `ingest.alert_suppressions` by user id, as the admin who changed a rule's state or created or revoked a suppression; in `ingest.response_orders` by user id, as the person who gave an order; in `ai.switches`, `ai.prices` and `ai.copy_requests` by user id, as who turned the AI on or off, wrote a price or asked for a copy; in the key-value store's sessions, counters and TOTP replay keys, by user id, the sign-in counter by email address; and, as an incident's assignee, by email address in the forensic reports of that incident, which leave the server. The audit view shows a row's acting user by the email `api.users` holds when it is read.

The bundle has no command or route that deletes one person's rows. A user is disabled, not deleted (`POST /v1/users/:id/status`, **Disable** on the dashboard's users page), which keeps the user's rows, withdraws the open invitation and ends the user's sessions; no runtime role in Postgres has the right to delete a row, the audit log is append-only by grant, and an execution record, a row of the triage history and an order refuse deletion. An event, a logon among them, leaves ClickHouse at the end of its retention period, an event kept apart at its class's, or, for the earlier of two copies an agent delivered, when a merge keeps the later one; it stays in the backups made before then until they are removed. What the schema `ai` keeps of it goes at its own end ([What the schema `ai` keeps](#what-the-schema-ai-keeps)). What else Postgres keeps of it stays without a period: an alert's matched attributes, a suppression's `user_name` condition, an explorer search's audit row and the image path of a process someone ordered ended ([Retention](#retention)).

The one setting that removes events sooner is a shorter period ([Retention](#retention)), 7 days at the least. It applies to every row of its class, every person's alike, and takes effect at the next `docker compose up -d`.
