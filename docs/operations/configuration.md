# Configuration

This document is the reference for a CyberGuard server's configuration: the host it runs on, the variables of the bundle's `.env`, the service variables the compose derives from them, the checks that refuse a malformed value, the secrets, the project name and the networks, the TLS files, the logs and the proxy's answers (SPEC-023 §Data contracts §3). [install.md](install.md) applies it to a first installation; [upgrade.md](upgrade.md), [backup-and-restore.md](backup-and-restore.md) and [data-protection.md](data-protection.md) refer to it.

Commands run as root, in the bundle's directory, the one that holds `docker-compose.yml` and `.env`, unless a section says otherwise.

## The host

- One Linux x86-64 host. The images are built for `linux/amd64`.
- Rootful Docker Engine **29.1.2 or later**, with Compose plugin **2.40.3 or later** (`docker compose`), on a maintained, patched release. These are the support floors, not a recommendation to keep an old patch indefinitely. Docker Desktop and nested developer daemons are separate test environments, not production-host certification.
- `gpg` 2.2.7 or later, which `backup.sh` and `restore.sh` run.
- The kernel's `vm.overcommit_memory` at 1, for the key-value store ([install.md](install.md#the-server)).
- A POSIX `sh`, and root. `setup.sh` uses `cp`, `mv`, `od`, `tr`, `sed`, `grep`, `chmod` and `chown`; in `provided` mode it gives the dashboard's key to the proxy's user, which takes root. `.env` is root's, mode `0600`, so `docker compose` and the bundle's scripts run as root too.

### Ports to open

The compose publishes four ports, each on `CG_BIND_ADDRESS`, and no other: the api, the dashboard and the stores publish none.

| Port (default) | Variable | Protocol | Clients | In the container |
|---|---|---|---|---|
| 443 | `CG_HTTPS_PORT` | TCP, HTTPS | Browsers | the proxy's 8443 |
| 80 | `CG_HTTP_PORT` | TCP, HTTP, a redirect to HTTPS | Browsers | the proxy's 8080 |
| 8444 | `CG_ENROLL_PORT` | TCP, HTTPS | Agents enrolling | ingest's 8080 |
| 8443 | `CG_HEARTBEAT_PORT` | TCP, mutual TLS | Enrolled agents | ingest's 8443 |

Open the proxy's two ports to the browsers that use the dashboard, and ingest's two to the endpoints whose agents report to the server. The proxy serves no HTTP/3 and listens on no UDP port.

Agents connect to ingest's ports directly. Ingest terminates their TLS itself, and its heartbeat listener authenticates each agent by its client certificate: put no proxy that terminates TLS in front of these two ports.

When notification is on, ingest connects to the relay, `CG_SMTP_HOST` on `CG_SMTP_PORT`. With `CG_NOTIFY_WEBHOOK_URL` set, ingest connects to the URL's host on the URL's port, 443 when it names none, over HTTPS, directly: it uses no proxy. Open both to ingest where an egress filter stands. With `CG_AI_TRIAGE_KEY` set, the container `ai-out` connects to the host of `CG_AI_TRIAGE_URL`, over HTTPS, directly ([ai-triage.md](ai-triage.md#the-hosts-firewall)). The api, the dashboard, the AI's reader and the stores sit on internal networks alone, with no route out of the host.

### Client addresses and the Docker daemon

The api limits sign-in attempts per client address and writes that address into the audit log. The address it takes is the one the proxy's connection came from: the proxy sets `X-Forwarded-For` to it and ignores the header a client sends (SPEC-023 §Operational §5). If a proxy or source NAT replaces several clients' addresses with one, they share that address's limiter.

Follow [install.md's daemon settings and external-client check](install.md#start-the-stack): merge `userland-proxy: false`, `ip-forward: true` and `iptables: true` into the rootful daemon's existing configuration and plan its restart. Keep Docker's forwarding and firewall rules. Use a direct IPv4 route to an IPv4 published address, with no intermediary that replaces the source. Do not infer address preservation for IPv6-to-IPv4 conversion, hairpin traffic or Docker Desktop from that setting. Check the actual production route from a separate client before accepting traffic; the host's own loopback is not that check.

Before the server takes users, sign in from a client machine and check, in the proxy's access log, that the request carries that machine's address. The log holds one JSON object per request, and `request.remote_ip` is the address the request came from:

```sh
docker compose logs --no-color --no-log-prefix proxy
```

## The environment file

`.env` holds every bundle variable. The compose reads it, and so do `setup.sh`, `backup.sh` and `restore.sh`. The first run of `setup.sh` writes it from `.env.example`, with mode `0600`, and stops ([install.md](install.md)). Each later run:

- adds each variable `.env.example` has and `.env` lacks, with its default, as a newer bundle brings at an upgrade;
- fills each empty secret ([Secrets](#secrets));
- keeps every value already set, and every other line, a `COMPOSE_PROJECT_NAME` line among them;
- sets the file's mode to `0600`;
- prints the names of the variables it added or filled, never a value.

It refuses to run, changing nothing, while `CG_DASHBOARD_HOSTNAME` or `CG_AGENT_SERVER_NAMES` is empty, or while `CG_TLS_MODE` is `provided` or empty and `tls/dashboard.crt` or `tls/dashboard.key` is missing; it then prints `setup.sh: missing:` followed by what is missing. Once the secrets are filled, a further run changes nothing.

### Its format

The scripts read a variable from the last line that starts with its name and `=`, take everything after the `=` to the end of that line, and remove one pair of surrounding double or single quotes. Write `.env` as plain `KEY=value` lines:

- one line per variable, at the start of the line, with no `export` and no space around `=`;
- no comment after a value; a comment is a line of its own that starts with `#`;
- no quotes: no value the template holds needs them.

```dotenv
CG_DASHBOARD_HOSTNAME=<the dashboard's DNS name>
CG_TLS_MODE=provided
CG_AGENT_SERVER_NAMES=<a DNS name agents use>,<an IP address agents use>
```

### Applying a change

A change to `.env` takes effect at the next `docker compose up`, which runs the three migration one-shots again and starts the services with the new values. The second command waits until the product is healthy:

```sh
docker compose up -d
docker compose up -d --wait --no-deps ingest api dashboard proxy
```

It names the product's four services because, with an AI key set, a wait for every container can answer with a status other than 0 while the product runs ([ai-triage.md](ai-triage.md#what-docker-compose-up---wait-answers)).

The exceptions:

- `CG_AI_TRIAGE_KEY` emptied takes the removal of two containers first ([ai-triage.md](ai-triage.md#removing-the-key)).
- A generated secret is not changed after the first `docker compose up` ([Secrets](#secrets)).
- `COMPOSE_PROJECT_NAME` is set before the first `docker compose up` ([The project name](#the-project-name)).
- The `app` network's three variables take `docker compose down`, then the two commands above ([The `app` network's addresses](#the-app-networks-addresses)).
- `CG_BACKUP_DIR` is read by `backup.sh`, and `CG_BACKUP_PASSPHRASE` by `backup.sh` and `restore.sh`, at each run; no container reads either.

## Bundle variables

Left empty, a variable of the tables below takes its default, except the two hostnames, which are required, and the secrets, which `setup.sh` fills. The arrow names the service variable the compose sets from a bundle variable ([Service variables](#service-variables)).

### Names and TLS

| Variable | Default | Meaning |
|---|---|---|
| `CG_DASHBOARD_HOSTNAME` | none, required | The DNS name users reach the dashboard by: the proxy's site address. In `provided` mode the certificate in `tls/` names it. |
| `CG_TLS_MODE` | `provided` | `provided`: the proxy serves `tls/dashboard.crt` and `tls/dashboard.key`. `internal`: the proxy issues a certificate from its own CA, for an evaluation ([The dashboard's certificate](#the-dashboards-certificate)). |
| `CG_AGENT_SERVER_NAMES` | none, required | Comma-separated DNS names and IP addresses agents reach the server by, from 1 to 20: the names of the server certificate ingest issues itself (→ `INGEST_SERVER_NAMES`). |

### Published ports

| Variable | Default | Meaning |
|---|---|---|
| `CG_BIND_ADDRESS` | `0.0.0.0` | The host address the four published ports bind. |
| `CG_HTTPS_PORT` | `443` | The proxy's HTTPS port. The HTTP port's redirect names it. |
| `CG_HTTP_PORT` | `80` | The proxy's HTTP port, which redirects every request to HTTPS. |
| `CG_ENROLL_PORT` | `8444` | Ingest's enrollment port. |
| `CG_HEARTBEAT_PORT` | `8443` | Ingest's heartbeat port. |

### The `app` network

| Variable | Default | Meaning |
|---|---|---|
| `CG_APP_SUBNET` | `10.254.254.0/28` | The `app` network's subnet. |
| `CG_APP_IP_RANGE` | `10.254.254.8/29` | The addresses Docker hands out on `app`, inside the subnet. |
| `CG_DASHBOARD_APP_ADDRESS` | `10.254.254.2` | The dashboard's address on `app`, inside the subnet and outside the range (→ `API_TRUSTED_PROXIES`). |

### Notification

| Variable | Default | Meaning |
|---|---|---|
| `CG_SMTP_HOST` | empty | The SMTP relay's host. |
| `CG_SMTP_PORT` | empty | The relay's port. On 465 the connection is TLS from its start; on another port the send uses STARTTLS when the relay offers it. |
| `CG_SMTP_USER`, `CG_SMTP_PASS` | empty | The account the send authenticates as, used only when the relay asks for PLAIN, LOGIN or CRAM-MD5, and only over TLS. |
| `CG_SMTP_FROM` | empty | The sender address the email is sent as. |
| `CG_NOTIFY_RECIPIENT` | empty | The mailbox an email goes to when an incident is created, and the recipient of the playbooks' `notify.email` steps, of the daily summary of silent computers ([agent-identity.md](agent-identity.md#an-agent-that-stops-reporting)), and of the notices about the AI's triage. |
| `CG_SMTP_CA_FILE` | empty | The name of a PEM file in the bundle's `relay/` directory holding the relay's private CA (→ `INGEST_SMTP_CA_FILE`; [The relay's CA](#the-relays-ca)). |
| `CG_NOTIFY_WEBHOOK_URL` | empty | An `https:` URL ingest posts a JSON notification to when an incident is created, and the playbooks' `notify.webhook` steps post to (→ `INGEST_NOTIFY_WEBHOOK_URL`; [The webhook](#the-webhook)). |
| `CG_NOTIFY_WEBHOOK_FORMAT` | empty | The shape the webhook posts: `generic`, `teams` or `slack`; empty is `generic` (→ `INGEST_NOTIFY_WEBHOOK_FORMAT`). Without `CG_NOTIFY_WEBHOOK_URL` it has no effect. |

Set all six of `CG_SMTP_HOST`, `CG_SMTP_PORT`, `CG_SMTP_USER`, `CG_SMTP_PASS`, `CG_SMTP_FROM` and `CG_NOTIFY_RECIPIENT`, or none: with none, the email is off, and detection runs. An empty value counts as unset.

The send authenticates only when the relay's EHLO reply names PLAIN, LOGIN or CRAM-MD5. It gives its credentials only over TLS: a relay that asks for them on a connection in clear gets none, and the send fails with the code `ENOTLS`. A relay whose reply names none of the three receives the email without credentials; on a port other than 465, from a relay that offers no STARTTLS, the email travels in clear. A failed send is logged at `warn` by ingest, `incident notification send failed`, with `channel: "email"`, its code and the incident's id, and does not stop detection. The daily summary's is `silence summary send failed`, with the org's id. A notice about the AI's triage that fails is `AI notice send failed`, with its id, and is tried again each minute for a day.

#### The webhook

`CG_NOTIFY_WEBHOOK_URL` is independent of the six: email, webhook, both or neither. Empty, there is no webhook. When both are set, the email and the post start together when an incident is created, and one's failure changes nothing of the other. The daily summary of silent computers and the notices about the AI's triage go by email alone.

The URL is a credential: Teams and Slack put the token that admits a post in the URL itself, so whoever holds it posts into the channel. Keep it in `.env`, as `CG_SMTP_PASS` is kept. Ingest writes no part of it to a log line, a record or a start-up refusal. Should it leak, have the receiver issue a new URL, and set that one.

Ingest posts one JSON object, `Content-Type: application/json; charset=utf-8`, with `User-Agent: CyberGuard` and no cookie or `Authorization` header. With `CG_NOTIFY_WEBHOOK_FORMAT` empty or `generic`, it is CyberGuard's own body:

```json
{
  "text": "[CyberGuard] New incident <incident_id>, severity High (4): <title>",
  "kind": "incident.created",
  "incident_id": "<incident_id>",
  "org_id": "<org_id>",
  "title": "<title>",
  "severity_id": 4,
  "severity": "High",
  "rule_ids": ["rule.office_spawns_script_host"],
  "agent_id": "<agent_id>",
  "first_seen": "2026-12-15T10:00:00.000Z"
}
```

The title names the incident's tactics and its agent's id. The body holds no field an endpoint writes: no host name, user name, process name, image path or command line. A playbook's `notify.webhook` step posts the same members, with `kind` `playbook.notify`, its title and message in `text`, and `playbook_id`, `playbook_version`, `execution_id` and `step_id` after them.

Which receivers read it:

- A Slack app's incoming webhook shows `text` as the message, and so does a Teams incoming webhook that takes that shape.
- A Teams Workflows flow made from the template "Post to a channel when a webhook request is received" expects an `attachments` array of Adaptive Cards: set `CG_NOTIFY_WEBHOOK_FORMAT=teams`, or add to the flow a step that maps the body's members into a card.
- A receiver that takes any JSON, a SOAR or ticketing tool, or a Slack workflow's webhook trigger, reads the members directly.

The two other shapes carry the same values and no other. Each member but `text` and `kind` is a fact, titled with its name, its value as text, `rule_ids` joined by a comma and a space:

- `teams`: one Adaptive Card, as Microsoft's example for a Teams Workflows webhook writes it: `text`'s first line in bold, the rest of it, where a playbook's message gives more lines, below, then the facts.
- `slack`: one `text` member, the body's `text` then a line `<name>: <value>` per fact, with `&`, `<` and `>` written `&amp;`, `&lt;` and `&gt;`, so that nothing in it reads as a link or a mention.

The send verifies the receiver's certificate against Node's built-in roots and the URL's host name, and never turns that check off. The bundle sets no `NODE_EXTRA_CA_CERTS`, and `CG_SMTP_CA_FILE` names the relay's CA alone: a receiver whose certificate a private CA issued is not reached. The send uses no proxy, follows no redirect, and reads the answer's status alone: a `2xx` is a success. It connects within 5 seconds, waits at most 10 seconds of silence after that, and ends at 15 seconds in all; a body over 32 768 bytes is refused before any connection.

One attempt is made, with no retry. A failure is logged at `warn` by ingest, `incident notification send failed`, with `channel: "webhook"`, its code and the incident's id, and does not stop detection; the incident is in the dashboard. The codes:

- `ENOTFOUND` or `EAI_AGAIN`: the URL's host does not resolve.
- `ECONNREFUSED`, `ECONNRESET`: the connection was refused or reset.
- `ETIMEDOUT`: no connection within 5 seconds, or 10 seconds of silence.
- A certificate's verification code, such as `UNABLE_TO_VERIFY_LEAF_SIGNATURE` or `ERR_TLS_CERT_ALTNAME_INVALID`: Node's roots do not verify the receiver's certificate for the URL's host.
- `EREDIRECT <status>`: a `3xx`; set the URL the receiver redirects to.
- `EHTTP <status>`: another answer outside `2xx`, such as `404` for a URL the receiver does not know, `400` for a body it refuses, or `429` for its rate limit.
- `ESENDLIMIT`: the 15 seconds passed.
- `unknown`: anything else.

### The AI triage

A model outside the server can mark each new act as low, medium or high. **It is off as installed.** Its evaluation passed on 2026-12-31 for one model, `cloudflare/clef-2`, and three things come before a client uses it ([ai-triage.md](ai-triage.md#before-it-is-turned-on)): until they are met, leave the four empty. What they turn on, and how to turn it off, is in [ai-triage.md](ai-triage.md). What leaves, what is kept and who sees it is in [data-protection.md](data-protection.md#the-ai-triage).

| Variable | Default | Meaning |
|---|---|---|
| `CG_AI_TRIAGE_URL` | empty | The full `https` address that takes the triage's message, at most 2,048 characters, with no user, query or fragment. Required when the key is set. |
| `CG_AI_TRIAGE_MODEL` | empty | The model's name at that address, 1 to 100 printable characters with no blank. Required when the key is set. |
| `CG_AI_TRIAGE_CA_FILE` | empty | The name of a PEM file in the bundle's `ai-ca/` directory holding the private CA of that address's server. Empty: the public certificate authorities. |
| `CG_AI_TRIAGE_KEY` | empty | The key of the vendor's account, 1 to 512 printable characters with no blank. It turns the triage's two containers on. A server that asks for no key takes any value. One that holds a `$` goes between single quotes, since Compose reads the name of a variable after a `$`. |
| `COMPOSE_PROFILES` | `${CG_AI_TRIAGE_KEY:+ai}` | Not a setting. It starts the two containers when there is a key. It stays below the key's line: Compose reads `.env` from its first line down. |

The sender alone reads the four, under these names, and ends at its start on one it refuses, with a line that names it: `cg-ai-out: fatal: <variable> <reason>`. Two values are refused whatever the rest: an address at `typesafe.ai` or under it, and a model whose name begins with `jev` (ADR-0024 §8).

The key alone turns nothing on. In a version whose evaluation has passed, an admin then turns the triage on in the dashboard, with a fresh code, for the address and the model written here. A change of either turns it off until an admin confirms again, even if what was here before is written back. There is no ceiling to what it spends: the dashboard shows the tokens and the cost, and an admin can ask for a notice at an amount.

The key is a credential, in clear in `.env` as `CG_SMTP_PASS` is. Should it leak, have the vendor issue another. When it is removed, what the triage kept is deleted 30 days later, and a key put back before then keeps it.

### Backups

| Variable | Default | Meaning |
|---|---|---|
| `CG_BACKUP_DIR` | `backups` | The host directory `backup.sh` writes its encrypted files to, relative to the bundle's directory unless absolute; the script sets its mode to `0700` ([backup-and-restore.md](backup-and-restore.md)). |

### Retention

| Variable | Default | Meaning |
|---|---|---|
| `CG_RETENTION_PROCESS_DAYS` | `365` | Days a process event (class 1007) is kept after its arrival. Its command line and its user's SID are kept 365 days at most, whatever this says ([data-protection.md](data-protection.md)). |
| `CG_RETENTION_NETWORK_DAYS` | `365` | Days a network connection event (class 4001) is kept after its arrival. |
| `CG_RETENTION_LOGON_DAYS` | `365` | Days a logon event (class 3002) is kept after its arrival. |
| `CG_RETENTION_HEARTBEAT_DAYS` | `30` | Days an agent's heartbeat is kept after its arrival. |

Each is an integer from 7 to 3650. An event of another class keeps the longest of the three event periods. The `ingest-migrate` one-shot sets the periods as the tables' time-to-live at each `docker compose up`, and ClickHouse deletes a row at a merge, so a row may outlive its period by the time a merge takes.

A change takes effect when `ingest-migrate` next runs, and it is materialised: rows already stored are measured against the new period, so a shorter period deletes, at the next merges, the stored rows it no longer keeps. Materialising rewrites the parts of the events table, which on a large table takes time and I/O; the one-shot does it only when the computed TTL rules differ from the table's current rules, including a release that changes their form. Use [upgrade.md's migration sequence](upgrade.md#run-the-migrations-with-the-writers-stopped) when applying such a change. [data-protection.md](data-protection.md) gives what each class holds.

### Sessions

| Variable | Default | Meaning |
|---|---|---|
| `CG_SESSION_IDLE_MINUTES` | `480` | A session's idle lifetime, from 5 to 480 minutes (→ `API_SESSION_IDLE_MINUTES`). |
| `CG_SESSION_MAX_HOURS` | `24` | A session's cap, from 1 to 24 hours (→ `API_SESSION_MAX_HOURS`). |

The idle lifetime is not above the cap. The api reads both when it starts. From then on, every session takes the new values at its next request, sessions created before the change included: a session older than a shorter cap ends at its next request, and the new idle lifetime runs from that request.

### Detection and response

| Variable | Default | Meaning |
|---|---|---|
| `CG_DETECT_INTERVAL_MS` | `5000` | The detection driver's poll interval in milliseconds, from 0 to 2147483647 (→ `INGEST_DETECT_INTERVAL_MS`): its wait after a pass that drained every org, or that failed. A pass in which an org reached the cap of ten batches is followed at once. `0` is the kill switch: ingest loads no rule, runs no detection and raises nothing for an agent that stops reporting, and its listeners open as usual. |
| `CG_SOAR_PLAYBOOKS_DIR` | empty | The directory, inside ingest's container, that SOAR reads its playbooks from (→ `INGEST_SOAR_PLAYBOOKS_DIR`; [Playbooks and rules](#playbooks-and-rules)). |

### Log level

| Variable | Default | Meaning |
|---|---|---|
| `CG_LOG_LEVEL` | `info` | Ingest's and the api's log level: `fatal`, `error`, `warn`, `info`, `debug`, `trace` or `silent` (→ `INGEST_LOG_LEVEL`, `API_LOG_LEVEL`). |

### Generated secrets

| Variable | Default | What it is |
|---|---|---|
| `CG_PG_SUPERUSER_PASSWORD` | generated | Postgres's superuser, `postgres`: the database's initialisation, `backup.sh` and `restore.sh`. |
| `CG_PG_INGEST_OWNER_PASSWORD` | generated | Postgres's `cg_ingest_owner`, which `ingest-migrate` runs ingest's migrations as. |
| `CG_PG_INGEST_PASSWORD` | generated | Postgres's `cg_ingest`, which ingest connects as. |
| `CG_PG_API_OWNER_PASSWORD` | generated | Postgres's `cg_api_owner`, which `api-migrate` runs the api's migrations as. |
| `CG_PG_API_PASSWORD` | generated | Postgres's `cg_api`, which the api connects as. |
| `CG_PG_AI_OWNER_PASSWORD` | generated | Postgres's `cg_ai_owner`, which `ai-migrate` runs the AI's migrations as. |
| `CG_PG_AI_PASSWORD` | generated | Postgres's `cg_ai`, which the AI's reader connects as. |
| `CG_CH_ADMIN_PASSWORD` | generated | ClickHouse's administrator, `cg_admin`: the initialisation, `ingest-migrate`, `backup.sh` and `restore.sh`. |
| `CG_CH_INGEST_PASSWORD` | generated | ClickHouse's `cg_ingest`, which ingest connects as. |
| `CG_CH_API_PASSWORD` | generated | ClickHouse's `cg_api`, which the api connects as. |
| `CG_CH_AI_PASSWORD` | generated | ClickHouse's `cg_ai`, which the AI's reader connects as. |
| `CG_REDIS_INGEST_PASSWORD` | generated | The key-value store's `cg_ingest`, which ingest and the store's health check connect as. |
| `CG_REDIS_API_PASSWORD` | generated | The key-value store's `cg_api`, which the api connects as. |
| `CG_INGEST_CA_PASSPHRASE` | generated | Ingest seals with it, in its own process, the private key of the CA that signs the agents' certificates and ingest's own. Postgres holds the key sealed and never receives the passphrase (SPEC-028). |
| `CG_API_DB_ENC_PASSPHRASE` | generated | The api seals with it, in its own process, the users' TOTP secrets and an open invitation's pending one. Postgres holds them sealed and never receives the passphrase (SPEC-028). |
| `CG_API_FORENSIC_PASSPHRASE` | generated | The api seals with it, in its own process, the forensic signing key and the command key, which signs the orders to the agents. Postgres holds both sealed and never receives the passphrase (SPEC-028). |
| `CG_BACKUP_PASSPHRASE` | generated | Encrypts the backup files. `backup.sh` and `restore.sh` read it; no container receives it. |

## The integers

Every integer ingest and the api check is written in ASCII decimal digits alone: a port, the poll interval, the session lifetimes and the retention periods, and so, in `.env`, `CG_SMTP_PORT`, `CG_DETECT_INTERVAL_MS`, `CG_SESSION_IDLE_MINUTES`, `CG_SESSION_MAX_HOURS` and the four `CG_RETENTION_*`. A sign, whitespace, an exponent, a fraction or a prefix such as `0x` is refused, as a value out of bounds is; leading zeros are digits (SPEC-023 Amendment 2026-10-23).

## Secrets

`setup.sh` fills each empty secret with 32 bytes from `/dev/urandom` in lowercase hexadecimal, 64 characters, and keeps a value already set. A secret an operator sets is kept too; the services' Postgres and key-value store passwords go into connection URLs without escaping, so such a value holds only characters that are safe in a URL, as hexadecimal is.

Do not change a generated secret after the first `docker compose up`. The bundle has no procedure that rotates one:

- the stores' initialisation sets the Postgres roles' and the ClickHouse users' passwords once, on an empty volume, and does not run again;
- `CG_INGEST_CA_PASSPHRASE`, `CG_API_DB_ENC_PASSPHRASE` and `CG_API_FORENSIC_PASSPHRASE` seal keys and secrets stored in Postgres, which no command seals again under another passphrase;
- a backup file decrypts only with the `CG_BACKUP_PASSPHRASE` it was written under, which `restore.sh` reads from `.env`.

`.env` is the deployment's master secret: it holds the keys to the CA, the TOTP secrets, the forensic key and the command key, which the database holds sealed. Keep it owned by root with mode `0600`, and keep a copy of it apart from the backups ([backup-and-restore.md](backup-and-restore.md)): losing it with no copy loses all four.

## The project name

The compose names its project `cyberguard-enterprise`. Compose names the volumes and the networks after the project, `<project>_<name>`:

- the volumes: `pg_data`, `ch_data`, `ch_backups`, `redis_data`, `ingest_certs`, `proxy_data` and `proxy_config`;
- the networks: `public`, `edge`, `app`, `data` and `agents`.

The default names are therefore `cyberguard-enterprise_pg_data`, `cyberguard-enterprise_app` and so on, wherever the bundle is unpacked. A bundle unpacked in another directory under the same project name is the same installation: its `docker compose up` replaces the running containers.

An installation that needs another project name sets it in `.env`, before its first `docker compose up`, and keeps it there:

```dotenv
COMPOSE_PROJECT_NAME=<project name>
```

`setup.sh` keeps the line. Every `docker compose` command run in the bundle's directory then acts on that project, those `backup.sh` and `restore.sh` run among them, and the line moves with `.env` to a newer bundle's directory ([upgrade.md](upgrade.md)) and to a restore. Set the name in `.env`, not with `-p`: the `docker compose` commands of `backup.sh` and `restore.sh` take no `-p`, so under a name given with `-p` they act on another project.

A second installation on the same host sets, before its first `docker compose up`, its own project name, its own `app` network's addresses ([The `app` network's addresses](#the-app-networks-addresses)) and other published ports.

## The `app` network's addresses

The `app` network joins the dashboard and the api. Its subnet is `CG_APP_SUBNET` (`10.254.254.0/28`), Docker hands out the addresses of `CG_APP_IP_RANGE` (`10.254.254.8/29`) alone, and the dashboard has the fixed address `CG_DASHBOARD_APP_ADDRESS` (`10.254.254.2`). The api trusts the `X-Forwarded-For` of that address alone: the compose sets both the dashboard's address and `API_TRUSTED_PROXIES` from `CG_DASHBOARD_APP_ADDRESS`, so the two cannot disagree.

Set the three variables otherwise when the host routes a network that overlaps `CG_APP_SUBNET`, or for a second installation on the host. Keep the range inside the subnet, and the dashboard's address inside the subnet and outside the range, so that the api, which joins the network first, never takes it.

On an installed stack, a change to them takes the network down and up again. `docker compose down` removes the containers and the networks and keeps the volumes; do not add `-v`, which deletes the volumes and their data.

```sh
docker compose down
docker compose up -d
docker compose up -d --wait --no-deps ingest api dashboard proxy
```

## Service variables

The compose sets the service variables from the bundle variables. A service variable the compose leaves unset keeps the default its code gives it. The tables quote the compose's values as it writes them:

- `${CG_X:-<default>}` takes the default when `CG_X` is unset or empty;
- `${CG_X:-}` and `${CG_X}` are empty when `CG_X` is;
- `${CG_X:?run setup.sh}` makes `docker compose` refuse to start, naming `CG_X`, while `CG_X` is unset or empty;
- `${CG_SMTP_CA_FILE:+…}` is empty while `CG_SMTP_CA_FILE` is.

### Ingest

| Variable | In the production compose |
|---|---|
| `INGEST_PG_URL` | `postgres://cg_ingest:${CG_PG_INGEST_PASSWORD:?run setup.sh}@postgres:5432/cyberguard?options=-c%20search_path%3Dingest%2Cpublic` |
| `INGEST_CH_URL` | `http://clickhouse:8123` |
| `INGEST_CH_USER` | `cg_ingest` |
| `INGEST_CH_PASSWORD` | `${CG_CH_INGEST_PASSWORD:?run setup.sh}` |
| `INGEST_CH_DB` | `cyberguard` |
| `INGEST_REDIS_URL` | `redis://cg_ingest:${CG_REDIS_INGEST_PASSWORD:?run setup.sh}@redis:6379` |
| `INGEST_BIND_HOST` | `0.0.0.0` |
| `INGEST_SERVER_NAMES` | `${CG_AGENT_SERVER_NAMES:?run setup.sh}` |
| `INGEST_CA_PASSPHRASE` | `${CG_INGEST_CA_PASSPHRASE:?run setup.sh}` |
| `INGEST_RUN_MIGRATIONS` | `"false"`: the `ingest-migrate` one-shot migrates |
| `INGEST_LOG_LEVEL` | `${CG_LOG_LEVEL:-info}` |
| `INGEST_DETECT_INTERVAL_MS` | `${CG_DETECT_INTERVAL_MS:-5000}` |
| `INGEST_SOAR_PLAYBOOKS_DIR` | `${CG_SOAR_PLAYBOOKS_DIR:-}`; ingest takes an empty value as unset |
| `INGEST_RETENTION_PROCESS_DAYS` | `${CG_RETENTION_PROCESS_DAYS:-365}` |
| `INGEST_RETENTION_NETWORK_DAYS` | `${CG_RETENTION_NETWORK_DAYS:-365}` |
| `INGEST_RETENTION_LOGON_DAYS` | `${CG_RETENTION_LOGON_DAYS:-365}` |
| `INGEST_RETENTION_HEARTBEAT_DAYS` | `${CG_RETENTION_HEARTBEAT_DAYS:-30}` |
| `INGEST_SMTP_HOST` | `${CG_SMTP_HOST:-}` |
| `INGEST_SMTP_PORT` | `${CG_SMTP_PORT:-}` |
| `INGEST_SMTP_USER` | `${CG_SMTP_USER:-}` |
| `INGEST_SMTP_PASS` | `${CG_SMTP_PASS}` |
| `INGEST_SMTP_FROM` | `${CG_SMTP_FROM:-}` |
| `INGEST_NOTIFY_RECIPIENT` | `${CG_NOTIFY_RECIPIENT:-}` |
| `INGEST_SMTP_CA_FILE` | `${CG_SMTP_CA_FILE:+/run/cyberguard/relay/${CG_SMTP_CA_FILE}}` |
| `INGEST_NOTIFY_WEBHOOK_URL` | `${CG_NOTIFY_WEBHOOK_URL}`; ingest takes an empty value as unset |
| `INGEST_NOTIFY_WEBHOOK_FORMAT` | `${CG_NOTIFY_WEBHOOK_FORMAT:-}`; ingest takes an empty value as `generic` |

The compose leaves these unset, so they keep their defaults:

| Variable | Default |
|---|---|
| `INGEST_ENROLL_PORT`, `INGEST_HEARTBEAT_PORT` | `8080`, `8443` |
| `INGEST_SERVER_CERT_PATH`, `INGEST_SERVER_KEY_PATH` | `/certs/server.pem`, `/certs/server-key.pem`, in the `ingest_certs` volume |
| `INGEST_ENROLL_TLS` | `true`: enrollment over TLS |
| `INGEST_DETECT_RULES_DIR` | the image's `/app/rules/windows` |

The `ingest-migrate` one-shot has the same ClickHouse URL and database, the four retention periods and the log level. It connects to Postgres as `cg_ingest_owner`, with `${CG_PG_INGEST_OWNER_PASSWORD:?run setup.sh}`, and to ClickHouse as `cg_admin`, with `${CG_CH_ADMIN_PASSWORD:?run setup.sh}`.

### The api

| Variable | In the production compose |
|---|---|
| `API_PG_URL` | `postgres://cg_api:${CG_PG_API_PASSWORD:?run setup.sh}@postgres:5432/cyberguard?options=-c%20search_path%3Dapi%2Cpublic` |
| `API_REDIS_URL` | `redis://cg_api:${CG_REDIS_API_PASSWORD:?run setup.sh}@redis:6379` |
| `API_CH_URL` | `http://clickhouse:8123` |
| `API_CH_USER` | `cg_api` |
| `API_CH_PASSWORD` | `${CG_CH_API_PASSWORD:?run setup.sh}` |
| `API_CH_DB` | `cyberguard_api`: it holds the view through which the api reads the events of `cyberguard` |
| `API_DB_ENC_PASSPHRASE` | `${CG_API_DB_ENC_PASSPHRASE:?run setup.sh}` |
| `API_FORENSIC_PASSPHRASE` | `${CG_API_FORENSIC_PASSPHRASE:?run setup.sh}` |
| `API_BIND_HOST` | `0.0.0.0` |
| `API_RUN_MIGRATIONS` | `"false"`: the `api-migrate` one-shot migrates |
| `API_LOG_LEVEL` | `${CG_LOG_LEVEL:-info}` |
| `API_TRUSTED_PROXIES` | `${CG_DASHBOARD_APP_ADDRESS:-10.254.254.2}` |
| `API_SESSION_IDLE_MINUTES` | `${CG_SESSION_IDLE_MINUTES:-480}` |
| `API_SESSION_MAX_HOURS` | `${CG_SESSION_MAX_HOURS:-24}` |

The compose leaves `API_PORT` unset: `8081`.

The `api-migrate` one-shot has `API_PG_URL` alone, as `cg_api_owner`, with `${CG_PG_API_OWNER_PASSWORD:?run setup.sh}`. It starts when `ingest-migrate` has completed successfully, and the api when both have.

### The AI

| Container | Variable | In the production compose |
|---|---|---|
| `ai` | `AI_PG_URL` | `postgres://cg_ai:${CG_PG_AI_PASSWORD:?run setup.sh}@postgres:5432/cyberguard` |
| `ai` | `AI_CH_URL`, `AI_CH_USER`, `AI_CH_DB` | `http://clickhouse:8123`, `cg_ai`, `cyberguard_ai`: it holds the view through which the reader reads the events of `cyberguard` |
| `ai` | `AI_CH_PASSWORD` | `${CG_CH_AI_PASSWORD:?run setup.sh}` |
| `ai` | `AI_SENDER_URL` | `http://ai-out:8080`, on `ai-link` |
| `ai` | `AI_LOG_LEVEL` | `${CG_LOG_LEVEL:-info}` |
| `ai-out` | the four `CG_AI_TRIAGE_*` | as in `.env` |
| `ai-migrate` | `AI_PG_URL` | `postgres://cg_ai_owner:${CG_PG_AI_OWNER_PASSWORD:?run setup.sh}@postgres:5432/cyberguard` |
| `ai-migrate` | `AI_RETENTION_PROCESS_DAYS`, `AI_RETENTION_NETWORK_DAYS`, `AI_RETENTION_LOGON_DAYS` | the events' three periods, as ingest has them |
| `ai-migrate` | `AI_TRIAGE_HAS_KEY` | `${CG_AI_TRIAGE_KEY:+true}`: whether there is a key, and never the key |

`ai-migrate` starts when `ingest-migrate` has completed successfully. Ingest, the api and `ai` wait until it has ended, and start whether or not it ended well.

### The dashboard, the proxy and the stores

- The dashboard: `API_BASE_URL` is `http://api:8081`. `PORT` and `HOSTNAME`, Next's, keep the image's `3000` and `0.0.0.0`.
- The proxy: `CG_DASHBOARD_HOSTNAME`, `CG_TLS_MODE` and `CG_HTTPS_PORT`, which its configuration reads.
- Postgres: the superuser `postgres` with `CG_PG_SUPERUSER_PASSWORD`, the database `cyberguard`, and the six other `CG_PG_*` passwords of the services' roles, which its initialisation reads.
- ClickHouse: the administrator `cg_admin` with `CG_CH_ADMIN_PASSWORD`, the database `cyberguard`, and `CG_CH_INGEST_PASSWORD`, `CG_CH_API_PASSWORD` and `CG_CH_AI_PASSWORD`, which its initialisation reads.
- The key-value store: `CG_REDIS_INGEST_PASSWORD` and `CG_REDIS_API_PASSWORD`, from which its entrypoint writes its users at each start.

## Start-up checks

Ingest and the api check their variables when they start. On a value they refuse, they print one line on standard error and exit 1:

```text
cg-ingest: fatal: invalid configuration: <VAR>: <reason>
cg-api: fatal: invalid configuration: <VAR>: <reason>
```

The line names the service variable and never quotes a value, except a refused `API_TRUSTED_PROXIES` entry, an address, which its reason quotes. It names the first variable refused: correct it and start again, and the next one, if any, follows. The three one-shots check the variables they use before they change anything, with the same line after their own prefix:

- `ingest-migrate` checks its Postgres and ClickHouse variables and the four retention periods: `cg-ingest migrate: fatal: invalid configuration: <VAR>: <reason>`;
- `api-migrate` checks `API_PG_URL`: `cg-api migrate: fatal: invalid configuration: API_PG_URL: <reason>`;
- `ai-migrate` checks `AI_PG_URL` and the three periods: `cg-ai migrate: fatal: invalid configuration: <VAR>: <reason>`. Its failure stops no service.

Read a service's line with:

```sh
docker compose logs --no-color --tail 40 <service>
```

What a bundle variable can make them refuse:

| Bundle variable | Service variable | Refused | Reason |
|---|---|---|---|
| `CG_AGENT_SERVER_NAMES` | `INGEST_SERVER_NAMES` | No entry; more than 20; an entry that is neither a DNS name of at most 253 characters nor an IPv4 or IPv6 address. An IPv6 address with a zone (`%`) and a name whose last label is all digits are refused. | `must name at least one host`, `must name at most 20 hosts`, `each entry must be a DNS name or an IP address` |
| `CG_SMTP_*`, `CG_NOTIFY_RECIPIENT` | `INGEST_SMTP_*`, `INGEST_NOTIFY_RECIPIENT` | Some of the six set and others not; the line names the first one missing | `incident notification (SMTP) is all-or-nothing: set all six INGEST_SMTP_* / INGEST_NOTIFY_RECIPIENT vars, or none` |
| `CG_SMTP_PORT` | `INGEST_SMTP_PORT` | Not an integer from 1 to 65535 | `must be an integer from 1 to 65535` |
| `CG_SMTP_CA_FILE` | `INGEST_SMTP_CA_FILE` | A file ingest cannot read; one with no PEM certificate block, or whose first one does not parse | `must name a readable file`, `must hold at least one PEM certificate` |
| `CG_NOTIFY_WEBHOOK_URL` | `INGEST_NOTIFY_WEBHOOK_URL` | Not a URL, a scheme other than `https:`, or no host; a user name or a password in it; over 2048 characters. The line quotes no part of the URL | `must be an https URL`, `must not hold a user name or password`, `must be at most 2048 characters` |
| `CG_NOTIFY_WEBHOOK_FORMAT` | `INGEST_NOTIFY_WEBHOOK_FORMAT` | Not one of `generic`, `teams` and `slack` | `must be one of generic, teams, slack` |
| `CG_RETENTION_*` | `INGEST_RETENTION_*` | Not an integer from 7 to 3650; refused by `ingest-migrate` before it sets a time-to-live, and by ingest | `must be an integer from 7 to 3650` |
| `CG_SESSION_IDLE_MINUTES` | `API_SESSION_IDLE_MINUTES` | Not an integer from 5 to 480; above the cap | `must be an integer from 5 to 480`, `must not be above API_SESSION_MAX_HOURS` |
| `CG_SESSION_MAX_HOURS` | `API_SESSION_MAX_HOURS` | Not an integer from 1 to 24 | `must be an integer from 1 to 24` |
| `CG_DASHBOARD_APP_ADDRESS` | `API_TRUSTED_PROXIES` | Not an IP address; refused by the api | `not an IP address or a CIDR range: <entry>` |
| `CG_DETECT_INTERVAL_MS` | `INGEST_DETECT_INTERVAL_MS` | Not an integer from 0 to 2147483647 | `must be an integer from 0 to 2147483647` |
| `CG_LOG_LEVEL` | `INGEST_LOG_LEVEL`, `API_LOG_LEVEL` | Not one of pino's levels | `must be one of fatal, error, warn, info, debug, trace, silent` |

Other checks at the start:

- Before `setup.sh` has filled the secrets, or while a hostname is empty, `docker compose` refuses to start, naming the variable, with `run setup.sh`.
- The proxy does not start when `CG_TLS_MODE` is neither `provided` nor `internal`.
- Ingest loads its playbooks and its detection rules before it opens a listener: a playbook or a rule that fails to load stops it with no listener open.
- The dashboard checks `API_BASE_URL` when its server starts, and on a value it refuses, empty or not an `http:` or `https:` URL, prints `cg-dashboard: fatal: invalid configuration: API_BASE_URL: <reason>` and exits 1. The production compose sets it to `http://api:8081`.

## TLS

### The dashboard's certificate

In `provided` mode, the proxy serves `tls/dashboard.crt`, PEM, the leaf first and its chain after it, and `tls/dashboard.key`. The certificate names `CG_DASHBOARD_HOSTNAME`. `setup.sh` gives the key to the proxy's user, uid 10001, with mode `0400`; the compose mounts `tls/` read-only into the proxy. To renew the pair, replace both files, give the new key to the proxy's user, and restart the proxy, which reads its configuration when it starts:

```sh
sh setup.sh
docker compose restart proxy
```

In `internal` mode, the proxy issues the dashboard's certificate from its own CA, which it keeps in the `proxy_data` volume. Browsers warn until that CA's root is installed in them. The mode is for an evaluation; production uses `provided`.

### Ingest's server certificate

By default, ingest issues its server certificate itself, from the CA that signs the agents' certificates. The certificate names each entry of `CG_AGENT_SERVER_NAMES`, its subject is `CN=` the first entry (its first 64 characters) and `O=CyberGuard self-issued`, and both of ingest's listeners serve it. At its start, ingest issues a new one when the list or its first entry has changed, when fewer than 30 days are left or the certificate has expired, or when its key does not match it. While it runs, it checks the certificate once a day and issues a new one when fewer than 30 days are left; a reissued certificate is served without a restart. Agents trust the CA, which `export-ca.js` prints ([install.md](install.md)), so a reissued certificate needs nothing on the endpoints. Keep in the list every name an agent's `server.url` and `heartbeat_url` use.

An operator may provide the pair instead:

- Place it in the `ingest_certs` volume (`<project>_ingest_certs`), which ingest mounts at `/certs`, as `server.pem` and `server-key.pem`, both owned by uid 1000, with the private key mode `0600`, before ingest's first start. Use the procedure below.
- Ingest serves any pair that is not one it issued itself as it is, and never rewrites it. It does not compare the certificate's names with `CG_AGENT_SERVER_NAMES`: the certificate names each name the agents use.
- The agents' trust anchor is then the CA that issued the pair, which the operator distributes to the endpoints, not the output of `export-ca.js`.
- Renewal is the operator's. At its start and once a day while it runs, ingest logs `server_cert_expiring`, at `warn`, when fewer than 30 days are left, and `server_cert_expired`, at `error`, from ten minutes before the expiry on. From ten minutes before the expiry, neither listener serves the certificate: each connection is closed before its handshake, and agents retry.
- Ingest reads the pair when it starts. Renewal replaces both files while ingest is stopped, using the same procedure below. If the issuing CA changes, distribute and verify the new server trust anchor on the endpoints as part of the change.

#### Placing or replacing the operator's pair

Run `setup.sh` first. Obtain an unencrypted PEM private key and the matching PEM certificate chain (leaf first) from the operator's PKI. Verify the pair, chain, validity and all DNS/IP names the agents will use before installing them. Keep a protected recovery copy of both files and their issuing CA outside the host. `backup.sh` does not save this volume.

The following commands stop ingest, create its container without starting its dependencies, and copy both files into the existing volume. Substitute the two absolute source paths. The project comes from `.env`; there is no hard-coded volume name or additional helper image. As the installation's root operator, prepare private temporary copies on the host with the required ownership and modes; `cp --archive` preserves them in the volume. The source files stay unchanged and the temporary copies are removed when the shell exits. No container runs as root or with added capabilities.

<!-- configuration: ingest-pair -->

```sh
set -e
docker compose stop ingest
docker compose up --no-start --no-deps ingest
pair_stage=$(mktemp -d)
trap 'rm -f "$pair_stage/server.pem" "$pair_stage/server-key.pem"; rmdir "$pair_stage"' 0
install -o 1000 -g 1000 -m 0644 '<server-cert.pem>' "$pair_stage/server.pem"
install -o 1000 -g 1000 -m 0600 '<server-key.pem>' "$pair_stage/server-key.pem"
docker compose cp --archive "$pair_stage/server.pem" ingest:/certs/server.pem
docker compose cp --archive "$pair_stage/server-key.pem" ingest:/certs/server-key.pem
```

Do not start ingest if either copy or permission change fails: it must never run with a half-replaced pair. For a fresh installation, continue with [install.md](install.md); for a restore, run `restore.sh` next, before any whole-stack `up`. For renewal on a stack whose stores are already healthy, start the stopped service and wait for health:

<!-- configuration: ingest-renew -->

```sh
docker compose up -d --wait --no-deps ingest
```

Check an agent connection using the operator's issuing CA. The internal CA exported by `export-ca.js` still issues agent client certificates; it is not the server trust anchor for this externally issued pair.

### The relay's CA

When the SMTP relay's certificate is issued by a private CA, put that CA's PEM file in the bundle's `relay/` directory, readable by uid 1000, and set `CG_SMTP_CA_FILE` to its name. The compose mounts `relay/` read-only into ingest at `/run/cyberguard/relay`, whether or not the variable is set. With the variable set, the send trusts that file's certificates for the relay, and not Node's built-in roots.

A send whose relay certificate fails verification records the verification's code as its failure code, in ingest's log line and in a SOAR step's error (`send failed: <code>`). The code points to the remedy:

- `UNABLE_TO_GET_ISSUER_CERT_LOCALLY`, `UNABLE_TO_VERIFY_LEAF_SIGNATURE`, `SELF_SIGNED_CERT_IN_CHAIN` or `DEPTH_ZERO_SELF_SIGNED_CERT`: the send does not trust the CA that issued the relay's certificate. Set `CG_SMTP_CA_FILE`, or correct the file it names.
- `ERR_TLS_CERT_ALTNAME_INVALID`: `CG_SMTP_HOST` is not a name the relay's certificate carries. Set it to one that is.
- `CERT_HAS_EXPIRED` or `CERT_NOT_YET_VALID`: a certificate of the relay's chain is outside its validity period.

## Playbooks and rules

`CG_SOAR_PLAYBOOKS_DIR` names the directory, inside ingest's container, that SOAR reads its playbooks from when ingest starts:

- Empty: the image's `/app/playbooks`.
- `/app/playbooks-none`, an empty directory the image carries: SOAR stays idle, and ingest logs `soar_idle`.
- Another directory: a compose override file mounts it into ingest's container ([Compose override files](#compose-override-files)), readable by uid 1000, and `CG_SOAR_PLAYBOOKS_DIR` names it as the container sees it. A directory that does not exist leaves SOAR idle, and ingest logs `soar_idle` at `warn`.

```yaml
services:
  ingest:
    volumes:
      - <directory on the host>:<directory in the container>:ro
```

```dotenv
CG_SOAR_PLAYBOOKS_DIR=<directory in the container>
```

A playbook that fails to load stops ingest at its start, naming the file. The image's rules, playbooks and their schema are owned by root and not writable by ingest's process. Another rule set takes another image, or an override file that mounts another directory and sets `INGEST_DETECT_RULES_DIR`, in ingest's `environment`, to it.

Ingest reads both directories when it starts. After a change to the override file or to `CG_SOAR_PLAYBOOKS_DIR`, apply it with:

```sh
docker compose up -d
docker compose up -d --wait --no-deps ingest api dashboard proxy
```

After a change to the files of a directory the override already mounts, restart ingest:

```sh
docker compose restart ingest
```

## Logs

The compose keeps each container's output, its standard output and standard error, in Docker's `json-file` log on the host, rotated at 10 MB, five files per container. Ingest and the api write JSON lines there at `CG_LOG_LEVEL`, and the proxy its access log. `docker compose logs <service>` reads them.

The threat model asks for a year of retention for service logs ([threat-model.md](../security/threat-model.md)); the bundle runs no log store. The following complete override uses Docker's TLS-verified syslog driver for all twelve services, the migration one-shots and the AI's two containers among them. Replace `logs.example.net:6514` with the collector's DNS name and port, and place its issuing CA on the **Docker daemon's host** at the absolute path shown. The collector's certificate must cover that DNS name. No container mount supplies this CA to the daemon.

Compose's `!override` replaces the options map: the inherited `json-file` options `max-size` and `max-file` must not leak into the syslog driver. The `cache-*` options bound Docker's local dual-logging cache, which keeps `docker compose logs` usable; the collector owns the one-year retention. This changes logging only when the operator applies the override; the bundle's default remains `json-file`.

<!-- configuration: logging -->

```yaml
x-shipped-logging: &shipped-logging
  driver: syslog
  options: !override
    syslog-address: "tcp+tls://logs.example.net:6514"
    syslog-tls-ca-cert: "/etc/docker/cyberguard-logging/collector-ca.pem"
    syslog-format: "rfc5424micro"
    tag: "{{.Name}}"
    mode: "blocking"
    cache-disabled: "false"
    cache-max-size: "10m"
    cache-max-file: "5"
    cache-compress: "true"

services:
  proxy:
    logging: *shipped-logging
  dashboard:
    logging: *shipped-logging
  api:
    logging: *shipped-logging
  ingest:
    logging: *shipped-logging
  ingest-migrate:
    logging: *shipped-logging
  api-migrate:
    logging: *shipped-logging
  ai-migrate:
    logging: *shipped-logging
  ai:
    logging: *shipped-logging
  ai-out:
    logging: *shipped-logging
  postgres:
    logging: *shipped-logging
  clickhouse:
    logging: *shipped-logging
  redis:
    logging: *shipped-logging
```

Use the supported Compose version above. Review the merged configuration, recreate the containers in a maintenance window and confirm receipt from each service and one-shot at the collector. Test a collector outage before accepting the installation. Failure to connect or verify TLS can prevent container creation; blocking delivery can stall writes to stdout/stderr. The local cache supports local reads and is not a durable delivery queue or an acknowledgment from the collector. Neither TLS nor this driver guarantees lossless or exactly-once delivery. Monitor receiver availability, delivery errors and retention at the collector, and protect access to the personal data it holds.

The option meanings are defined in Docker's [syslog driver](https://docs.docker.com/engine/logging/drivers/syslog/) and [dual logging](https://docs.docker.com/engine/logging/dual-logging/) documentation. [data-protection.md](data-protection.md) names what the logs hold.

### Compose override files

Compose reads `docker-compose.override.yml`, beside `docker-compose.yml`, together with it, when no `-f` and no `COMPOSE_FILE` names the files (Docker Compose's documentation on merging Compose files). `backup.sh` and `restore.sh` run `docker compose` in the bundle's directory with no `-f`, so the file applies to their commands too. Put each override of this document in that one file, and carry it with `.env` to a newer bundle's directory ([upgrade.md](upgrade.md)). To read the compose as Compose merges it, without the values of `.env`:

```sh
docker compose config --no-interpolate
```

## The proxy's answers

- In both TLS modes, a connection with no DNS SNI or a DNS SNI outside the served certificate's names is refused during the handshake, before HTTP routing. The dashboard's SNI succeeds. In `provided` mode an additional DNS name covered by the supplied certificate can also complete TLS; HTTP `Host` routing still follows the rules below. A TCP connection alone is not a dashboard health check.
- On `CG_HTTP_PORT`, every request is answered `308`, to `https://<CG_DASHBOARD_HOSTNAME>:<CG_HTTPS_PORT>` followed by the request's path and query.
- On `CG_HTTPS_PORT`, a request whose `Host` names `CG_DASHBOARD_HOSTNAME`, with or without a port, in any letter case, goes to the dashboard, and its response carries `Strict-Transport-Security: max-age=31536000`.
- On `CG_HTTPS_PORT`, a request whose `Host` names another host is answered `421 Misdirected Request`, with no body and no `Strict-Transport-Security`, and goes nowhere. The answer comes once the TLS handshake completes, which it does when the certificate the proxy serves covers the name the client asked for.

A monitor of the proxy addresses it by the dashboard's hostname, both in its TLS connection and in its `Host`: `https://<CG_DASHBOARD_HOSTNAME>:<CG_HTTPS_PORT>/api/health` answers `200` with `{"status":"ok"}`, from the dashboard. A monitor that sends another `Host` is answered `421`, and one that connects by an address may not complete the handshake. A monitor may also probe the HTTP port, 80 by default, whose `308` comes from the proxy alone, as the proxy's own health check does.

Ingest answers `GET /health` on `CG_ENROLL_PORT`, over TLS with its server certificate, `200` with `{"status":"ok"}`.

## What the bundle assumes

- One host. The leg between the dashboard and the api is plain HTTP, on the internal `app` network, which holds those two containers alone; the stores are reached without TLS on the internal `data` network. A deployment that splits the stack across hosts is not supported: the session token, a login's password and its TOTP code would cross the network in clear (the threat model's R13, debt #97 in the [debt register](../debts.md)).
- Browsers reach the dashboard through the proxy alone. The api reads `X-Forwarded-For` from the dashboard's address alone, and the proxy sets that header from the connection it received: publishing the dashboard any other way lets a client choose the address the api counts and records, and reopens the threat model's R16 ([threat-model.md](../security/threat-model.md)).

## The agent's tuning

The agent reads its configuration from `agent.toml`, in `C:\ProgramData\CyberGuard\agent`, at each start of its service. The agent's setup writes it ([install.md](install.md)) with none of these keys, so each has the default shown. These keys tune it. Each is optional. A Linux server's `agent.toml` is another, with three keys and none of these ([linux-agent.md](linux-agent.md#the-configuration)).

| Key | Default | Meaning |
|---|---|---|
| `[heartbeat] interval_seconds` | `30` | Seconds between heartbeats. |
| `[heartbeat] request_timeout_seconds` | `10` | A request's timeout, in seconds. |
| `[heartbeat] max_retries` | `3` | Attempts for a request. A request with events that fails transiently (a connection error, a timeout or a 5xx answer) is retried until it is delivered or rejected; one without events, up to this number. A rejected request, one answered with any other status that is not a success, is retried up to this number of attempts in all, then dropped. |
| `[heartbeat] backoff_initial_ms` | `1000` | The first wait before a retry, in milliseconds. |
| `[heartbeat] backoff_factor` | `2.0` | The factor each further wait is multiplied by. |
| `[heartbeat] backoff_max_ms` | `60000` | The longest wait, in milliseconds. |
| `[enrollment] timeout_seconds` | `30` | The enrollment request's timeout, in seconds. |
| `[enrollment] max_retries` | `3` | Enrollment attempts in a round while the server answers with a server error or cannot be reached. The service waits 60 seconds after a round, then tries again; the agent run by hand exits 4. |
| `[enrollment] backoff_initial_ms` | `1000` | The first wait before a retry, in milliseconds. |
| `[enrollment] backoff_factor` | `2.0` | The factor each further wait is multiplied by. |
| `[log] level` | `info` | The agent's log level. |

```toml
[heartbeat]
interval_seconds = 30
request_timeout_seconds = 10
max_retries = 3
backoff_initial_ms = 1000
backoff_factor = 2.0
backoff_max_ms = 60000
```

`interval_seconds`, `request_timeout_seconds`, `backoff_initial_ms` and `backoff_max_ms` are above 0, and `backoff_factor` is 1.0 or more. The agent refuses a configuration that breaks a rule with code 2, its message beginning `cg-agent: invalid config`: the service stops, its Application-log entry 1002 holds the message, and it is not restarted; and the agent run by hand prints it on standard error ([install.md](install.md#the-agents-exit-codes)).

A `[log] level` above `info`, such as `warn`, hides the lines the agent's setup waits for after it starts the service, its identity and its first acknowledged heartbeat: an installation, upgrade or repair that starts the service on that configuration then ends with 44 (from the setup's code, not read; [upgrade.md](upgrade.md#settings-an-administrator-set-in-agenttoml)).

### Change a key on an endpoint

`agent.toml` is owned by SYSTEM, with a protected DACL that allows SYSTEM and Administrators alone, and the service refuses it, with code 2, at its next start when it has another owner, or a DACL that is not protected or allows another account; an editor that replaces the file with a new one, rather than writing into it, makes that start refuse it ([install.md](install.md#the-agents-exit-codes)). So edit a copy of it, then write the copy's text into the file. From an elevated Windows PowerShell, as [install.md](install.md#on-the-endpoint-install-and-run-the-agent) opens it, and in that one PowerShell throughout, since each block uses the variables of the ones before it, check the inputs' directory first, since the copy may hold the token:

<!-- configuration: agent-directory -->

```powershell
$dir = 'C:\CyberGuardSetup'
$item = Get-Item -Force $dir
'{0} {1}' -f $item.Attributes, $item.GetAccessControl().GetSecurityDescriptorSddlForm('Owner, Access')
```

It prints `Directory O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`. Stop if it prints anything else: a directory that is a reparse point, or has another owner or DACL, is one an account other than SYSTEM and Administrators may have changed, and could read the copy or change it before it is written into `agent.toml`. Use a new directory instead, created as [A directory for the setup and its inputs](install.md#a-directory-for-the-setup-and-its-inputs) does, with `$dir` set to it in every step below; when the directory is gone, create it so. Then stop the service, so that the agent neither enrolls nor rewrites `agent.toml` while its copy is edited, copy the file, and keep the copy's hash:

<!-- configuration: agent-copy -->

```powershell
$config = "$env:ProgramData\CyberGuard\agent\agent.toml"
Stop-Service CyberGuardAgent
Copy-Item $config "$dir\agent.toml.edit"
$before = (Get-FileHash "$dir\agent.toml.edit").Hash
```

A service stopped after a process that died (`sc.exe query CyberGuardAgent` shows the Win32 exit code 1067) is started again by the service control manager after its delay ([The agent's service](install.md#the-agents-service)), which the stop may not cancel (not read); the write block below finds such a start out. On an endpoint whose agent never enrolled, a stop during an enrollment request the server has already taken may leave the token used and no identity: the next start then ends with code 3, which needs a new token ([The agent's exit codes](install.md#the-agents-exit-codes)). Edit the copy with an editor started from this elevated PowerShell, since an unelevated one cannot open it; when the copy holds the token, use one that keeps no copy of what it opens, such as a session state or a backup, in the user's profile, where the administrator's unelevated processes can read it. Save it. Then write its text into `agent.toml` and start the service, which takes its configuration from `agent.toml` only when it starts:

<!-- configuration: agent-write -->

```powershell
if ($before -and (Get-Service CyberGuardAgent).Status -eq 'Stopped' -and (Get-FileHash $config).Hash -eq $before) { try { [System.IO.File]::WriteAllText($config, [System.IO.File]::ReadAllText("$dir\agent.toml.edit")); 'written'; Start-Service CyberGuardAgent } catch { "not written: $_" } } else { 'not written: the service is not stopped, or agent.toml changed since the copy' }
sc.exe query CyberGuardAgent
```

The block checks, just before it writes, that the service is stopped and `agent.toml` is still as it was copied, and prints `written` when it wrote; a start in the instant between that check and the write is not excluded. When the check fails, it prints `not written: the service is not stopped, or agent.toml changed since the copy` and writes nothing: the service is still running, starting or stopping, or it started again meanwhile and may have enrolled and rewritten `agent.toml`, and the copy may be stale. Stop the service, delete the copy, and start again from the copy block. A `not written` with an error is one from reading the copy or writing `agent.toml`, and the write may have begun: correct its cause and run the block again, which writes if the error came before the write began and `agent.toml` is unchanged. If it then prints that `agent.toml` changed since the copy, either the write began and left it partly written, or the service started meanwhile and rewrote it; telling the two apart, and so `agent.toml`'s recovery, is not in these runbooks yet. An error after `written` is the start's, not the write's.

`WriteAllText` writes into the existing `agent.toml`, which keeps its file ID, its owner, its DACL and its single link, and writes it in UTF-8 without a byte-order mark, also from a copy the editor saved in UTF-8 with a byte-order mark or in UTF-16 with one (read on Windows PowerShell 5.1, elevated, on a file owned by SYSTEM with that DACL, with ASCII text: save the copy in UTF-8 or UTF-16). `Copy-Item` over `agent.toml` kept the file too, in that reading, but a copy saved in UTF-16 would stay UTF-16, which the service refuses as not UTF-8, with code 2.

After `written`, `sc.exe query` shows the state `4 RUNNING` once the service has read the configuration and accepted it; a changed `[server]` or `[enrollment]` key can still stop it afterwards, with code 2 for a token removed before the agent enrolled, or another code ([The agent's exit codes](install.md#the-agents-exit-codes)), so check the agent as [Check that the agent reports](install.md#check-that-the-agent-reports) does. A configuration the service refuses when it reads it stops the service with code 2 before it runs: `sc.exe query` shows it stopped with the Win32 exit code 1066 and the service-specific exit code 2, and Application-log entry 1002 holds the message. When the message names a key or its value, correct the copy, run `$before = (Get-FileHash $config).Hash` and the block again. When it names `agent.toml`'s owner or DACL, which `WriteAllText` keeps, the file's repair is not in these runbooks yet. Then delete the copy:

<!-- configuration: agent-cleanup -->

```powershell
Remove-Item "$dir\agent.toml.edit"
```

When `agent.toml` holds the token, on an endpoint whose agent never enrolled or whose removal of the token after its enrollment failed ([install.md](install.md#the-agents-service)), its copy holds it too: close this PowerShell, whose memory held the copy's text. Deleting the copy does not erase it from a backup or a shadow copy of the volume taken meanwhile, from the volume's free space, nor from any copy the editor kept. After its enrollment the agent removes the token from `agent.toml`, best effort, keeping the file's owner and DACL; the file then keeps its other keys, sorted by name, but not its comments. The stop opens the window without events until the service runs again ([install.md](install.md#the-window-without-events)). On an endpoint whose agent is enrolled, the keys stay through an upgrade or a repair (from the setup's code); on one whose agent never enrolled, a setup given a bootstrap file or the wizard's input replaces `agent.toml`, and the keys with it ([upgrade.md](upgrade.md#settings-an-administrator-set-in-agenttoml)).
