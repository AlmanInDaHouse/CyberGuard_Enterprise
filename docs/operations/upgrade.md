# Upgrade

This document covers three cases: an installation of the bundle upgraded to a newer release; the agent on a Windows endpoint, which the agent's setup installed as a service, upgraded by a newer release's setup; and a deployment built from the repository before SPEC-023, which meets the changes SPEC-023 makes when it runs its code. The agent on a Linux server is upgraded by its package, after the server, as [linux-agent.md](linux-agent.md#upgrade-the-agent) says. The installation is in [install.md](install.md), the variables in [configuration.md](configuration.md), and the backups in [backup-and-restore.md](backup-and-restore.md).

## Upgrading to a newer release

An installation keeps its data in Docker volumes named `<project>_<name>`, where `<project>` is `cyberguard-enterprise` unless `.env` sets `COMPOSE_PROJECT_NAME`. A bundle unpacked in another directory under the same project name is the same installation: its `docker compose up` replaces the running containers and keeps the volumes. An upgrade therefore unpacks the newer bundle in a directory of its own, carries the installation's files into it, and runs the stack from there.

Below, `<older>` is the directory of the installed bundle and `<newer>` the newer bundle's. Every command runs as root on the server, since `.env` is owned by root with mode `0600`.

Read the newer release's notes before scheduling the outage. In particular, check store-version compatibility and any explicit migration step; this procedure is not permission to downgrade a store or reuse a newer schema with older services. Keep the older bundle, its image digests, a protected copy of its `.env`, and a tested restore available until the upgrade is accepted. Never use `down -v` on the installed project.

The steps, in order; stop on any nonzero command result:

1. Verify and unpack the newer bundle.
2. Carry the installation's files into the newer directory.
3. Run `setup.sh` there and review the added settings.
4. Pull the newer images.
5. Stop the dashboard, the api, ingest and the AI's two containers; take the pre-upgrade backup.
6. With the writers still stopped, run the step the newer release adds before the migrations, then the three migration one-shots, then the other steps it adds.
7. Start the services, the AI's two last, and check the installation.

### Unpack the newer bundle

Download the newer release's bundle, `cyberguard-deploy-<version>.tar.gz`, with the release's `SHA256SUMS`, and check it as [install.md](install.md#verify-the-files) says. In the directory it was downloaded to, unpack it into `<parent>`, the directory that is to hold the newer bundle's, for instance the one that holds `<older>`:

```sh
tar -xzf cyberguard-deploy-<version>.tar.gz -C <parent>
```

It unpacks into one directory, `<parent>/cyberguard-deploy-<version>/`, which is `<newer>`.

### Carry the installation's files

The newer directory holds the bundle's files alone. Copy into it what the installation added to the older one:

| What | When | Why |
|---|---|---|
| `.env` | Always. | It holds the secrets the stores and the keys were set up with, and the installation's settings, `COMPOSE_PROJECT_NAME` among them when it is set. |
| `tls/dashboard.crt` and `tls/dashboard.key` | In `provided` mode. | The dashboard's certificate and key. |
| The CA file in `relay/` | When `CG_SMTP_CA_FILE` is set. | The relay's private CA, which `CG_SMTP_CA_FILE` names. |
| The CA file in `ai-ca/` | When `CG_AI_TRIAGE_CA_FILE` is set. | The private CA of the AI vendor's server, which `CG_AI_TRIAGE_CA_FILE` names. |
| `docker-compose.override.yml` | When the installation has one ([configuration.md](configuration.md#compose-override-files)). | The newer directory's `docker compose` reads it only when it is there. |
| The backup directory | When `CG_BACKUP_DIR` names a directory inside the bundle's directory, as its default `backups` does. | `backup.sh` resolves a relative `CG_BACKUP_DIR` against its working directory. Re-evaluate every relative path from the newer directory, even a path starting with `..`; an absolute path stays the same. |

The first command always applies; each other one when its row does. The last one is for the default `CG_BACKUP_DIR`:

```sh
cp -p <older>/.env <newer>/.env
cp -p <older>/tls/dashboard.crt <older>/tls/dashboard.key <newer>/tls/
cp -p <older>/relay/<CA file> <newer>/relay/
cp -p <older>/ai-ca/<CA file> <newer>/ai-ca/
cp -p <older>/docker-compose.override.yml <newer>/
cp -pR <older>/backups <newer>/backups
```

The project name moves with `.env`. Keep `COMPOSE_PROJECT_NAME` there, and never pass `-p`: `backup.sh` and `restore.sh` run `docker compose` in the bundle's directory and follow only what Compose reads there, so under `-p` they act on another project. Under another project name, `docker compose up` acts on another installation, whose volumes are new and empty.

The named volumes are reused. The CA is in the database and the ingest server pair in `ingest_certs`; retaining them and the same hostnames preserves the agents' trust. Keep a separate protected copy of an operator-provided ingest pair and its issuing CA for disaster recovery. In `internal` mode the proxy's CA is in `proxy_data`, so retaining that volume preserves the browsers' trust. Review each override against the newer compose; do not blindly carry an image override that would keep an older product image running.

### Run setup.sh in the newer directory

```sh
cd <newer>
./setup.sh
```

With `.env` in place, `setup.sh`:

- adds each variable the newer `.env.example` has and `.env` lacks, with its default, and prints `setup.sh: added <name>` for each;
- keeps every value `.env` already sets, the `COMPOSE_PROJECT_NAME` line included;
- fills each generated secret that is empty, in an installed `.env` those the newer bundle adds, and prints `setup.sh: filled: <names>`, never a value; when it fills none it prints `setup.sh: nothing to fill`;
- sets the mode of `.env` to `0600` and, in `provided` mode, gives the TLS key to the proxy's user (uid 10001) with mode `0400`.

It refuses, changing nothing, when a hostname is empty or, in `provided` mode, a TLS file is missing, naming what is missing, for instance `setup.sh: missing: tls/dashboard.crt tls/dashboard.key`. Read each added variable in [configuration.md](configuration.md), and set it in `.env` now when its default does not suit the installation.

### Pull the newer images

```sh
docker compose pull
```

The images are then on the host before anything stops, so the services stop below for the migrations and the start alone.

### Stop the writers and take the pre-upgrade backup

Coordinate the maintenance window with administrators: no other migration, restore, direct database write or deployment command may run during it. Use the newer directory throughout the commands below. It names the same project and volumes as the older one.

<!-- upgrade: stop -->

```sh
docker compose stop dashboard api ingest ai ai-out
```

The last two are the AI's. Where they do not exist, the command passes over them.

A migration that changes a table a running service holds a lock on waits for that lock, up to five minutes, and the service's own statements on that table wait behind it meanwhile; past five minutes the migration fails (*When a lock wait runs out*, below). Stopping these services removes their active database sessions. Other operator or maintenance sessions can still hold locks; stopping the writers does not grant exclusive database access. The proxy and the stores stay up.

While the three are stopped, users cannot use the dashboard and agents cannot reach ingest. A running agent does not stop: it retries its delivery and keeps its events in its ring, which drops the oldest when it fills and logs a warning with the dropped total.

Take the backup before any store replacement or migration, with the stores running and the writers stopped:

<!-- upgrade: backup -->

```sh
./backup.sh
```

Copy both encrypted files off-host and keep `.env` separately, as [backup-and-restore.md](backup-and-restore.md) says. Record their common timestamp and the older version. The script dumps the stores sequentially, not in a transaction spanning both; the outage removes application writes but does not make this an atomic cross-store snapshot. If the backup fails, investigate before migrating. Starting the old services is only a fallback while no newer store or migration has run.

### Run the migrations with the writers stopped

First, with the backup done, run the step that the newer release adds before the migrations: [The accounts of the schema `ai`](#the-accounts-of-the-schema-ai-before-the-migrations).

Then start or replace only the stores, and run each one-shot in the foreground. `set -e` stops this block if a command fails. `--no-deps` prevents starting a writer as a dependency; `--force-recreate` runs the newer migration container even when an older one exited successfully.

<!-- upgrade: migrate -->

```sh
set -e
docker compose up -d --wait postgres clickhouse redis
docker compose up --no-deps --force-recreate --exit-code-from ingest-migrate ingest-migrate
docker compose up --no-deps --force-recreate --exit-code-from api-migrate api-migrate
```

Proceed only when both one-shots of this block exited 0. The first applies ingest's Postgres migrations, then its ClickHouse tables and retention; the second applies the api's Postgres migrations. A normal whole-stack `up` can start ingest as soon as `ingest-migrate` succeeds, while `api-migrate` is still running. This upgrade procedure deliberately runs both before restarting either writer (debt #127).

Then the AI's one-shot, with a key in `.env` or none:

<!-- upgrade: ai-migrate -->

```sh
docker compose up --no-deps --force-recreate --exit-code-from ai-migrate ai-migrate
```

A failure of this one holds nothing: read its line, go on with the upgrade, and correct it afterwards. The product runs without the AI. `cg-ai migrate: fatal: PostgreSQL refused the account of AI_PG_URL` says that the step before the migrations was left out. Run after the migrations it is too late for ingest's grant, and the AI's reader then ends with a line that names the right it lacks ([The accounts of the schema `ai`](#the-accounts-of-the-schema-ai-before-the-migrations)).

Then, with the writers still stopped, run each step [Steps a release adds](#steps-a-release-adds) gives for the newer release.

### Start and check the newer release

<!-- upgrade: start -->

```sh
set -e
docker compose up -d --wait --no-deps ingest api
docker compose up -d --wait --no-deps dashboard proxy
docker compose ps -a
```

Last, the AI's two containers, which this command starts when `.env` holds the vendor's key, and which do nothing otherwise:

<!-- upgrade: ai-start -->

```sh
docker compose config --services | grep -x -e ai -e ai-out | xargs -r docker compose up -d --no-deps
```

In a version whose AI has not passed its evaluation, `ai-out` ends with a line that says so ([ai-triage.md](ai-triage.md#a-version-whose-ai-has-not-passed-its-evaluation)). That is no failure of the upgrade.

`--no-deps` here avoids rerunning the completed migrations. Wait for healthy ingest and api before the dashboard and proxy. Confirm a dashboard sign-in, an existing agent's new heartbeat and the expected records; inspect the service logs on a failure. Record the deployed release and the results in the maintenance record.

From now on, run every `docker compose` command, `backup.sh` and `restore.sh` in the newer directory. A `docker compose up` in the older directory would replace the containers with the older release's.

The upgrade keeps the database, which holds the CA and the forensic key, so the `sha256:` line each of these commands prints is the one it printed before the upgrade:

```sh
docker compose exec -T ingest node dist/cli/export-ca.js
docker compose exec -T api node dist/cli/forensic-key.js
```

The database holds the command key too, unless the older release had none: the api then generates it at its first start after the upgrade. Print it and record it as [install.md](install.md#record-the-command-key) says.

The older directory is no longer used. It still holds a copy of `.env` and, in `provided` mode, the TLS key: remove it, or keep it as you keep `.env`.

### When a lock wait runs out

The one-shots' command, `node dist/db/migrate.js`, waits at most five minutes for each lock it needs: its own migration lock, and every lock its migrations wait for (SPEC-023 §Data contracts §4, as its second Amendment 2026-10-26 amends it). When a wait runs out, it prints one of these two lines and exits 1; `api-migrate` prints them with `cg-api` in place of `cg-ingest`:

```text
cg-ingest migrate: fatal: the migration lock is held by another session: waited 300 s
cg-ingest migrate: fatal: a lock a migration waits for is held by another session: waited 300 s
```

The first line names the one-shot's own lock, which another session holds: another run of the same command, for instance one started with `docker compose run`, or any session of an owner role or of the superuser that took it. The second names a lock one of its migrations waits for, such as a lock that an ingest or an api left running holds on a table the migration changes.

A run that fails on a Postgres lock timeout has committed none of that run's Postgres migrations and, for ingest, changed nothing in ClickHouse. This does not undo a preceding successful one-shot. A later ClickHouse failure leaves ingest's Postgres migrations committed. Keep the writers stopped and read the output:

```sh
docker compose logs ingest-migrate api-migrate ai-migrate
docker compose stop dashboard api ingest ai ai-out
```

Find and resolve the competing session with its owner, then repeat the migration block above. Do not kill an unidentified database session or raise the timeout to hide contention. Owner roles can still take either service's advisory key; the two distinct keys are not an isolation boundary. Schedule one upgrade at a time and restrict owner credentials to maintenance. The bound is per lock wait, not a five-minute limit for the whole upgrade.

### If the upgrade cannot be completed

Keep the failed installation and its logs for diagnosis. There is no automated down-migration or in-place rollback command. After migrations or a store replacement, do not run the older bundle against those volumes. Recover the pre-upgrade backup into empty stores using the older release and its saved `.env`, following [backup-and-restore.md](backup-and-restore.md); preserve the failed volumes and isolate the recovery until it is checked. Restore the saved operator-provided certificates too, when used. Confirm the CA and forensic fingerprints, the records and an agent heartbeat before switching users and agents to the recovered installation. Writes accepted after the backup are outside that recovery point.

### A change of retention

The `ingest-migrate` one-shot sets the retention at each run ([configuration.md](configuration.md#retention)). It alters a table's time-to-live, and materialises it, only when the table's time-to-live differs from the one this release's rules give it with the values of `.env`: rows already stored are then measured against the new period. That happens when a `CG_RETENTION_*` value changes, and under a release whose rules for a table differ in form from the installed release's, even with the same values. ClickHouse deletes the rows past their period at its merges, so a row may outlive its period by the time a merge takes. Materialising rewrites the parts of `cges_events`, which on a large table takes time and I/O. A process's command line and user have a period of their own, 365 days from arrival, which no variable sets. The one-shot gives it to their two columns once and rewrites no part for it.

`setup.sh` keeps the values `.env` sets, so under the same rules an upgrade changes no period unless you change a `CG_RETENTION_*` value. A value changed in the newer directory's `.env` is applied by the migration block above. A value outside 7 to 3650 days stops `ingest-migrate` before it sets a time-to-live, with `cg-ingest migrate: fatal: invalid configuration: <variable>: <reason>`, which names the `INGEST_RETENTION_*` variable the compose sets from it.

### Steps a release adds

The stores' initialisation, `postgres/` and `clickhouse/initdb/` in the bundle, runs once, on an empty data directory. It sets up the roles and the users, the schemas and the extensions, the rights, those on the advisory-lock functions among them, and Postgres's logging settings, which it writes into the data directory. A change a newer bundle makes to any file there does not reach an installed stack, so each such change is a step of the upgrade to the release that brings it, listed in this section.

Two kinds of change need no step: the rights on each Postgres table, which the services' migrations grant and the one-shots run at every `docker compose up`, and the key-value store's ACL file, which its container writes from `.env` at each start. ClickHouse's rights are granted in its initialisation alone, which names their tables, so a ClickHouse right a release adds is a step.

[The first step](#the-accounts-of-the-schema-ai-before-the-migrations) runs after the backup and before the migrations. Run each other step below after [the migrations](#run-the-migrations-with-the-writers-stopped), with the stores up and the writers still stopped, and before [the start](#start-and-check-the-newer-release). A step changes nothing when it runs again, or on an installation that already has what it sets.

#### The accounts of the schema `ai`, before the migrations

A bundle whose `postgres/20-schemas.sql` creates the schema `ai` makes, in each store, the accounts of SPEC-039 §Data contracts §3. In Postgres: the roles `cg_ai_owner` and `cg_ai`, the schema, which the first owns, and the rights the other services' pairs of roles have. In ClickHouse: the user `cg_ai`, and the view it reads, `cyberguard_ai.cges_events`, with the view's own user `cg_ai_view`, its row policy and the two users' settings profiles. An installation from before has none of them.

This step runs before the migrations, and the others here after them. One of ingest's migrations gives `cg_ai` two rights in the schema `ingest`, and where the role does not exist it skips them for good: no later run gives them.

`setup.sh` has added the three passwords to `.env` ([above](#run-setupsh-in-the-newer-directory)). The first command starts the stores of the newer bundle, which hands them to their containers. Postgres's own client then runs the statements as the superuser, and reads the two passwords from its container's environment, so that they are on no command line:

<!-- upgrade: ai-postgres -->

```sh
set -e
docker compose up -d --wait postgres clickhouse
docker compose exec -T postgres psql -v ON_ERROR_STOP=1 -q -U postgres -d cyberguard <<'SQL'
\getenv ai_owner CG_PG_AI_OWNER_PASSWORD
\getenv ai_runtime CG_PG_AI_PASSWORD
SELECT format('CREATE ROLE cg_ai_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD %L', :'ai_owner')
  WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cg_ai_owner') \gexec
SELECT format('CREATE ROLE cg_ai LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD %L', :'ai_runtime')
  WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cg_ai') \gexec
SET client_min_messages = warning;
CREATE SCHEMA IF NOT EXISTS ai AUTHORIZATION cg_ai_owner;
GRANT USAGE ON SCHEMA ai TO cg_ai;
GRANT CONNECT ON DATABASE cyberguard TO cg_ai_owner, cg_ai;
GRANT EXECUTE ON FUNCTION
  pg_advisory_lock(bigint), pg_advisory_lock(integer, integer),
  pg_advisory_lock_shared(bigint), pg_advisory_lock_shared(integer, integer),
  pg_advisory_xact_lock(bigint), pg_advisory_xact_lock(integer, integer),
  pg_advisory_xact_lock_shared(bigint), pg_advisory_xact_lock_shared(integer, integer),
  pg_try_advisory_lock(bigint), pg_try_advisory_lock(integer, integer),
  pg_try_advisory_lock_shared(bigint), pg_try_advisory_lock_shared(integer, integer),
  pg_try_advisory_xact_lock(bigint), pg_try_advisory_xact_lock(integer, integer),
  pg_try_advisory_xact_lock_shared(bigint), pg_try_advisory_xact_lock_shared(integer, integer)
TO cg_ai_owner;
SQL
```

Then ClickHouse's, as the administrator, whose name and password its client reads from the container's environment. The container's shell writes the new user's password there as its SHA-256:

<!-- upgrade: ai-clickhouse -->

```sh
docker compose exec -T clickhouse sh -eu <<'STEP'
ai_hash=$(printf '%s' "${CG_CH_AI_PASSWORD:?}" | sha256sum | cut -d ' ' -f 1)
clickhouse-client --multiquery <<SQL
CREATE DATABASE IF NOT EXISTS cyberguard_ai;
CREATE USER IF NOT EXISTS cg_ai_view IDENTIFIED WITH sha256_hash BY '0000000000000000000000000000000000000000000000000000000000000000' HOST NONE;
CREATE SETTINGS PROFILE IF NOT EXISTS cg_ai_view_limits SETTINGS additional_table_filters CONST, parallel_replicas_custom_key CONST TO cg_ai_view;
CREATE ROW POLICY IF NOT EXISTS cg_ai_event_classes ON cyberguard.cges_events FOR SELECT USING class_uid IN (1007, 4001, 3002) TO cg_ai_view;
GRANT SELECT(
  org_id, agent_id, event_id, class_uid, activity_id, time, arrived_at,
  process_pid, process_uid, process_name, image_file_name, process_parent_pid,
  process_command_line, process_user_uid, process_cmd_line_redacted,
  process_cmd_line_possibly_truncated, process_kernel_record_unavailable,
  src_ip, src_port, dst_ip, dst_port, net_protocol, net_direction,
  user_uid, user_name, user_domain, logon_type_id, status_id, status_code, status_detail,
  auth_protocol, src_hostname, platform
) ON cyberguard.cges_events TO cg_ai_view;
CREATE VIEW IF NOT EXISTS cyberguard_ai.cges_events (
  org_id String, agent_id UUID, event_id UUID, class_uid UInt32, activity_id UInt8,
  time DateTime64(9, 'UTC'), arrived_at DateTime64(3, 'UTC'),
  process_pid UInt32, process_uid String, process_name String, image_file_name String,
  process_parent_pid Nullable(UInt32), process_command_line String, process_user_uid String,
  process_cmd_line_redacted Bool, process_cmd_line_possibly_truncated Bool,
  process_kernel_record_unavailable Bool,
  src_ip String, src_port UInt16, dst_ip String, dst_port UInt16,
  net_protocol String, net_direction String,
  user_uid String, user_name String, user_domain String, logon_type_id UInt8,
  status_id UInt8, status_code String, status_detail String,
  auth_protocol String, src_hostname String, platform String
) DEFINER = cg_ai_view SQL SECURITY DEFINER AS SELECT
  org_id, agent_id, event_id, class_uid, activity_id, time, arrived_at,
  process_pid, process_uid, process_name, image_file_name, process_parent_pid,
  process_command_line, process_user_uid, process_cmd_line_redacted,
  process_cmd_line_possibly_truncated, process_kernel_record_unavailable,
  src_ip, src_port, dst_ip, dst_port, net_protocol, net_direction,
  user_uid, user_name, user_domain, logon_type_id, status_id, status_code, status_detail,
  auth_protocol, src_hostname, platform
FROM cyberguard.cges_events;
CREATE USER IF NOT EXISTS cg_ai IDENTIFIED WITH sha256_hash BY '$ai_hash' DEFAULT DATABASE cyberguard_ai SETTINGS readonly = 2;
CREATE SETTINGS PROFILE IF NOT EXISTS cg_ai_limits SETTINGS max_execution_time = 60 MAX 60 TO cg_ai;
GRANT SELECT ON cyberguard_ai.cges_events TO cg_ai;
SQL
STEP
```

Besides the lines of `docker compose` about the containers, neither prints anything. Then check what the two stores hold:

<!-- upgrade: ai-check -->

```sh
docker compose exec -T postgres psql -At -U postgres -d cyberguard <<'SQL'
SELECT rolname, rolcanlogin, rolsuper OR rolcreatedb OR rolcreaterole,
       has_database_privilege(oid, 'cyberguard', 'CONNECT'),
       has_schema_privilege(oid, 'ai', 'USAGE'), has_schema_privilege(oid, 'ai', 'CREATE'),
       has_function_privilege(oid, 'pg_try_advisory_lock(bigint)', 'EXECUTE')
  FROM pg_roles WHERE rolname IN ('cg_ai', 'cg_ai_owner') ORDER BY rolname;
SQL
docker compose exec -T clickhouse clickhouse-client --multiquery <<'SQL'
SHOW CREATE USER cg_ai, cg_ai_view;
SHOW GRANTS FOR cg_ai;
SHOW GRANTS FOR cg_ai_view;
SHOW CREATE SETTINGS PROFILE cg_ai_limits;
SHOW CREATE SETTINGS PROFILE cg_ai_view_limits;
SHOW CREATE ROW POLICY cg_ai_event_classes ON cyberguard.cges_events;
EXISTS VIEW cyberguard_ai.cges_events;
SQL
```

It prints the two roles, each with whether it signs in, whether it has a power of the superuser's, whether it connects to the database, uses the schema, creates in it and takes an advisory lock; then ClickHouse's two users, their rights with the columns in alphabetical order, their profiles, the row policy, and `1` for the view:

```text
cg_ai|t|f|t|t|f|f
cg_ai_owner|t|f|t|t|t|t
CREATE USER cg_ai IDENTIFIED WITH sha256_password DEFAULT DATABASE cyberguard_ai SETTINGS readonly = 2
CREATE USER cg_ai_view IDENTIFIED WITH sha256_password HOST NONE
GRANT SELECT ON cyberguard_ai.cges_events TO cg_ai
GRANT SELECT(activity_id, agent_id, arrived_at, auth_protocol, class_uid, dst_ip, dst_port, event_id, image_file_name, logon_type_id, net_direction, net_protocol, org_id, platform, process_cmd_line_possibly_truncated, process_cmd_line_redacted, process_command_line, process_kernel_record_unavailable, process_name, process_parent_pid, process_pid, process_uid, process_user_uid, src_hostname, src_ip, src_port, status_code, status_detail, status_id, time, user_domain, user_name, user_uid) ON cyberguard.cges_events TO cg_ai_view
CREATE SETTINGS PROFILE `cg_ai_limits` SETTINGS max_execution_time = 60. MAX 60. TO cg_ai
CREATE SETTINGS PROFILE `cg_ai_view_limits` SETTINGS additional_table_filters CONST, parallel_replicas_custom_key CONST TO cg_ai_view
CREATE ROW POLICY cg_ai_event_classes ON cyberguard.cges_events FOR SELECT USING class_uid IN (1007, 4001, 3002) TO cg_ai_view
1
```

Stop if it prints anything else, and keep the writers stopped. If a block failed, remove the cause and run it again. When the migrations have already run without the role, this step still makes the rest, and `cg_ai` lacks its two rights in `ingest`. The superuser can give them by hand, `GRANT USAGE ON SCHEMA ingest TO cg_ai` and `GRANT SELECT (agent_id, hostname) ON ingest.agents TO cg_ai`; nothing else of the release needs them.

#### The api's ClickHouse user reads connections and logons

A bundle whose `clickhouse/initdb/10-users.sh` creates the row policy `cg_api_event_classes` lets the api's ClickHouse user, `cg_api`, read the rows of `cges_events` of classes 1007, 4001 and 3002, where an earlier bundle's row policy, `cg_api_process_activity`, admits class 1007 alone; and it gives `cg_api` the settings profile `cg_api_limits`, under which no query of `cg_api` runs longer than 300 seconds (SPEC-032 §Data contracts §7). On an upgrade to such a bundle, these statements replace the row policy and create the profile. The `clickhouse` container's own client runs them as the administrator, whose name and password it reads from the container's environment, as `backup.sh` does:

<!-- upgrade: clickhouse-api -->

```sh
docker compose exec -T clickhouse clickhouse-client --multiquery <<'SQL'
DROP ROW POLICY IF EXISTS cg_api_process_activity ON cyberguard.cges_events;
CREATE ROW POLICY IF NOT EXISTS cg_api_event_classes ON cyberguard.cges_events FOR SELECT USING class_uid IN (1007, 4001, 3002) TO cg_api;
CREATE SETTINGS PROFILE IF NOT EXISTS cg_api_limits SETTINGS max_execution_time = 300 MAX 300 TO cg_api;
SQL
```

It prints nothing. Then check what ClickHouse holds:

<!-- upgrade: clickhouse-api-check -->

```sh
docker compose exec -T clickhouse clickhouse-client --multiquery <<'SQL'
SHOW ROW POLICIES ON cyberguard.cges_events;
SHOW CREATE ROW POLICY cg_api_event_classes ON cyberguard.cges_events;
SHOW CREATE SETTINGS PROFILE cg_api_limits;
SQL
```

It prints the table's row policies, [the first step](#the-accounts-of-the-schema-ai-before-the-migrations)'s `cg_ai_event_classes`, `cg_api_event_classes`, and `cg_every_row`, which lets ingest and the administrator read every row, `cg_api_process_activity` no longer among them; then the policy and the profile as ClickHouse keeps them:

```text
cg_ai_event_classes
cg_api_event_classes
cg_every_row
CREATE ROW POLICY cg_api_event_classes ON cyberguard.cges_events FOR SELECT USING class_uid IN (1007, 4001, 3002) TO cg_api
CREATE SETTINGS PROFILE `cg_api_limits` SETTINGS max_execution_time = 300. MAX 300. TO cg_api
```

On an installation that already has [the step below](#the-apis-clickhouse-user-reads-no-command-line), the policy's line ends in `TO cg_api_view`, and on one that has [the second view's](#the-apis-clickhouse-user-reads-the-command-lines-in-a-second-view), `cg_api_line_events` is among the row policies. Stop if it prints anything else, and keep the writers stopped. Without this step the one below stops at the row policy it moves, and the api reads no event.

#### The api's ClickHouse user reads no command line

A bundle whose `clickhouse/initdb/10-users.sh` creates the view `cyberguard_api.cges_events` has the api read that view, and no longer the table (SPEC-021 §Data contracts §7). The view has the columns of `cges_events` the api's queries read. A process's command line and user, and the marks beside them, are not among them, while an earlier bundle grants `cg_api` the whole table, those columns with it once the migrations add them. A query through the view reads with the rights of a second user, `cg_api_view`, which nobody signs in as. On an upgrade to such a bundle, these statements take the table from `cg_api`, create the view, its user and that user's settings profile, move the row policy to that user, and give the view to `cg_api`. They need the row policy and the profile that [the step above](#the-apis-clickhouse-user-reads-connections-and-logons) creates:

<!-- upgrade: clickhouse-api-columns -->

```sh
docker compose exec -T clickhouse clickhouse-client --multiquery <<'SQL'
REVOKE SELECT ON cyberguard.cges_events FROM cg_api;
CREATE DATABASE IF NOT EXISTS cyberguard_api;
CREATE USER IF NOT EXISTS cg_api_view IDENTIFIED WITH sha256_hash BY '0000000000000000000000000000000000000000000000000000000000000000' HOST NONE;
CREATE SETTINGS PROFILE IF NOT EXISTS cg_api_view_limits SETTINGS additional_table_filters CONST, parallel_replicas_custom_key CONST TO cg_api_view;
ALTER ROW POLICY cg_api_event_classes ON cyberguard.cges_events TO cg_api_view;
GRANT SELECT(
  org_id, agent_id, event_id, class_uid, activity_id, time, arrived_at,
  process_pid, process_uid, process_name, image_file_name, process_parent_pid,
  process_exit_code, process_kernel_created_time,
  src_ip, src_port, dst_ip, dst_port, net_protocol, net_direction,
  user_uid, user_name, user_domain, logon_type_id, status_id, status_code, status_detail,
  auth_protocol, auth_protocol_id, src_hostname, elevated_token,
  logon_service, logon_outcome, logon_target_user
) ON cyberguard.cges_events TO cg_api_view;
CREATE VIEW IF NOT EXISTS cyberguard_api.cges_events (
  org_id String, agent_id UUID, event_id UUID, class_uid UInt32, activity_id UInt8,
  time DateTime64(9, 'UTC'), arrived_at DateTime64(3, 'UTC'),
  process_pid UInt32, process_uid String, process_name String, image_file_name String,
  process_parent_pid Nullable(UInt32), process_exit_code Nullable(Int32),
  process_kernel_created_time Nullable(DateTime64(9, 'UTC')),
  src_ip String, src_port UInt16, dst_ip String, dst_port UInt16,
  net_protocol String, net_direction String,
  user_uid String, user_name String, user_domain String, logon_type_id UInt8,
  status_id UInt8, status_code String, status_detail String,
  auth_protocol String, auth_protocol_id UInt8, src_hostname String, elevated_token Nullable(Bool),
  logon_service String, logon_outcome String, logon_target_user String
) DEFINER = cg_api_view SQL SECURITY DEFINER AS SELECT
  org_id, agent_id, event_id, class_uid, activity_id, time, arrived_at,
  process_pid, process_uid, process_name, image_file_name, process_parent_pid,
  process_exit_code, process_kernel_created_time,
  src_ip, src_port, dst_ip, dst_port, net_protocol, net_direction,
  user_uid, user_name, user_domain, logon_type_id, status_id, status_code, status_detail,
  auth_protocol, auth_protocol_id, src_hostname, elevated_token,
  logon_service, logon_outcome, logon_target_user
FROM cyberguard.cges_events;
ALTER USER cg_api DEFAULT DATABASE cyberguard_api;
ALTER SETTINGS PROFILE cg_api_limits SETTINGS max_execution_time = 300 MAX 300;
GRANT SELECT ON cyberguard_api.cges_events TO cg_api;
SQL
```

It prints nothing. Then check what ClickHouse holds:

<!-- upgrade: clickhouse-api-columns-check -->

```sh
docker compose exec -T clickhouse clickhouse-client --multiquery <<'SQL'
SHOW CREATE USER cg_api, cg_api_view;
SHOW GRANTS FOR cg_api;
SHOW GRANTS FOR cg_api_view;
SHOW CREATE SETTINGS PROFILE cg_api_limits;
SHOW CREATE SETTINGS PROFILE cg_api_view_limits;
SHOW CREATE ROW POLICY cg_api_event_classes ON cyberguard.cges_events;
EXISTS VIEW cyberguard_api.cges_events;
SQL
```

It prints the two users, their rights, with the columns in alphabetical order, their profiles, the row policy, and `1` for the view:

```text
CREATE USER cg_api IDENTIFIED WITH sha256_password DEFAULT DATABASE cyberguard_api SETTINGS readonly = 2
CREATE USER cg_api_view IDENTIFIED WITH sha256_password HOST NONE
GRANT SELECT ON cyberguard_api.cges_events TO cg_api
GRANT SELECT(activity_id, agent_id, arrived_at, auth_protocol, auth_protocol_id, class_uid, dst_ip, dst_port, elevated_token, event_id, image_file_name, logon_outcome, logon_service, logon_target_user, logon_type_id, net_direction, net_protocol, org_id, process_exit_code, process_kernel_created_time, process_name, process_parent_pid, process_pid, process_uid, src_hostname, src_ip, src_port, status_code, status_detail, status_id, time, user_domain, user_name, user_uid) ON cyberguard.cges_events TO cg_api_view
CREATE SETTINGS PROFILE `cg_api_limits` SETTINGS max_execution_time = 300. MAX 300. TO cg_api
CREATE SETTINGS PROFILE `cg_api_view_limits` SETTINGS additional_table_filters CONST, parallel_replicas_custom_key CONST TO cg_api_view
CREATE ROW POLICY cg_api_event_classes ON cyberguard.cges_events FOR SELECT USING class_uid IN (1007, 4001, 3002) TO cg_api_view
1
```

On an installation that already has [the step below](#the-apis-clickhouse-user-reads-the-command-lines-in-a-second-view), a second line follows `cg_api`'s right, `GRANT SELECT ON cyberguard_api.process_command_lines TO cg_api`. Stop if it prints anything else, and keep the writers stopped. If the first block failed, run it again: until it ends, `cg_api` may have nothing to read. Without this step the newer release's api starts, and answers `503` to each request that reads events, because its compose file names the view's database. From this bundle on, a release whose api reads a column more has a step here that adds it to the view and to its user's grant.

#### The api's ClickHouse user reads the command lines in a second view

A bundle whose `clickhouse/initdb/10-users.sh` creates the view `cyberguard_api.process_command_lines` has the api show a process's command line to an analyst or an admin who asks for it (SPEC-041 §Data contracts §1). The view has the start of each process: its org, agent, id and time, its command line and the three marks beside it, and not the user it ran as. A query through it reads with the rights of a user of its own, `cg_api_line_view`, which nobody signs in as, and the view of [the step above](#the-apis-clickhouse-user-reads-no-command-line) does not change. On an upgrade to such a bundle, these statements create the user, its settings profile, its row policy and the view, and give the view to `cg_api`. They need the database and the user that the step above leaves:

<!-- upgrade: clickhouse-api-lines -->

```sh
docker compose exec -T clickhouse clickhouse-client --multiquery <<'SQL'
CREATE USER IF NOT EXISTS cg_api_line_view IDENTIFIED WITH sha256_hash BY '0000000000000000000000000000000000000000000000000000000000000000' HOST NONE;
CREATE SETTINGS PROFILE IF NOT EXISTS cg_api_line_view_limits SETTINGS additional_table_filters CONST, parallel_replicas_custom_key CONST TO cg_api_line_view;
CREATE ROW POLICY IF NOT EXISTS cg_api_line_events ON cyberguard.cges_events FOR SELECT USING class_uid = 1007 TO cg_api_line_view;
GRANT SELECT(
  org_id, agent_id, event_id, class_uid, activity_id, time, process_command_line,
  process_cmd_line_redacted, process_cmd_line_possibly_truncated, process_kernel_record_unavailable
) ON cyberguard.cges_events TO cg_api_line_view;
CREATE VIEW IF NOT EXISTS cyberguard_api.process_command_lines (
  org_id String, agent_id UUID, event_id UUID, time DateTime64(9, 'UTC'),
  process_command_line String, process_cmd_line_redacted Bool,
  process_cmd_line_possibly_truncated Bool, process_kernel_record_unavailable Bool
) DEFINER = cg_api_line_view SQL SECURITY DEFINER AS SELECT
  org_id, agent_id, event_id, time, process_command_line, process_cmd_line_redacted,
  process_cmd_line_possibly_truncated, process_kernel_record_unavailable
FROM cyberguard.cges_events WHERE class_uid = 1007 AND activity_id = 1;
GRANT SELECT ON cyberguard_api.process_command_lines TO cg_api;
SQL
```

It prints nothing. Then check what ClickHouse holds:

<!-- upgrade: clickhouse-api-lines-check -->

```sh
docker compose exec -T clickhouse clickhouse-client --multiquery <<'SQL'
SHOW CREATE USER cg_api_line_view;
SHOW GRANTS FOR cg_api;
SHOW GRANTS FOR cg_api_line_view;
SHOW CREATE SETTINGS PROFILE cg_api_line_view_limits;
SHOW CREATE ROW POLICY cg_api_line_events ON cyberguard.cges_events;
EXISTS VIEW cyberguard_api.process_command_lines;
SQL
```

It prints the view's user, the rights of the api's user, which are the two views, and those of the view's, with the columns in alphabetical order, its profile, its row policy, and `1` for the view:

```text
CREATE USER cg_api_line_view IDENTIFIED WITH sha256_password HOST NONE
GRANT SELECT ON cyberguard_api.cges_events TO cg_api
GRANT SELECT ON cyberguard_api.process_command_lines TO cg_api
GRANT SELECT(activity_id, agent_id, class_uid, event_id, org_id, process_cmd_line_possibly_truncated, process_cmd_line_redacted, process_command_line, process_kernel_record_unavailable, time) ON cyberguard.cges_events TO cg_api_line_view
CREATE SETTINGS PROFILE `cg_api_line_view_limits` SETTINGS additional_table_filters CONST, parallel_replicas_custom_key CONST TO cg_api_line_view
CREATE ROW POLICY cg_api_line_events ON cyberguard.cges_events FOR SELECT USING class_uid = 1007 TO cg_api_line_view
1
```

Stop if it prints anything else, and keep the writers stopped. Without this step the newer release's api starts and answers `503` to each request for command lines, and nothing else changes. Before the upgrade, give the staff the notice of this release: it says that an analyst and an admin can read the command lines ([the template](../legal/employee-privacy-notice-template.md)).

#### The AI's reader reads the platform of an event

A bundle whose `clickhouse/initdb/10-users.sh` gives the view `cyberguard_ai.cges_events` the column `platform` has the AI's triage leave out the events of every computer but those of Windows, and say so (SPEC-042 §Data contracts §6). The column says what the event's agent enrolled as, `windows`, `linux` or `other`, and the migrations add it to the table; a view keeps the columns it was made with. On an upgrade to such a bundle, these statements grant the column to the view's user, `cg_ai_view`, and make the view again with it. They need the accounts that [the first step](#the-accounts-of-the-schema-ai-before-the-migrations) makes. Run them with the triage on or off:

<!-- upgrade: clickhouse-ai-platform -->

```sh
docker compose exec -T clickhouse clickhouse-client --multiquery <<'SQL'
GRANT SELECT(platform) ON cyberguard.cges_events TO cg_ai_view;
CREATE OR REPLACE VIEW cyberguard_ai.cges_events (
  org_id String, agent_id UUID, event_id UUID, class_uid UInt32, activity_id UInt8,
  time DateTime64(9, 'UTC'), arrived_at DateTime64(3, 'UTC'),
  process_pid UInt32, process_uid String, process_name String, image_file_name String,
  process_parent_pid Nullable(UInt32), process_command_line String, process_user_uid String,
  process_cmd_line_redacted Bool, process_cmd_line_possibly_truncated Bool,
  process_kernel_record_unavailable Bool,
  src_ip String, src_port UInt16, dst_ip String, dst_port UInt16,
  net_protocol String, net_direction String,
  user_uid String, user_name String, user_domain String, logon_type_id UInt8,
  status_id UInt8, status_code String, status_detail String,
  auth_protocol String, src_hostname String, platform String
) DEFINER = cg_ai_view SQL SECURITY DEFINER AS SELECT
  org_id, agent_id, event_id, class_uid, activity_id, time, arrived_at,
  process_pid, process_uid, process_name, image_file_name, process_parent_pid,
  process_command_line, process_user_uid, process_cmd_line_redacted,
  process_cmd_line_possibly_truncated, process_kernel_record_unavailable,
  src_ip, src_port, dst_ip, dst_port, net_protocol, net_direction,
  user_uid, user_name, user_domain, logon_type_id, status_id, status_code, status_detail,
  auth_protocol, src_hostname, platform
FROM cyberguard.cges_events;
SQL
```

It prints nothing. Then check what ClickHouse holds:

<!-- upgrade: clickhouse-ai-platform-check -->

```sh
docker compose exec -T clickhouse clickhouse-client --multiquery <<'SQL'
SHOW GRANTS FOR cg_ai;
SHOW GRANTS FOR cg_ai_view;
SELECT extract(create_table_query, 'DEFINER = \w+ SQL SECURITY \w+') FROM system.tables WHERE database = 'cyberguard_ai' AND name = 'cges_events';
SELECT count() FROM system.columns WHERE database = 'cyberguard_ai' AND table = 'cges_events' AND name = 'platform';
SQL
```

It prints the right of the reader's user, which is the view, and those of the view's, with the columns in alphabetical order; whose rights the view reads with; and `1` for the column:

```text
GRANT SELECT ON cyberguard_ai.cges_events TO cg_ai
GRANT SELECT(activity_id, agent_id, arrived_at, auth_protocol, class_uid, dst_ip, dst_port, event_id, image_file_name, logon_type_id, net_direction, net_protocol, org_id, platform, process_cmd_line_possibly_truncated, process_cmd_line_redacted, process_command_line, process_kernel_record_unavailable, process_name, process_parent_pid, process_pid, process_uid, process_user_uid, src_hostname, src_ip, src_port, status_code, status_detail, status_id, time, user_domain, user_name, user_uid) ON cyberguard.cges_events TO cg_ai_view
DEFINER = cg_ai_view SQL SECURITY DEFINER
1
```

Stop if it prints anything else, and keep the writers stopped. The check of the first step does not tell whether this one was run: on an installation that has the accounts already, that step grants the column and leaves the view as it was. Without this step the AI's reader, where the AI is on, ends with `cg-ai: fatal: the view cges_events of AI_CH_DB lacks the column platform (47): the upgrade's step that adds it was not run`; no event gets a mark, and nothing else changes. Run late, with the stack up, the step is enough: Docker starts the reader again by itself, and it goes on from where it was.

#### The api's ClickHouse user reads what a Linux logon adds

A bundle whose `clickhouse/initdb/10-users.sh` gives the view `cyberguard_api.cges_events` the columns `logon_service`, `logon_outcome` and `logon_target_user` has the explorer, and an incident's timeline, say whether a logon of a Linux server was by SSH or a use of sudo, how it ended and, to an analyst or an admin, the account that sudo turned into (SPEC-042 §Data contracts §7). The migrations add the columns to the table; a view keeps the columns it was made with. On an upgrade to such a bundle, these statements grant the three to the view's user, `cg_api_view`, and make the view again with them. They need the view and the user that [its own step](#the-apis-clickhouse-user-reads-no-command-line) makes. Run them whether or not a Linux server has an agent:

<!-- upgrade: clickhouse-api-linux-logons -->

```sh
docker compose exec -T clickhouse clickhouse-client --multiquery <<'SQL'
GRANT SELECT(logon_service, logon_outcome, logon_target_user) ON cyberguard.cges_events TO cg_api_view;
CREATE OR REPLACE VIEW cyberguard_api.cges_events (
  org_id String, agent_id UUID, event_id UUID, class_uid UInt32, activity_id UInt8,
  time DateTime64(9, 'UTC'), arrived_at DateTime64(3, 'UTC'),
  process_pid UInt32, process_uid String, process_name String, image_file_name String,
  process_parent_pid Nullable(UInt32), process_exit_code Nullable(Int32),
  process_kernel_created_time Nullable(DateTime64(9, 'UTC')),
  src_ip String, src_port UInt16, dst_ip String, dst_port UInt16,
  net_protocol String, net_direction String,
  user_uid String, user_name String, user_domain String, logon_type_id UInt8,
  status_id UInt8, status_code String, status_detail String,
  auth_protocol String, auth_protocol_id UInt8, src_hostname String, elevated_token Nullable(Bool),
  logon_service String, logon_outcome String, logon_target_user String
) DEFINER = cg_api_view SQL SECURITY DEFINER AS SELECT
  org_id, agent_id, event_id, class_uid, activity_id, time, arrived_at,
  process_pid, process_uid, process_name, image_file_name, process_parent_pid,
  process_exit_code, process_kernel_created_time,
  src_ip, src_port, dst_ip, dst_port, net_protocol, net_direction,
  user_uid, user_name, user_domain, logon_type_id, status_id, status_code, status_detail,
  auth_protocol, auth_protocol_id, src_hostname, elevated_token,
  logon_service, logon_outcome, logon_target_user
FROM cyberguard.cges_events;
SQL
```

It prints nothing. Then check what ClickHouse holds:

<!-- upgrade: clickhouse-api-linux-logons-check -->

```sh
docker compose exec -T clickhouse clickhouse-client --multiquery <<'SQL'
SHOW GRANTS FOR cg_api;
SHOW GRANTS FOR cg_api_view;
SELECT extract(create_table_query, 'DEFINER = \w+ SQL SECURITY \w+') FROM system.tables WHERE database = 'cyberguard_api' AND name = 'cges_events';
SELECT count() FROM system.columns WHERE database = 'cyberguard_api' AND table = 'cges_events' AND name IN ('logon_service', 'logon_outcome', 'logon_target_user');
SQL
```

It prints the rights of the api's user, which are its two views, and those of the view's, with the columns in alphabetical order; whose rights the view reads with; and `3` for the columns:

```text
GRANT SELECT ON cyberguard_api.cges_events TO cg_api
GRANT SELECT ON cyberguard_api.process_command_lines TO cg_api
GRANT SELECT(activity_id, agent_id, arrived_at, auth_protocol, auth_protocol_id, class_uid, dst_ip, dst_port, elevated_token, event_id, image_file_name, logon_outcome, logon_service, logon_target_user, logon_type_id, net_direction, net_protocol, org_id, process_exit_code, process_kernel_created_time, process_name, process_parent_pid, process_pid, process_uid, src_hostname, src_ip, src_port, status_code, status_detail, status_id, time, user_domain, user_name, user_uid) ON cyberguard.cges_events TO cg_api_view
DEFINER = cg_api_view SQL SECURITY DEFINER
3
```

Stop if it prints anything else, and keep the writers stopped. The check of the view's own step does not tell whether this one was run: on an installation that has the view already, that step grants the columns and leaves the view as it was. Without this step the newer release's api starts, and answers `503` to every search of the explorer and to an incident's timeline; the alerts, the incidents and the rest answer as before. Run late, with the stack up, the step is enough: nothing needs a restart.

## Upgrading the agent on an endpoint

This section is a Windows endpoint's; for a Linux server, [linux-agent.md](linux-agent.md#upgrade-the-agent). The agent that the agent's setup installed ([install.md](install.md#on-the-endpoint-install-and-run-the-agent)) is upgraded by the setup of a newer release, run on the endpoint without a bootstrap file. On an endpoint whose agent is enrolled, the agent keeps its configuration, its trust anchor and its identity, and reports again as the same agent, with no token and no new enrollment (SPEC-024 §Operational §4, install_ac_011). On one whose agent never enrolled, the upgrade starts the service on the configuration already there, with its token, which may have expired meanwhile (42; not read for an upgrade). CI's tests have run the upgrade between two versions built from one source tree; an upgrade between two releases has not been run, and, like the installation's, these endpoint steps have not yet been run on an endpoint (SPEC-024 install_ac_016). Read the newer release's notes before scheduling it, and upgrade the server first ([Upgrading to a newer release](#upgrading-to-a-newer-release)), then the agents: a newer server takes what an older agent sends, while an older server can refuse a newer agent's process events with `400`, and the agent drops a batch refused `max_retries` times (SPEC-021 §Operational §7).

### The newer setup

Download the newer release's `cyberguard-agent-<version>-x64-setup.exe`, `cg-agent-<version>-x86_64-pc-windows-msvc.exe` and `SHA256SUMS`, and check them as [install.md](install.md#verify-the-files) does, with `sha256sum` and `gh attestation verify`: the executable's attestation ties its line in `SHA256SUMS`, which the check after the upgrade reads, to the release's build. Below, `<version>` is the newer release's version.

On the endpoint, open Windows PowerShell with *Run as administrator* and confirm with `net session` that it is elevated, as [install.md](install.md#on-the-endpoint-install-and-run-the-agent) does; a setup started without elevation copies its engine where the starting user's other processes can reach it. `$dir` is the inputs' directory the installation created ([A directory for the setup and its inputs](install.md#a-directory-for-the-setup-and-its-inputs)), `C:\CyberGuardSetup` or the path the installation chose instead. Before a setup runs elevated from it, check that the directory is still the one the installation created; this prints its attributes, its owner and its DACL:

<!-- upgrade: endpoint-directory -->

```powershell
$dir = 'C:\CyberGuardSetup'
$item = Get-Item -Force $dir
'{0} {1}' -f $item.Attributes, $item.GetAccessControl().GetSecurityDescriptorSddlForm('Owner, Access')
```

It prints `Directory O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`. Stop if it prints anything else: a directory that is a reparse point, or has another owner or DACL, is one an account other than SYSTEM and Administrators may have changed, and a setup run elevated from it may not be the one checked. Use a new directory instead, created as [A directory for the setup and its inputs](install.md#a-directory-for-the-setup-and-its-inputs) does, with `$dir` set to it in every step below. When the directory is gone, create it as [A directory for the setup and its inputs](install.md#a-directory-for-the-setup-and-its-inputs) does, and copy the installed version's setup into it too, checked against its SHA-256 in the installation's change record.

Then copy the newer setup into the directory, beside the installed version's setup, where `<setup>` is its path on the endpoint, and check it against its line in `SHA256SUMS`:

<!-- upgrade: endpoint-copy -->

```powershell
Copy-Item '<setup>' "$dir\cyberguard-agent-<version>-x64-setup.exe"
(Get-FileHash -Algorithm SHA256 "$dir\cyberguard-agent-<version>-x64-setup.exe").Hash -eq '<its SHA-256 in SHA256SUMS>'
```

It prints `True`. Stop if it prints `False`. The upgrade needs neither the trust anchor nor a bootstrap file: if `bootstrap.toml` is still there, delete it as [install.md](install.md#install-with-a-bootstrap-file) does. Keep the installed version's setup in the directory until the upgrade has ended with 0 or 3010.

### Run the newer setup

<!-- upgrade: endpoint-setup -->

```powershell
$log = "$dir\upgrade-$(Get-Date -Format yyyyMMdd-HHmmss).log"
$run = Start-Process -FilePath "$dir\cyberguard-agent-<version>-x64-setup.exe" -ArgumentList '-quiet', '-norestart', '-log', $log -Wait -PassThru
$run.ExitCode
```

It is the installation's command without `CG_BOOTSTRAP` ([install.md](install.md#install-with-a-bootstrap-file)): `-quiet` shows no window, `-norestart` keeps the setup from restarting the computer, and `-log` writes Burn's log to `$log`, outside `C:\ProgramData\CyberGuard`. On an endpoint whose agent is enrolled, the setup takes no input but the server's command key (below): a bootstrap file is refused (30), and the setup run without `-quiet` shows its window but no dialog. A deployment tool that runs as SYSTEM runs the same command.

The setup runs these steps, as Burn's log names them:

1. Before any step, Burn checks each package the setup carries against its digest, and refuses a setup older than the setup installed (1638).
2. `Preflight` reads the endpoint's state, and refuses a command key that is not one (24) and an installed agent newer than this setup (29), all before it stops anything. It removes what an earlier attempt staged and its record, `agent.toml.setup` with any token in it among them, writes its own record, `setup-attempt.json`, then stops the service and waits up to 75 seconds for its stop (31). The stop ends the agent's capture ([The window without events](#the-window-without-events)).
3. `Agent`, the MSI, removes the older version and installs this one in one transaction: when it fails, Windows Installer rolls both back. Its Restart Manager closes a program that holds the agent's executable open (read for a test's own process; the SPEC names an agent run by hand from the executable among them, which has not been read). An executable that a program it cannot close holds is replaced at the next restart, which Windows Installer asks for: the setup then ends with 3017.
4. `Purge` changes nothing: an upgrade never purges, with `CG_PURGE=yes` too ([install.md](install.md#the-purge)), and never ends an isolation.
5. `Configure` sets the service's failure actions, starts the service, with the command key when one was given and otherwise with no argument, deletes the record once the service control manager has accepted the start, and waits up to 60 seconds for the agent's identity line and its first acknowledged heartbeat, as on an installation.

On an enrolled endpoint the upgrade neither writes nor removes `agent.toml`, `server-ca.pem` or `identity\` in `C:\ProgramData\CyberGuard\agent` (`agent.toml` and `server-ca.pem` read; `identity\` from the setup's code), and the agent goes on writing its log in `logs\`. The service, which the MSI removes and installs again, comes back as the setup installs it, its start type automatic and its failure actions and security the setup's, and `Configure` starts it, one an administrator had stopped or set to start by hand included (read for a repair, which set back a start type changed to manual).

An isolated endpoint stays isolated through an upgrade, a failed one too, and reports so under the newer version. It reaches the CyberGuard server alone, so no share or download brings it the newer setup: carry the file to it, or release it first ([install.md](install.md#release-an-isolated-endpoint-on-the-host)).

### The server's command key with the upgrade

An agent obeys the dashboard's orders only with the server's command key ([install.md](install.md#the-servers-command-key)), and an agent installed by a release from before the orders has none. Upgraded without the key it reports as before, and refuses every order. To give it the key with its upgrade:

1. Upgrade the server first ([Upgrading to a newer release](#upgrading-to-a-newer-release)), and record the command key it has from then on ([install.md](install.md#record-the-command-key)).
2. Then, on each endpoint, prepare the newer setup as above, and run it with this command in place of the one above, with `<command key>` replaced by the key from the installation's change record:

<!-- upgrade: endpoint-setup-key -->

```powershell
$log = "$dir\upgrade-$(Get-Date -Format yyyyMMdd-HHmmss).log"
$run = Start-Process -FilePath "$dir\cyberguard-agent-<version>-x64-setup.exe" -ArgumentList '-quiet', '-norestart', '-log', $log, 'CG_COMMAND_KEY=<command key>' -Wait -PassThru
$run.ExitCode
```

Read the result as the next section gives it, then check that the endpoint has the key, as [install.md](install.md#check-that-the-agent-reports) does: the agent's log has the line `the command key changed`, whose `to` is the `sha256:` line recorded with the key, and the dashboard's agents page says that the host takes orders.

The agent keeps the key: leave the variable out of every later upgrade. When an upgrade that gave the key failed, give the key again with the next run: the key the agent already has changes nothing. An endpoint already upgraded gets the key by [a repair](#a-repair).

### The upgrade's result

The setup's exit code is the result. [The setup's result](install.md#the-setups-result) gives each code's hexadecimal value, as Burn's log writes it, and its cause. On an upgrade, a failure is followed by the installed setup's own run, which applies the older version's setup to the endpoint the failure left, without its MSI when Windows Installer still holds the older version or the newer one has superseded it: it may stop and start the agent, set its failure actions and start a service an administrator had left stopped. `setup.exe` exits with the newer setup's code whatever that run does, unless Windows Installer asked for a restart (3017).

| Code | The endpoint after it | Retry |
|---|---|---|
| 0 | The newer version installed and reporting, as the same agent. One setup is registered among the installed programs, the newer one (read). | None. Check the agent (below). |
| 3010 | As 0, and Windows Installer asked for a restart, which `-norestart` held (not read on an upgrade). | Restart the computer when convenient. |
| 3017 | As the step's code in Burn's log gives it, after a restart; the installed setup's run after it has not been read. | That code's, after a restart. |
| 1638 | Unchanged: no step ran, and the agent was not stopped (read). | None: there is no downgrade ([No downgrade](#no-downgrade)). |
| 29 | Refused before the stop; the installed setup's run follows, and its outcome has not been read. This setup's own 29, an agent installed newer than the setup installed, has not been read either. | Find the release of the executable in place by its SHA-256 (below), and run that release's setup or a newer one. |
| 30 | The older version still installed, and its agent running after the installed setup's run (read). | The command above, without `CG_BOOTSTRAP`. |
| 1603 | The MSI's changes rolled back; after the installed setup's run, the older version installed and its agent running (read). After another Windows Installer code, the installed setup's run follows the same way; its outcome has not been read. | Read the MSI's log, correct its cause, run the newer setup again. |
| -2146889721 | Unchanged: nothing ran (read on an installation, not on an upgrade). | Download and verify the newer setup again. |
| 20 to 27, 31 | Refused by the newer setup's checks. The installed setup's run follows; its outcome has not been read. After 31, the service may be left stopped. | Correct the cause [The setup's result](install.md#the-setups-result) gives for that code, then run the newer setup again, without a bootstrap file on an enrolled endpoint. |
| 28 | Refused by the newer setup's checks: a layout the product neither adopts nor migrates, or a migration variable. The installed setup's run follows; its outcome has not been read. | No migration: as [The setup's result](install.md#the-setups-result) gives for 28, with nothing removed by hand ([install.md](install.md#repair-with-the-custody-verb-and-no-removal-by-hand)); with a migration variable set, run the newer setup without it. |
| 40 to 43 | The newer version may be installed (40 after the MSI, 41 to 43 always). The installed setup's run follows; its outcome has not been read. | Correct the cause [The setup's result](install.md#the-setups-result) gives for that code, check the agent (below), then run the newer setup again, without a bootstrap file on an enrolled endpoint: the SPEC's retry, whose run has not been read. |
| 44 | The newer version installed and its agent running, though its identity line and acknowledged heartbeat were not both seen within the 60 seconds. The installed setup's run refused the downgrade (29) before it changed anything, and both setups stay registered (read). | Read the agent's log ([install.md](install.md#check-that-the-agent-reports)), then run the newer setup again: the SPEC's retry, whose run has not been read. |
| 45 | The newer version installed, but a rename onto the agent's executable, such as one an earlier run left, waits for the next restart. Until then another executable stays in place, and the installed setup's run may start it under the newer version (not read). | Restart the computer, then run the newer setup again: the SPEC's retry, whose run has not been read. |
| 1602 | Cancelled; on an upgrade, its outcome has not been read, and the service may be left stopped. | Check the agent first, then run the newer setup again (not read). |

A code that is not in the table is Burn's own or Windows Installer's: Burn's log gives the step it came from.

After a failure the version installed may not be the one the change record holds. The executable in place is the release whose line in `SHA256SUMS` its SHA-256 matches, read as [install.md](install.md#check-that-the-agent-reports) reads it; after 40 and 45 it may not be the version installed. While both setups are registered (after 44, read; after 41 to 43 and 45, and 40 after the MSI, not read), which of them uninstalls the agent has not been read: complete the upgrade before an uninstallation.

On an upgrade, Burn's log holds more lines than an installation's ([Burn's log](install.md#burns-log)): the steps the newer setup rolled back, and the installed setup's own run, which a line naming that setup's bundle code, a GUID in braces, gives. These carry them:

<!-- upgrade: endpoint-log -->

```powershell
Select-String -Path $log -Pattern 'Applied execute package', 'Applied rollback package', 'Applied non-vital package', 'Apply complete', 'Exit code'
```

- `Applied execute package:` with a bundle code in braces is the older setup, which a successful upgrade removes; its result is `0x0` (read).
- `Applied rollback package:` is a step the failed run reversed, or, with a bundle code in braces, the installed setup's own run (read); by the SPEC, `Applied non-vital package:` with that code is that run failed (not read).
- The other lines read as on an installation.

### Check the upgraded agent

Check the agent as [Check that the agent reports](install.md#check-that-the-agent-reports) does, with the newer release's `SHA256SUMS`: the installed executable matches the line of the newer `cg-agent-<version>-x86_64-pc-windows-msvc.exe`; the Application log's latest entry 1000 names the newer version, after an entry 1001 or 1003 of the older version's stop, which counts the events it did not deliver; and, on an enrolled endpoint, the agent's log has an `agent identity ready` line written after the upgrade began, and no `enrollment response received` line written since: the agent loaded the identity it had, and enrolled nothing. On an endpoint whose agent never enrolled, the agent enrolls with its token, as on an installation, or stops with code 3 when the token has expired (42).

Then record in the installation's change record the newer version, its setup's SHA-256, the installed executable's SHA-256, the setup's exit code and Burn's log. The newer setup, in the inputs' directory, is now the one to uninstall with ([install.md](install.md#the-setup-to-uninstall-with)); once the upgrade has ended with 0 or 3010, the older setup can be deleted from the directory.

### A repair

A repair runs the installed version's setup again, with `-repair`. It puts back the agent's executable, the service's start type and its failure actions, with no new enrollment (read), and resets neither the configuration, the trust anchor nor the identity (SPEC-024 §Operational §4). Open the elevated PowerShell, check the inputs' directory as [the upgrade's first block](#the-newer-setup) does, and check the installed version's setup in it as [The setup to uninstall with](install.md#the-setup-to-uninstall-with) does; then, with `<version>` the installed version:

<!-- upgrade: endpoint-repair -->

```powershell
$log = "$dir\repair-$(Get-Date -Format yyyyMMdd-HHmmss).log"
$run = Start-Process -FilePath "$dir\cyberguard-agent-<version>-x64-setup.exe" -ArgumentList '-repair', '-quiet', '-norestart', '-log', $log -Wait -PassThru
$run.ExitCode
```

It runs `Preflight`, the MSI and `Configure`, as an upgrade does, and its codes are [The setup's result](install.md#the-setups-result)'s. Run without `-repair`, the installed version's setup has not been read. A second build of the same version, which a rebuild of a release would be, replaces the first as an upgrade does (read), and lifts an isolation of the endpoint, as an uninstallation does and an upgrade does not.

A repair keeps the endpoint's command key, or that it has none. With `CG_COMMAND_KEY` it gives the endpoint the server's key or replaces the one it has, and with `none` in the key's place it removes it ([install.md](install.md#the-servers-command-key)):

<!-- upgrade: endpoint-repair-key -->

```powershell
$log = "$dir\repair-$(Get-Date -Format yyyyMMdd-HHmmss).log"
$run = Start-Process -FilePath "$dir\cyberguard-agent-<version>-x64-setup.exe" -ArgumentList '-repair', '-quiet', '-norestart', '-log', $log, 'CG_COMMAND_KEY=<command key>' -Wait -PassThru
$run.ExitCode
```

### No downgrade

There is no downgrade. A setup older than the setup installed is refused (1638) before any step runs, and one older than the agent installed (29) before it stops anything, though the installed setup's run follows a 29. An uninstallation followed by an older version's setup is not a route these runbooks give: whether an older agent reads what a newer one wrote has not been read. After a failed upgrade, the retry is the newer setup, as the table above gives it.

### Settings an administrator set in agent.toml

The keys of [The agent's tuning](configuration.md#the-agents-tuning) that an administrator set in `agent.toml` stay through an upgrade, a repair and the installed setup's run after a failed upgrade, on an endpoint whose agent is enrolled: none of them writes `agent.toml` there (read for an upgrade and a repair). On an endpoint whose agent never enrolled, a setup given a bootstrap file or the wizard's input replaces `agent.toml`, and those keys with it.

A `[log] level` above `info`, such as `warn`, hides the agent's identity and heartbeat lines, which `Configure` waits for at `info`: an installation, upgrade or repair that starts the service on that configuration then ends with 44 (inferred from the setup's code, not read), and an upgrade that ends with 44 leaves both setups registered (read). Keep the level at `info` on an endpoint the setup maintains.

### The window without events

From the service's stop in `Preflight` until `Configure` starts the newer version's service, the endpoint captures nothing, and the events the agent has not delivered when its stop ends are lost ([install.md](install.md#the-window-without-events)). After a failure, the installed setup's own run may stop and start the agent again, and a result that may leave the service stopped or not running (31, 40 to 43, 45, 3017, 1602) keeps the window open until the service starts.

## A deployment built before SPEC-023

The bundle comes with SPEC-023, and no release of it predates SPEC-023's code. Moving a deployment built from the repository before SPEC-023 to the bundle is a new installation, from [install.md](install.md), whose stores start empty and whose CA is new; its agents must enroll again (*Agents*, below). A stack that keeps running the services built from the repository, the development stack of `infra/dev/` among them, meets the changes below when it runs SPEC-023's code. For such a stack, in order:

1. Before SPEC-023's code first runs, set the retention periods (*Retention*) and write the integer variables in digits (*Integer values*).
2. Stop the stack and preserve its databases, configuration and certificates before planning the schema transition (*The database*). The development stack's disposable database has its own recreation procedure.
3. Start SPEC-023's code, and create an admin, as [install.md](install.md#create-the-first-admin) does.
4. Each agent, run by hand, is a console installation on a development host: format the host, then install the agent with the setup and a new token (*Agents*).

### Retention

SPEC-023's migration step sets a retention on `cges_events`, per class, and on `heartbeats` ([configuration.md](configuration.md#retention)), whether ingest runs it (`INGEST_RUN_MIGRATIONS=true`) or `node dist/db/migrate.js` does. A store that code from before SPEC-023 created had one period at most, 365 days on the logons (class 3002), measured from arrival. The first run of SPEC-023's migration step over such a store sets the new periods and materialises them: with the defaults, it deletes the heartbeats that arrived more than 30 days before and the events that arrived more than 365 days before, at ClickHouse's merges.

To keep more, set ingest's `INGEST_RETENTION_PROCESS_DAYS`, `INGEST_RETENTION_NETWORK_DAYS`, `INGEST_RETENTION_LOGON_DAYS` and `INGEST_RETENTION_HEARTBEAT_DAYS` before that run, each from 7 to 3650 days. The development compose passes no retention variable to ingest, so its ingest runs the defaults: keeping more there takes setting those variables in ingest's `environment` in `infra/dev/docker-compose.dev.yml`.

### Integer values

Ingest and the api read each integer variable they check, the ports, `INGEST_SMTP_PORT`, the detection interval, the session lifetimes and the retention periods, in ASCII decimal digits alone; leading zeros are digits. A value written otherwise, with a sign, whitespace, an exponent, a fraction or a prefix such as `0x`, is refused at start, as a value out of bounds is, with `cg-ingest: fatal: invalid configuration: <variable>: <reason>` or `cg-api: fatal: invalid configuration: <variable>: <reason>`. Code from before SPEC-023 accepted such a form for the ports and the interval when it denotes an integer, for instance `1e3`, `+8080`, `8080.0`, `0x1F90` or a value with a leading space. It also read an empty `INGEST_DETECT_INTERVAL_MS` as 0, the kill switch, which is now refused: write `0`. The interval is at most 2147483647.

### The database

Code from before SPEC-023 created its Postgres tables in the schema `public`. The services now keep theirs in the schemas `ingest` and `api`, each connection's search path naming its own (SPEC-023 §Operational §4). On such a database, the first run of SPEC-023's migrations creates the services' tables again in those schemas, empty, beside the old ones, which are no longer read. What the old tables hold is then lost to the services, whether or not the database is recreated afterwards; among it:

- the agents and their enrollment tokens, the alerts, the incidents, the playbook records, the users and the audit log are no longer read;
- the CA and the forensic key are no longer read either: ingest generates a new CA at its next start, and the api a new forensic key, whose fingerprint is recorded as [forensic-verification.md](forensic-verification.md#recording-the-fingerprint-at-installation) says, and a command key ([install.md](install.md#record-the-command-key)); the agents must enroll again (*Agents*, below);
- the detection cursor starts again: once an agent of an org has enrolled again, the rules read that org's process events (class 1007) again from the first one ClickHouse keeps and write their alerts and incidents again, and for each incident created again ingest sends its notification, when notification is set up, and runs its playbooks, when playbooks are loaded.

There is no automatic import from `public`. Preserve the old database and keys for access to the old records; starting new tables is not a migration of that evidence. For a non-development deployment, plan and validate the data transition separately before running the newer services. Do not delete its database on the strength of this runbook. The development stack's recreation step below is for its disposable data only.

If the transition creates a new internal CA, ingest also needs a server certificate that CA issued. Unless its pair is operator-provided, retain a protected copy of the old pair, then remove the active server certificate and key, the files `INGEST_SERVER_CERT_PATH` and `INGEST_SERVER_KEY_PATH` name (`server.pem` and `server-key.pem` in ingest's certificates volume), while ingest is stopped: at its next start ingest issues a pair from its CA. A pair the old CA signed is not one its current CA signed, so ingest never rewrites it (SPEC-023 §Operational §6): it goes on serving it, and an agent anchored on the new CA ends with exit code 6.

For the development stack, [infra/dev/README.md](../../infra/dev/README.md) gives the commands that remove its database volume and its certificates volume.

### Agents

An agent of such a deployment was run by hand, before the agent's setup (SPEC-024), with a client certificate the old internal CA issued. The new installation has its own CA: a new installation from the bundle has its own, and a stack that starts with the new, empty schemas generates a new one when ingest starts (*The database*, above). So each agent must enroll again, and its server trust anchor changes to the new internal CA only when that CA also issues the server pair; for an operator-provided server pair, its actual issuer stays the anchor. With an internally issued server pair, until the agent enrolls again:

- while ingest serves a certificate the new CA issued, the agent refuses it and exits with code 6, its line beginning `cg-agent: tls: server certificate verification failed:`;
- while ingest still serves the pair the old CA signed, the heartbeat listener refuses the agent's certificate, which the new CA did not issue, and the agent exits with code 7, its line `cg-agent: tls: server rejected client certificate`.

Ingest's enrollment listener serves HTTPS, TLS 1.3 only, by default, and the agent enrolls over TLS, trusting the roots of its trust anchor alone (SPEC-023 §Operational §6). An agent keeps its `[enrollment]` section after it enrolls, with the token alone removed. With `[enrollment]`, `server.url` must be `https://` and `server.trust_anchor_path` must be set:

- an agent whose `agent.toml` keeps an `http://` `server.url` beside `[enrollment]` exits with code 2 at its next start, and its line on standard error ends with `server.url must use https when [enrollment] is set`;
- an agent without `server.trust_anchor_path` exits with code 2, its line ending with `missing key 'server.trust_anchor_path'`.

Such an agent, installed by hand, its identity's files directly in `C:\ProgramData\CyberGuard\agent`, is a console installation. The agent's setup refuses it (code 28), and the product neither adopts nor migrates it: it is a development layout, and its host is formatted, not migrated, before the agent is installed on it with the setup and a new token ([install.md](install.md#on-the-endpoint-install-and-run-the-agent)). A setup run on an endpoint whose agent is enrolled enrolls it neither again nor with a new token (code 30). On an endpoint, neither `C:\ProgramData\CyberGuard` nor what it holds is removed by hand: the setup's custody verb moves those names ([install.md](install.md#repair-with-the-custody-verb-and-no-removal-by-hand)).

### Browsers

The dashboard's cookies are named `__Host-cgsess` and `__Host-cgcsrf`, and the dashboard reads no other name. A browser that holds the earlier `cgsess` and `cgcsrf` is signed out, and its user signs in again. The api session behind such a cookie stays in the key-value store until its lifetime ends.

### The development stack

The development stack's own steps are in [infra/dev/README.md](../../infra/dev/README.md): its database, recreated once; its Redis volume, which Valkey does not load; and its certificates volume, which an ingest running as root wrote and the non-root ingest cannot use, removed once, which also gives ingest a pair from its new CA (*The database*, above). The bundle's ingest has never run as root, so the bundle has no such step.
