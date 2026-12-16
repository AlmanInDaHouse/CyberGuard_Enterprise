# S: the lab's server

S is H3 itself: Ubuntu Server 24.04 with rootful Docker Engine and Compose
([validation-plan.md](../../../docs/product/validation-plan.md), *Roles* `:63`). These scripts
install the bundle on it, move it to a second build, and read the server's side of each
experiment (P1.4, `:640-642`). They are Bash scripts, run as root (`sudo bash <script> ...`), and
source [`../h3/lab-lib.sh`](../h3/lab-lib.sh) and `lab-server-lib.sh`, so the two folders travel
together.

The lab mark, the guard, the parameter file's keys and the exit codes are the kit's, in
[`../README.md`](../README.md).

## The guard here

The guard is `../h3/lab-lib.sh`'s, for the role S. Before any action, `--dry-run` included, each
script exits with code 2 and one line naming the reasons when the lab mark
`/etc/cg-lab/lab-host.json` is absent or does not name the role S and this computer, or when the
parameter file `--params` names is absent, another account's to change, or another machine's. It
also exits with code 2 before any action when the parameter file lacks a value the script needs,
or the value fails its check, and with code 2 and one line when a precondition of the action
fails (a Compose project that runs, a directory that exists). The development host carries no
mark, so every script refuses there.

`--dry-run` prints each action and changes nothing; the read-only scripts run their small
readings in it and write no evidence. `--help` prints a script's usage.

## The parameter file

The scripts take the machine's values from H3's one parameter file (plan P1.5, `:652-658`):
`evidenceRoot` and the `s` object, whose keys are `s.bundleDir`, `s.dashboardHostname`,
`s.agentServerNames` and `s.ports` (`../README.md`, *The parameter files*).
[`../h3/lab-params.example.json`](../h3/lab-params.example.json) gives the whole file, with
placeholder values. The file is written from H3's preparation checks, kept with the evidence
(each run copies it into its evidence folder) and never committed.

`install` writes a port into `.env` only where `.env.example`'s differs. `upgrade` and
`lab-server-fault.sh` refuse when the installation's `.env` publishes another port than the
file gives. After `upgrade`, `s.bundleDir` names the newer bundle's directory.

## Scripts

| Script | What it does | Plan |
|---|---|---|
| `lab-server-lib.sh` | Sourced after `../h3/lab-lib.sh`: `docker compose` in the bundle's directory, the stores read-only (below), the check of the admission of S's ports, the reads counted. | *The evidence* `:270-296` |
| `lab-server-install.sh` | `build`: the commit's source and the four images tagged as the compose names them, and the stores' images pulled. `install`: Docker's settings, then the bundle and `install.md` from *Unpack the bundle* to *Create the first admin*, with `provided` TLS, then E1's record. `upgrade`: `upgrade.md`'s *Upgrading to a newer release* to a newer build. `anchor`: `export-ca.js`. `token`: `issue-token.js`. | E1 `:303-321`; *The build under test* `:238-268`, its note `:260-268` |
| `lab-server-collect.sh` | The server's evidence of an experiment: the stack, every container's log, the agents, tokens and audit log, and per agent and class the rows of ClickHouse, in a window. | *The evidence* `:270-296` |
| `lab-evaluate.sh` | One agent in a window: its enrollment, its first accepted heartbeat, the heartbeats and events per class, its refusals and copy signal. With `--commit-time`, the seconds from the configuration's commit to the first heartbeat, against 60. With `--hostname`, the number of agents of that host, and whether it is one. | E3 `:377-382`; E4 `:400-401`; E7 `:450-452`; E9 `:471-473` |
| `lab-server-fault.sh` | E6's faults: ingest stopped, started, paused or unpaused; the agents' two ports dropped by a `DOCKER-USER` rule and admitted again; `restore`, every fault undone; each with its UTC time and the state it leaves. | E6 `:429-433` |

The readings of E7, E10, E11 and E13 on S are [`../policy/lab-server-reading.sh`](../policy/),
under the same guard, and E14's are [`../detection-sim/export-detections.sh`](../detection-sim/).
E1's sizing is [`services/ingest/bench/lab-sizing.sh`](../../../services/ingest/bench/lab-sizing.sh)
(P1.1 to P1.3, plan `:622-632`), and E12's server part is
[`services/ingest/bench/measure/lab-export.sh`](../../../services/ingest/bench/measure/lab-export.sh)
(P2.4). Neither is repeated here.

## Parameters of a run

Besides `--params`, `--experiment` and `--dry-run`:

- `lab-server-install.sh build`: `--sha` (the full commit SHA), `--version` (`0.9.0`),
  `--archive` (the development host's `git archive` of the SHA; otherwise GitHub's public archive
  of the SHA is fetched, as P1.1 fetches it), `--work` (`/srv/cg-lab/build-<sha's first 12>`).
  `git` checks the archive's commit id against `--sha`.
- `lab-server-install.sh install`: `--work`, `--tls-cert` and `--tls-key` (PEM, the certificate
  DC's CA issued, leaf first), `--admin-email` (a lab address).
- `lab-server-install.sh upgrade`: `--work` (the newer build's), `--newer-dir` (a new directory).
- `lab-server-install.sh token`: `--for` (the endpoint), `--experiment`.
- `lab-server-collect.sh`: `--what` (`stack,logs,postgres,clickhouse`), `--since`, `--until`
  (UTC, `2026-12-19T10:00:00Z`).
- `lab-evaluate.sh`: `--agent-id` and/or `--hostname`, `--from`, `--to`, `--commit-time` (UTC: the
  setup's record or Burn's log, converted from the endpoint's local time).
- `lab-server-fault.sh`: the action.

## Evidence

Each run writes `<evidenceRoot>/<experiment>/S/<UTC stamp>-<script>[-<action>]/`, mode
`0700`, in an evidence root that is absent, then made mode `0700`, or a folder, not a link, that
is root's and writable by root alone; any other root refuses (2) before the first action
(`../h3/lab-lib.sh`'s `lab_evidence_root`; `../README.md`, *The evidence*). It holds `run.log`,
with each action, its UTC time and its exit code; `machine.txt`, the
machine, the mark and its clock's synchronization; `parameters.json`, the parameter file. Each
reading has a `.txt` file of its own: `setup.sh`'s lines, `docker compose up`, the
versions, the forensic key's fingerprint, the CA and its fingerprint, the logs, the queries' rows.
`lab-evaluate.sh` also writes `evaluation.txt` and the agent's ingest log lines. Raw logs stay in
the lab's evidence, never in the repository (plan `:294`).

A reading script names each read that failed at its end and exits 1, so that a missing reading is
never taken for an empty one. Each action that changes S logs the state it leaves (plan `:280`):
`install` and `upgrade` where the stack runs from, and `daemon.json`'s former copy when Docker's
settings changed; `lab-server-fault.sh` ingest's container and the fault rule.

Kept out of the evidence: the TOTP provisioning URI (`create-user.js` runs attached to the
terminal), the enrollment token (`token` refuses unless its standard output is a terminal, and
records only `issue-token.js`'s identifier line), the TLS key, and from Postgres every key,
certificate, token hash and revocation reason. The containers' logs are kept as they are,
unfiltered: Postgres logs no statement's parameters (`deploy/docker/postgres/30-logging.sql`), an
invitation's token travels in the URL's fragment (`install.md:930-931`), which no server receives,
and what a command run by `docker compose exec` prints reaches the terminal, not the container's
log.

## How the stores are read

- **ClickHouse** as the bundle's administrator `cg_admin`, with `readonly = 1`, its name and
  password taken by `clickhouse-client` from the container's environment, as `lab-export.sh` and
  `deploy/docker/clickhouse/initdb/10-users.sh` do. `cg_api`'s row policy admits process rows
  alone (`10-users.sh:10-11`).
- **Postgres** as the superuser over the container's local socket, with no password, as the
  bundle's `restore.sh:79` and `test/stack.test.mjs:63` do. The session is read-only:
  `PGOPTIONS=-c default_transaction_read_only=on`.

No password reaches a process's arguments on S.

## What the scripts add to the runbooks

They wrap `install.md`'s and `upgrade.md`'s commands. Their own are the steps those give without a
command, and the lab's checks:

- **Docker's settings.** `install.md` asks for `daemon.json` merged with three settings, its
  others kept, and Docker restarted (`install.md:197-217`): `install` merges it with `python3 -I`,
  keeps the former file as `daemon.json.cg-lab-<UTC stamp>`, and restarts Docker only when a
  setting differs. It does this first, before the bundle is unpacked, and refuses the restart
  while any container runs on S.
- **The admission of S's ports.** `install` refuses to start before `DOCKER-USER` sends S's
  published ports to `../h3/lab-network.sh`'s `CG-LAB-ADMIT`, whose last rule drops what it did
  not admit (plan `:152`): at its start, after a restart of Docker, and before `docker compose
  up`. `upgrade` checks it before it changes anything.
- **The newer images.** `upgrade` checks the newer images are on S, and that the `:unreleased`
  tags are the newer build's, in place of `docker compose pull`; it refuses when the newer build's
  `upgrade.md` lists a step a release adds.
- **E6's faults.** The `CG-LAB-FAULT` chain of `lab-server-fault.sh`.

## Order of use

1. Preparation, on the home network, on the empty host: `lab-sizing.sh` (E1's sizing), then
   `lab-server-install.sh build`, so that the installation downloads nothing large (plan
   `:139-141`).
2. On the hotspot, once the domain exists and `../h3/lab-network.sh apply --phase hotspot` and
   `time --ntp dc` have run (`../h3/README.md`): `lab-server-install.sh install`. When Docker's
   restart lost the admission, it stops before the bundle is unpacked: run `apply` again, then
   `install`. Check the clients' addresses from PE and from a virtual machine
   (`install.md:239-258`), then run `lab-server-collect.sh --what logs`.
3. `lab-server-install.sh anchor`. For each installation: `token --for <endpoint>`, the
   endpoint's run, then `lab-evaluate.sh` and `lab-server-collect.sh` over its window.
4. E6: `lab-server-fault.sh` around the endpoint's steps, `admit-agent-ports` and
   `start-ingest` or `unpause-ingest` after each; `restore` after the experiment, or after a run
   that stopped between a fault and its undoing.
5. E14's second run (plan `:260-268`): `build` at the second commit with `--version 0.9.2`, then
   `upgrade --work <its folder> --newer-dir <a new directory>`, then `s.bundleDir` set to that
   directory in the parameter file.
