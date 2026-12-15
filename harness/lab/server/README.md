# S: the lab's server

S is H3 itself: Ubuntu Server 24.04 with rootful Docker Engine and Compose
([validation-plan.md](../../../docs/product/validation-plan.md), *Roles* `:56`). These scripts
install the bundle on it and read the server's side of each experiment. They source
[`../h3/lab-lib.sh`](../h3/lab-lib.sh) and `lab-server-lib.sh`, so the two folders travel
together.

They share H3's guard: run as root (`sudo bash <script> ...`), `--lab-host` must be the machine's
name and `/etc/cg-lab-host` must exist, else exit code 3, in a dry run too. `--dry-run` prints
each action and changes nothing; the read-only scripts run their small readings in it and write
no evidence. Exit codes: 0 done, 1 failed, 2 usage, 3 refused. `--help` prints a script's usage.

## Scripts

| Script | What it does | Plan |
|---|---|---|
| `lab-server-lib.sh` | Sourced: `docker compose` in the bundle's directory, and the stores read-only (below). | *The evidence* `:253-274` |
| `lab-server-install.sh` | `build`: the commit's source and the four images tagged as the compose names them, and the stores' images pulled. `install`: the bundle and `install.md` from *Unpack the bundle* to *Create the first admin*, with `provided` TLS, then E1's record. `anchor`: `export-ca.js`. `token`: `issue-token.js`. | E1 `:281-299`; *The build under test* `:231-251` |
| `lab-server-collect.sh` | The server's evidence of an experiment: the stack, every container's log, the agents, tokens and audit log, and per agent and class the rows of ClickHouse, in a window. | *The evidence* `:253-274` |
| `lab-evaluate.sh` | One agent in a window: its enrollment, its first accepted heartbeat, the heartbeats and events per class, its refusals and copy signal. With `--commit-time`, the seconds from the configuration's commit to the first heartbeat, against 60. With `--hostname`, the number of agents of that host. | E3 `:355-360`; E4 `:378-379`; E7 `:428-430`; E9 `:449-452` |
| `lab-server-fault.sh` | E6's faults: ingest stopped, started, paused or unpaused; the agents' two ports dropped by a `DOCKER-USER` rule and admitted again; each with its UTC time. | E6 `:407-411` |

E1's sizing is [`services/ingest/bench/lab-sizing.sh`](../../../services/ingest/bench/lab-sizing.sh)
(P1, plan `:547-561`), and E12's server part is
[`services/ingest/bench/measure/lab-export.sh`](../../../services/ingest/bench/measure/lab-export.sh)
(P2.4). Neither is repeated here.

## Parameters

- `lab-server-install.sh build`: `--sha` (the full commit SHA), `--version` (`0.9.0`),
  `--archive` (the development host's `git archive` of the SHA; otherwise GitHub's public archive
  is fetched), `--work` (`/srv/cg-lab/build-<sha's first 12>`).
- `lab-server-install.sh install`: `--work`, `--dashboard-hostname` (`cyberguard.cglab.internal`,
  plan `:162-164`), `--agent-server-names`, `--tls-cert` and `--tls-key` (PEM, the certificate DC's
  CA issued, leaf first), `--install-dir` (`/srv/cyberguard`), `--admin-email` (a lab address).
- `lab-server-install.sh anchor`: `--install-dir`.
- `lab-server-install.sh token`: `--for` (the endpoint), `--experiment`, `--install-dir`.
- `lab-server-collect.sh`: `--what` (`stack,logs,postgres,clickhouse`), `--since`, `--until`
  (UTC, `2026-12-19T10:00:00Z`), `--project-dir`.
- `lab-evaluate.sh`: `--agent-id` and/or `--hostname`, `--from`, `--to`, `--commit-time` (UTC: the
  setup's record or Burn's log, converted from the endpoint's local time), `--project-dir`.
- `lab-server-fault.sh`: the action, `--enroll-port` (`8444`), `--heartbeat-port` (`8443`),
  `--project-dir`.
- Every script: `--lab-host`, `--evidence-root` (`/var/lib/cg-evidence`), `--experiment`.

## Evidence

Each run writes `<evidence-root>/<experiment>/S/<UTC stamp>-<script>[-<action>]/`, mode `0700`. It
holds `run.log`, with each action, its UTC time and its exit code, and `machine.txt`, the machine
and its clock's synchronization. Each reading has a `.txt` file of its own: `setup.sh`'s lines,
`docker compose up`, the versions, the forensic key's fingerprint, the CA and its fingerprint,
the logs, the queries' rows. `lab-evaluate.sh` also writes `evaluation.txt` and the agent's ingest
log lines. Raw logs stay in the lab's evidence, never in the repository (plan `:272`).

Kept out of the evidence: the TOTP provisioning URI (`create-user.js` runs attached to the
terminal), the enrollment token (`token` refuses unless its standard output is a terminal, and
records only `issue-token.js`'s identifier line), the TLS key, and from Postgres every key,
certificate, token hash and revocation reason.

## How the stores are read

- **ClickHouse** as the bundle's administrator `cg_admin`, with `readonly = 1`, its name and
  password taken by `clickhouse-client` from the container's environment, as `lab-export.sh` and
  `deploy/docker/clickhouse/initdb/10-users.sh` do. `cg_api`'s row policy admits process rows
  alone (`10-users.sh:10-11`).
- **Postgres** as the superuser over the container's local socket, with no password, as the
  bundle's `restore.sh:79` and `test/stack.test.mjs:63` do. The session is read-only:
  `PGOPTIONS=-c default_transaction_read_only=on`.

No password reaches a process's arguments on S.

## Order of use

1. Preparation, on the home network, on the empty host: `lab-sizing.sh` (E1's sizing), then
   `lab-server-install.sh build`, so that the installation downloads nothing large (plan
   `:132-134`).
2. On the hotspot, once the domain exists and `../h3/lab-network.sh apply --phase hotspot` and
   `time --ntp-server <DC>` have run (`../h3/README.md`): `lab-server-install.sh install`. When it
   restarted Docker, it says so: run `apply` again, then `status`. Check the clients' addresses
   from PE and from a virtual machine (`install.md:239-258`), then run
   `lab-server-collect.sh --what logs`.
3. `lab-server-install.sh anchor`. For each installation: `token --for <endpoint>`, the
   endpoint's run, then `lab-evaluate.sh` and `lab-server-collect.sh` over its window.
4. E6: `lab-server-fault.sh` around the endpoint's steps, `admit-agent-ports` and
   `start-ingest` or `unpause-ingest` after each.
