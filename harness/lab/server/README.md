# S: the lab's server

S runs Ubuntu 24.04 with rootful Docker Engine and Compose, in one of two labs
([validation-plan.md](../../../docs/product/validation-plan.md)):

- **cg-lab, the lab of 2026-12-20.** A WSL2 distribution on H1, the development host, named
  `cg-lab`, with systemd (*The lab of 2026-12-20*, *The machines* `:53-59`). PE, H2, reaches it
  through H1's port proxy (A, Manuel's choice, `:80-90`); there is no domain, no DC and no virtual
  machine. The campaign runs here.
- **H3, the lab of *Roles*** (`:229`): Ubuntu Server on bare metal, which is the KVM host too.
  Its scripts stay for debts #203 and #204.

These scripts install the bundle on S, move it to a second build, and read the server's side of
each experiment (P1.4, `:831-833`). In cg-lab two more give S what H3's network gave it: the
admission of S's published ports and the dashboard's certificate. They are Bash scripts, run as
root (`sudo bash <script> ...`), and source [`../h3/lab-lib.sh`](../h3/lab-lib.sh) and
`lab-server-lib.sh`, so the two folders travel together. The lab's web server,
[`../h3/lab-web.sh`](../h3/lab-web.sh), and the memory reading,
[`../h3/lab-memory.sh`](../h3/lab-memory.sh), run on S too, in both labs.

The lab mark, the guard, the parameter file's keys and the exit codes are the kit's, in
[`../README.md`](../README.md).

## The guard here

The guard is `../h3/lab-lib.sh`'s, for the role S. Before any action, `--dry-run` included, each
script exits with code 2 and one line naming the reasons when the lab mark
`/etc/cg-lab/lab-host.json` is absent or does not name the role S and this computer, or when the
parameter file `--params` names is absent, another account's to change, or another machine's. It
also exits with code 2 before any action when the parameter file lacks a value the script needs,
or the value fails its check, and with code 2 and one line when a precondition of the action
fails (a Compose project that runs, a directory that exists). The development host's Windows
carries no mark, so every script refuses there. `lab-s-admit.sh` and `lab-s-ca.sh` are cg-lab's
alone: right after the guard, they also exit with code 2 unless the kernel is WSL2's (`uname -r`
names `microsoft`, in any case) and the mark names `S` without `H3` (`lab-server-lib.sh`'s
`lab_cg_lab_only`), so neither runs on H3.

The mark names the role `S` and the computer: in cg-lab `{"role": "S", "computerName":
"cg-lab"}`, the name `uname -n` prints, which `wsl.conf` sets; on H3 `["S", "H3"]` and H3's name
(`../README.md`, *The lab mark*).

`--dry-run` prints each action and changes nothing; the read-only scripts run their small
readings in it and write no evidence. `--help` prints a script's usage.

## The parameter file

The scripts take the machine's values from S's parameter file (plan P1.5, `:843-849`):
`evidenceRoot` and the `s` object, whose keys are `s.bundleDir`, `s.dashboardHostname`,
`s.agentServerNames` and `s.ports` (`../README.md`, *The parameter files*), and for
`../h3/lab-web.sh` the `web` object, `web.root`, `.address`, `.port` and `.name`.

- **In cg-lab,** S's own file: [`lab-params.example.cg-lab.json`](lab-params.example.cg-lab.json)
  gives it whole, with placeholder values. `computerName` is `cg-lab`; `web.address` is cg-lab's
  `eth0` address, which changes when WSL2 restarts, and is set again then.
- **On H3,** H3's one file, [`../h3/lab-params.example.json`](../h3/lab-params.example.json),
  whose `s` object is S's, and whose web server's keys sit under `h3.web`. `lab-web.sh` reads
  `web.*` when the file holds a key under `web`, and `h3.web.*` otherwise.

The file is written from S's preparation checks, kept with the evidence (each run copies it into
its evidence folder) and never committed; it lies in a folder of root's, such as `/root/cg-lab/`,
root's and writable by root alone.

`install` writes a port into `.env` only where `.env.example`'s differs. `upgrade` and
`lab-server-fault.sh` refuse when the installation's `.env` publishes another port than the
file gives. After `upgrade`, `s.bundleDir` names the newer bundle's directory.

## Scripts

| Script | What it does | Plan |
|---|---|---|
| `lab-server-lib.sh` | Sourced after `../h3/lab-lib.sh`: `docker compose` in the bundle's directory, the stores read-only (below), the check of the admission of S's ports, the check that the host is cg-lab, the reads counted. | *The evidence* `:450-476` |
| `lab-s-admit.sh` | cg-lab alone (it refuses elsewhere). `apply`: the chain `CG-LAB-ADMIT`, jumped to from `DOCKER-USER` for every connection Docker's DNAT made, admitting S's own bridges and the port proxy's source, cg-lab's default gateway, and dropping the rest; run again, it inserts the new chain's jump before it deletes the former. `remove`: what it wrote, alone. `status`: the rules, and whether the admitted source is still the gateway. | *The network* `:80-90` |
| `lab-s-ca.sh` | cg-lab alone (it refuses elsewhere). `create`: a lab CA and the dashboard's certificate, with `openssl`, in `<evidenceRoot>/lab-ca/`, never over an existing CA nor in an evidence root on H1's Windows (`/mnt/`, drvfs, 9p). `status`: the certificates, the chain, the key's match. | *The network* `:103-106` |
| `lab-server-install.sh` | `build`: the commit's source and the four images tagged as the compose names them, and the stores' images pulled. `install`: Docker's settings, then the bundle and `install.md` from *Unpack the bundle* to *Create the first admin*, with `provided` TLS, then E1's record. `upgrade`: `upgrade.md`'s *Upgrading to a newer release* to a newer build. `anchor`: `export-ca.js`. `token`: `issue-token.js`. | E1 `:486-504`; *The build under test* `:418-448`, its note `:440-448` |
| `lab-server-collect.sh` | The server's evidence of an experiment: the stack, every container's log, the agents, tokens and audit log, and per agent and class the rows of ClickHouse, in a window. | *The evidence* `:450-476` |
| `lab-evaluate.sh` | One agent in a window: its enrollment, its first accepted heartbeat, the heartbeats and events per class, its refusals and copy signal. With `--commit-time`, the seconds from the configuration's commit to the first heartbeat, against 60. With `--hostname`, the number of agents of that host, and whether it is one. | E3 `:560-565`; E4 `:583-584`; E7 `:633-635`; E9 `:654-657` |
| `lab-server-fault.sh` | E6's faults: ingest stopped, started, paused or unpaused; the agents' two ports dropped by a `DOCKER-USER` rule and admitted again; `restore`, every fault undone; each with its UTC time and the state it leaves. | E6 `:612-616` |
| `lab-server-response.sh` | The response and the silences on a real endpoint. `responder`: a lab user of role analyst, once. `order isolate\|release\|kill`: an order given through the dashboard as that user, and its outcome. `orders`, `starts`, `goodbyes`, `watch` and `capture`: what the server holds of the orders, of a program's starts, of the agent's silences and requests, and of the command lines that arrived unknown. `vpn create\|start\|stop\|remove`: an OpenVPN server for E15's step 4, in cg-lab alone. | E15 (SPEC-037), E16 (SPEC-036), E6 again (#207), E17 (SPEC-021's *Risks*) |
| `lab-params.example.cg-lab.json` | S's parameter file in cg-lab, with placeholder values. | P1.5 `:843-849` |
| `lab-server.test.mjs` | The checks of P1.7 (`:870-872`) for this folder: `bash -n` on each script, each one run on this host refusing with the mark's reason and making nothing, the admission check against a stand-in `iptables`, the cg-lab check on given kernels and roles, the order of `lab-s-admit.sh`'s and `lab-s-ca.sh`'s steps, and every key the scripts read present in the example. | P1.7 |
| `lab-server-response.test.mjs` | The same for `lab-server-response.sh`, and its parts: the user's creation and the orders against a stand-in dashboard that holds them to the product's rules, ingest's log, the VPN's certificates and what its start and its removal change. | P1.7 |

The readings of E7, E10, E11 and E13 on S are [`../policy/lab-server-reading.sh`](../policy/),
under the same guard, and E14's are [`../detection-sim/export-detections.sh`](../detection-sim/).
E1's sizing is [`services/ingest/bench/lab-sizing.sh`](../../../services/ingest/bench/lab-sizing.sh)
(P1.1 to P1.3, plan `:813-823`), out of the lab of 2026-12-20 (`:117`), and E12's server part is
[`services/ingest/bench/measure/lab-export.sh`](../../../services/ingest/bench/measure/lab-export.sh)
(P2.4). Neither is repeated here.

## Parameters of a run

Besides `--params`, `--experiment` and `--dry-run`:

- `lab-s-admit.sh`: the action, `apply`, `remove` or `status`; `--experiment` defaults to `prep`.
- `lab-s-ca.sh`: the action, `create` or `status`; `--experiment` defaults to `E1`.
- `lab-server-install.sh build`: `--sha` (the full commit SHA), `--version` (`0.9.0`),
  `--archive` (the development host's `git archive` of the SHA; otherwise GitHub's public archive
  of the SHA is fetched, as P1.1 fetches it), `--work` (`/srv/cg-lab/build-<sha's first 12>`).
  `git` checks the archive's commit id against `--sha`.
- `lab-server-install.sh install`: `--work`, `--tls-cert` and `--tls-key` (PEM, leaf first: in
  cg-lab `lab-s-ca.sh`'s `<evidenceRoot>/lab-ca/dashboard-chain.pem` and `dashboard.key`, on H3
  the certificate DC's CA issued), `--admin-email` (a lab address).
- `lab-server-install.sh upgrade`: `--work` (the newer build's), `--newer-dir` (a new directory).
- `lab-server-install.sh token`: `--for` (the endpoint), `--experiment`.
- `lab-server-collect.sh`: `--what` (`stack,logs,postgres,clickhouse`), `--since`, `--until`
  (UTC, `2026-12-19T10:00:00Z`).
- `lab-evaluate.sh`: `--agent-id` and/or `--hostname`, `--from`, `--to`, `--commit-time` (UTC: the
  setup's record or Burn's log, converted from the endpoint's local time).
- `lab-server-fault.sh`: the action.
- `lab-server-response.sh`: the command; `--agent-id`, `--event-id` (a start's, from `starts`),
  `--reason`, `--image`, `--from` and `--to` (UTC, or milliseconds), `--minutes`.
  `--experiment` defaults to `E15`, to `E16` for `goodbyes` and `watch`, to `E12` for
  `capture` and to `E1` for `responder`.

## Evidence

Each run writes `<evidenceRoot>/<experiment>/S/<UTC stamp>-<script>[-<action>]/`, mode
`0700`, in an evidence root that is absent, then made mode `0700`, or a folder, not a link, that
is root's and writable by root alone; any other root refuses (2) before the first action
(`../h3/lab-lib.sh`'s `lab_evidence_root`; `../README.md`, *The evidence*). It holds `run.log`,
with each action, its UTC time and its exit code; `machine.txt`, the
machine, the mark and its clock's synchronization; `parameters.json`, the parameter file. Each
reading has a `.txt` file of its own: `setup.sh`'s lines, `docker compose up`, the
versions, the forensic key's fingerprint, the CA and its fingerprint, the logs, the queries' rows,
the admission's rules and the default route.
`lab-evaluate.sh` also writes `evaluation.txt` and the agent's ingest log lines. Raw logs stay in
the lab's evidence, never in the repository (plan `:474-475`).

A reading script names each read that failed at its end and exits 1, so that a missing reading is
never taken for an empty one. Each action that changes S logs the state it leaves (plan `:460`):
`install` and `upgrade` where the stack runs from, and `daemon.json`'s former copy when Docker's
settings changed; `lab-server-fault.sh` ingest's container and the fault rule; `lab-s-admit.sh`
the admission and its source; `lab-s-ca.sh` the CA's folder and its Windows thumbprint.

`lab-s-ca.sh`'s folder, `<evidenceRoot>/lab-ca/`, mode `0700`, holds the lab CA's key `ca.key`,
the dashboard's key `dashboard.key`, both mode `0600`, the certificates, and `ca.txt`, the record
with the CA's SHA-256 fingerprint and SHA-1 thumbprint and the SHA-256 of `cg-lab-ca.crt`, the
file PE imports. The CA's key is kept with the evidence, as the plan asks (`:103-105`). The rule
on `lab-ca/`: the two keys, `ca.key` and `dashboard.key`, never leave cg-lab, and `lab-s-ca.sh`
refuses an evidence root under `/mnt/` or on a filesystem of H1's Windows (drvfs, 9p), so they
never sit on H1's NTFS either; `cg-lab-ca.crt` and `ca.txt` may be copied out (PE imports the
`.crt` and checks it against `ca.txt`). When the evidence is copied out of cg-lab (*Moving files*,
below), the copy leaves both keys behind. The CA's name constraint, `permitted;DNS:` with the
dashboard's hostname, permits under RFC 5280 the dashboard's hostname and the names under it:
its root in PE's trust store vouches for no DNS name outside that subtree. It constrains DNS names
alone, and the root carries no extended key usage, so PE trusts it for every purpose: its key never
leaves cg-lab, and the root is removed from PE's store after the campaign
(`Get-ChildItem Cert:\LocalMachine\Root | Where-Object Thumbprint -eq <ca.txt's thumbprint> | Remove-Item`).

`lab-server-response.sh` keeps what no evidence may hold in `/root/cg-lab/secrets/`, mode `0700`:
`responder.json`, the lab user's password and TOTP secret, and `vpn/`, the VPN's keys and PE's
`pe.ovpn`. Neither is copied out with the evidence, and nothing prints them.

Kept out of the evidence: the TOTP provisioning URI (`create-user.js` runs attached to the
terminal), the enrollment token (`token` refuses unless its standard output is a terminal, and
records only `issue-token.js`'s identifier line), the TLS key in every run's folder, and from
Postgres every key, certificate, token hash and revocation reason. The containers' logs are kept
as they are, unfiltered: Postgres logs no statement's parameters
(`deploy/docker/postgres/30-logging.sql`), an invitation's token travels in the URL's fragment
(`install.md:1028-1029`), which no server receives, and what a command run by `docker compose exec`
prints reaches the terminal, not the container's log.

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
  others kept, and Docker restarted (`install.md:198-218`): `install` merges it with `python3 -I`,
  keeps the former file as `daemon.json.cg-lab-<UTC stamp>`, and restarts Docker only when a
  setting differs. It does this first, before the bundle is unpacked, and refuses the restart
  while any container runs on S.
- **The admission of S's ports.** `install` refuses to start before `DOCKER-USER` sends S's
  published ports to `CG-LAB-ADMIT`, whose last rule drops what it did not admit (plan `:326`):
  at its start, after a restart of Docker, and before `docker compose up`. `upgrade` checks it
  before it changes anything. `lab-s-admit.sh` writes the chain in cg-lab, and
  `../h3/lab-network.sh` on H3. `lab-s-admit.sh` refuses a `CG-LAB-ADMIT` it did not write
  (`lab-network.sh`'s); `lab-network.sh` replaces any `CG-LAB-ADMIT`. Neither meets the other: each
  runs on its own host, and `lab-s-admit.sh` refuses to run on H3.
- **The dashboard's certificate.** `install` refuses a certificate whose first entry does not
  name the dashboard's hostname or does not match the key. In cg-lab `lab-s-ca.sh` issues it from
  a lab CA; on H3 DC's enterprise CA does (plan `:348-350`).
- **The newer images.** `upgrade` checks the newer images are on S, and that the `:unreleased`
  tags are the newer build's, in place of `docker compose pull`; it refuses when the newer build's
  `upgrade.md` lists a step a release adds.
- **E6's faults.** The `CG-LAB-FAULT` chain of `lab-server-fault.sh`.

## Order of use in cg-lab

Before it: cg-lab exists with Docker Engine and Compose, its mark is in place, the kit and S's
parameter file are unpacked into `/root/cg-lab/kit/` (`h3/` beside `server/`) and
`/root/cg-lab/lab-params.json` (*Moving files*, below), and `cg-ci` and Docker Desktop are
stopped on H1 (plan `:63-66`). Docker runs in cg-lab (`systemctl start docker`).

1. **On the home network** (plan `:145-148`): `lab-server-install.sh build`, so that the
   installation downloads nothing large.
2. `lab-s-admit.sh apply`, then `status`: `CG-LAB-ADMIT` admits S's bridges and cg-lab's default
   gateway, the address every connection through H1's port proxy arrives from.
3. `lab-s-ca.sh create`. Stream the evidence out of cg-lab (*Moving files*), which carries
   `lab-ca/cg-lab-ca.crt` and `lab-ca/ca.txt` and leaves the two keys behind; copy
   `cg-lab-ca.crt` to PE on the removable drive, check its SHA-256 against `ca.txt`, import it into
   PE's `Cert:\LocalMachine\Root` and check the thumbprint `ca.txt` gives.
4. **On the hotspot** (plan `:149-150`): Manuel runs A's script on H1, elevated, with PE's address
   and cg-lab's `eth0` address (`ip -4 -br addr show eth0`): the port proxy for S's four ports and
   `web.port`, and the firewall rule that admits PE alone. A's script is not part of the kit, and
   without it PE reaches nothing of S. PE's `hosts` file maps `s.dashboardHostname` and `web.name`
   to H1's hotspot address (`:94-98`).
5. **E1's installation** (plan `:151`): `lab-server-install.sh install --tls-cert
   <evidenceRoot>/lab-ca/dashboard-chain.pem --tls-key <evidenceRoot>/lab-ca/dashboard.key`. When
   Docker's restart lost the admission, it stops before the bundle is unpacked: run
   `lab-s-admit.sh apply` again, then `install`. Check the clients' addresses from PE
   (`install.md:240-259`), then run `lab-server-collect.sh --what logs`: through the port proxy
   they show cg-lab's default gateway, not PE's address, and the record says so.
6. **The setup's download:** the setup's files in `web.root` (files `0644`, the folder `0755`),
   then `../h3/lab-web.sh start`; PE downloads from `http://<web.name>:<web.port>/`.
7. `lab-server-install.sh anchor`. Before each experiment, `../h3/lab-memory.sh --experiment
   <Ek>`: S's memory and its containers', with no virtual machine (plan `:58-59`). For each
   installation: `token --for <endpoint>`, the endpoint's run, then `lab-evaluate.sh` and
   `lab-server-collect.sh` over its window.
8. E6: `lab-server-fault.sh` around the endpoint's steps, as on H3 (below).
9. E14's second run, as on H3 (below).
10. **E16 with E6 again, E17 and E15,** in that order (`../endpoint/README.md`, *E15, E16 and E17,
    in one session*), with `lab-server-response.sh`, which Claude Code runs from H1. The `openvpn`
    package is installed in the preparation (`apt-get install -y openvpn`), and PE's
    setup was given the command key `install` recorded (`commandKey`, `../README.md`).
    - `responder` after `install`: it proves the sign-in the orders take.
    - `watch --minutes <n>` in the background for the whole of E16 and E6: the server keeps a
      goodbye only until the agent's next request, unless the silence lasts 5 minutes, so a
      restart's is read there or nowhere. `goodbyes` after each absence of 5 minutes or more.
    - E17: `starts --image cg-e17-done.exe` says when it has ended. Then `capture --experiment E17`
      once per line of its `windows.jsonl`, with that line's `fromMs` and `toMs`.
    - `order` when PE's script waits for one. Two codes go with each order, so one given within a
      minute of the last waits for them.
    - `starts --image cg-e15-done.exe` says that PE's startup task has finished the step that
      restarted it.
    - E15's step 4: `vpn create` and `vpn start`; port 1194 among A's script's ports on H1;
      `pe.ovpn` to PE by hand (`cmd /c "wsl.exe -d cg-lab -u root -e cat
      /root/cg-lab/secrets/vpn/pe.ovpn > <removable drive>\pe.ovpn"`); after it, `vpn remove`.

    An argument with a space, such as a reason, crosses `wsl.exe` whole with `-e` and not with
    `--`: `wsl.exe -d cg-lab -u root -e bash /root/cg-lab/kit/server/lab-server-response.sh ...`.
11. **The campaign's end:** `../h3/lab-web.sh stop`, `lab-s-admit.sh remove`, and A's script's
    remove on H1.

After a WSL2 restart, cg-lab's address and its default gateway change, and its firewall rules are
gone: Manuel runs A's script's apply again on H1, with cg-lab's new address; then, in cg-lab,
`lab-s-admit.sh apply` again and `status`, then `lab-server-response.sh vpn start` if the VPN ran;
then, if the web server ran, `web.address` set to the new address in the parameter file and
`../h3/lab-web.sh start` again. Until `lab-s-admit.sh apply` has run,
a stack that started with Docker is open to what reaches cg-lab's `eth0`: WSL2's NAT lets only H1
reach it, H1 itself (the gateway, admitted anyway) and, through A's port proxy, PE alone by H1's
firewall rule, which is the effective control from the hotspot.

### Moving files

`cg-lab`'s `/etc/wsl.conf` disables automount and interop: there is no `/mnt/c`, and H1's Windows
does not reach `\\wsl.localhost\cg-lab\`. Files cross as a tar stream through `wsl.exe`'s standard
input or output, which `cmd.exe` redirects, byte for byte, run by Manuel on H1's Windows, in
Windows PowerShell (`../README.md`, *Carrying the scripts to the lab*, which removes a former
kit first). Into cg-lab, the kit and the parameter file, root's and writable by root alone:

```powershell
cmd /c "wsl.exe -d cg-lab -u root -- sh -c ""mkdir -p /root/cg-lab && tar --no-same-owner -xf - -C /root/cg-lab && chmod -R go-w /root/cg-lab"" < C:\tmp\s<N>-lab\kit-s.tar"
```

Out of cg-lab, the evidence root, less the two keys of `lab-ca/`:

```powershell
cmd /c "wsl.exe -d cg-lab -u root -- tar -cf - -C <evidenceRoot> --exclude=lab-ca/ca.key --exclude=lab-ca/dashboard.key . > C:\tmp\s<N>-lab\evidence-s.tar"
```

## Order of use on H3

1. Preparation, on the home network, on the empty host: `lab-sizing.sh` (E1's sizing), then
   `lab-server-install.sh build`, so that the installation downloads nothing large (plan
   `:313-315`).
2. On the hotspot, once the domain exists and `../h3/lab-network.sh apply --phase hotspot` and
   `time --ntp dc` have run (`../h3/README.md`): `lab-server-install.sh install`. When Docker's
   restart lost the admission, it stops before the bundle is unpacked: run `apply` again, then
   `install`. Check the clients' addresses from PE and from a virtual machine
   (`install.md:240-259`), then run `lab-server-collect.sh --what logs`.
3. `lab-server-install.sh anchor`. For each installation: `token --for <endpoint>`, the
   endpoint's run, then `lab-evaluate.sh` and `lab-server-collect.sh` over its window.
4. E6: `lab-server-fault.sh` around the endpoint's steps, `admit-agent-ports` and
   `start-ingest` or `unpause-ingest` after each; `restore` after the experiment, or after a run
   that stopped between a fault and its undoing.
5. E14's second run (plan `:440-448`): `build` at the second commit with `--version 0.9.2`, then
   `upgrade --work <its folder> --newer-dir <a new directory>`, then `s.bundleDir` set to that
   directory in the parameter file.

## Limits in cg-lab

- **Not the supported deployment.** S runs on WSL2's kernel inside H1's Windows, not on bare
  metal (plan `:53-58`); each record says so.
- **The clients' addresses.** Every connection to S arrives from H1's port proxy, so ingest, the
  proxy and the audit log see cg-lab's default gateway, never PE's address; `install.md`'s check
  of the clients' addresses reads that path, not the bundle's, and `CG-LAB-ADMIT` cannot tell PE
  apart: H1's firewall rule admits PE alone (plan `:83-85`). Connections H1's Windows makes to
  cg-lab's address come from the same gateway.
- **E6's dropped ports.** H1's port proxy accepts PE's connection before it connects to S, so
  `drop-agent-ports` shows to the agent as a connection the proxy closes unanswered, not as one
  never accepted; E6's record names this lab's path.
- **WSL2's restarts.** cg-lab's address, its gateway and its firewall rules last until WSL2
  restarts (above), and `CG-LAB-ADMIT` until Docker restarts too. While it is missing, H1's
  firewall rule alone keeps the hotspot's other clients from S's ports. WSL2's distributions share
  its virtual machine, which is why `cg-ci` and Docker Desktop stop during a run.
- **IPv6** is not filtered: the bundle publishes on `0.0.0.0`, and WSL2's NAT gives cg-lab no
  inbound IPv6.
