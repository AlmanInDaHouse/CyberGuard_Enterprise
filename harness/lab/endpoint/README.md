# The lab's Windows endpoints

The endpoint scripts of step 7's validation campaign
([validation-plan.md](../../../docs/product/validation-plan.md), P1.4 to P1.7): E2, E3, E4, E5,
E6, E8 and E9 on V-2019, V-10, V-11 and PE; and the three later ones on PE, E15 (an isolated host),
E16 (what the agent says as it leaves) and E17 (its two ETW sessions under load). E13's agent on DC
is E2's installation and E3's timing run there, so E2's and E3's scripts also run on DC; E13's own scripts, E7, E10 and E11, and the
Group Policy objects DC applies, E3's trigger among them, are in [`../policy/`](../policy/). H3's
side of the lab is in [`../h3/`](../h3/), S's in [`../server/`](../server/), and E14's simulator
in [`../detection-sim/`](../detection-sim/) (P5). None of these scripts is part of the product.

In the lab of 2026-12-20 (the plan's section of that name) PE, on H2, is the one endpoint: a
workgroup computer whose user is a standard local user, reporting to S in `cg-lab` on H1 through
H1's port proxy. *The lab of 2026-12-20* below says which runs it takes there; the scripts of the
roles that lab lacks stay as they are, for debts #203 and #204.

The lab mark, the guard, the parameter file's keys, the enrollment token's exception and the exit
codes are the kit's, in [`../README.md`](../README.md).

Each script is Windows PowerShell 5.1 and runs elevated, from Windows PowerShell opened with *Run
as administrator* (`powershell -NoProfile -ExecutionPolicy Bypass -File <script> -ParameterFile
<file> ...`), but for `e2-access-probe.ps1`, the create phase of `e2-failure.ps1 -Case
precreated-dir` and `e4-wizard.ps1`'s `motw` and `run` steps, which run unelevated, and
`e3-system-run.ps1`, `e6-ladder.ps1 -Mode Resume`, `e15-isolation.ps1`'s `probe` and `resume` steps and
the `Run` modes of `e16-goodbyes.ps1` and `e17-sessions.ps1`, which run as SYSTEM at startup.

## The guard here

Before its first action, `-DryRun` included, every script exits with code 2 and one line on
standard error, `<experiment> <step>: refused: <reason>`, when the mark `C:\cg-lab\lab-host.json`
or the parameter file refuses the run (`../README.md`, *The guard*), and when the run's arguments
do not fit its step, the token is not elevated (or not SYSTEM, for the startup runs), the evidence
root lies outside the lab's folders or could be changed by another account (`../README.md`, *The
evidence*), or the run writes a real token and none was typed at the prompt. The development host
has no mark, so every script refuses there with the mark's reason (P1.7).

Each script runs on the roles the plan gives it, and refuses on the others:

| Script | Roles |
|---|---|
| `e2-runbook.ps1`, `e2-access-probe.ps1`, `e3-arm.ps1`, `e3-system-run.ps1` | V-2019, V-10, V-11, PE, and DC for E13 |
| `e2-failure.ps1` | V-2019, V-10, V-11, PE |
| `e4-wizard.ps1` | PE, V-2019 |
| `e5-crash.ps1 -Step kills`, `reset`, `stop`, `revoked` | V-10, V-11, V-2019, PE |
| `e5-crash.ps1 -Step config`, `identity`, `anchor` | V-10, V-11, V-2019 |
| `e6-limits.ps1 -Case stall`, `rotation` | V-10, V-11, V-2019, PE |
| `e6-limits.ps1 -Case log-fill` | V-10, V-11, V-2019, with `-Disposable` |
| `e6-ladder.ps1` | V-2019, V-10, V-11, PE |
| `e8-interrupt.ps1` | V-10, V-11 |
| `e9-copy.ps1` | V-11 (and its copy), PE |
| `e15-isolation.ps1`, `e16-goodbyes.ps1`, `e17-sessions.ps1` | PE |

The runs that break a machine's state on purpose, E5's refused configuration, unreadable identity
and other anchor, E6's filled log volume and E8, refuse on PE and DC (as E10, E11 and E13's WDAC
do in `../policy/`; the plan's note of 2026-12-20 in P1.6): the virtual machines' checkpoints are
their way back. `e5-crash.ps1` and `e6-limits.ps1` choose their roles per step
before the first action (their `$StepRoles` and `$CaseRoles`), and pass what a breaking step leaves
broken to `common.ps1`'s guard (`Enter-Lab -Breaks`), which refuses a mark naming PE or DC with
that reason, `<experiment> <step>: refused: the lab mark names PE: this run leaves the endpoint
broken on purpose (<what>) and runs on a disposable virtual machine alone, never on PE or DC`, as
`../policy/`'s `-Disposable` refuses. Their other steps leave the endpoint whole, the service
running again or, for `revoked`, a revoked agent that E2's purge removes, and take PE (the plan's
P6). The unelevated steps read the mark too, which the kit's mark admits (its folder is readable by
the machine's users).

## The parameter file

Each script takes its values from the machine's parameter file, `-ParameterFile`: a JSON object,
kept with the evidence (each run copies it into its folder as `parameters.json`), never
committed. [`lab-params.example.json`](lab-params.example.json) gives every key these scripts read,
with a value of the right form, and no other; `../README.md` says what each key is and which
script reads it. [`lab-params.example.pe.json`](lab-params.example.pe.json) is PE's, for the lab of
2026-12-20: every key but `otherCaSource` (E5's `anchor`, which refuses on PE). What the plan fixes
is a value: `timeServer` `time.windows.com` (the source PE and H1 share, as the lab has no DC), S's
name and ports, the runbook's directories, the two versions (the older, which E16 upgrades, and the
newer, which E15 and E17 then use), and `probeHost` and `probePort`, S's
name and HTTPS port, which H1's port proxy forwards, for the TCP connection of `e2-runbook.ps1
-Step check -Generate` in place of DC's LDAP port. What PE, its preparation checks or the build
gives is an angle-bracket placeholder, as `../policy/`'s and `../detection-sim/`'s examples write
them: as it stands the file names another machine, and the guard refuses it (2); with PE's name
alone, a placeholder left is refused for its form, but `editionId`'s, whose form is any text that
is not blank, and which each run records against the machine's. A script reads the keys its step
needs and refuses (2) before its first action when one is absent or of the wrong form. The
machine's one file may also hold `../policy/`'s and `../detection-sim/`'s keys, which these
scripts neither read nor check.

The enrollment token is the one value the file never holds. A step that writes a real token into
a bootstrap file reads it before its first action, at the runbook's own prompt (`Enrollment
token`, without echo, install.md's *Install with a bootstrap file*), so that the run asks for
nothing once it acts; nothing typed refuses (2), and so does what has not the server's 43 characters. The token is written into `bootstrap.toml` alone,
which the step removes after the setup, and each Burn and MSI log is read for it before it is
copied into the evidence: a log that holds it is not copied, and the reading is recorded
(install.md says no log holds it). The script's process holds the token until it exits, at the
run's end, as the runbook's PowerShell holds it until it is closed. The failure paths and E8's
interrupted runs write a token that is no token (`cg-lab-not-a-token`), so that no real one is
spent where none is needed; `bootstrap-acl`, whose file BUILTIN\Users can read by design, never
takes a real one.

## Runs

`-DryRun` runs the guard and the parameter file's checks, then prints each action and changes
nothing: it writes no evidence and prompts for nothing, and it reads what decides which action it
prints, a file's existence among them. Exit code 1 also covers the runbook saying to stop, a setup
that installed nothing in `e2-runbook.ps1 -Step install` among them; a
reading that differs from the runbook is a result, recorded, not an exit code.

The startup runs act with no one signed in, as SYSTEM, from copies in folders only SYSTEM and
Administrators can change, under the same guard:

- `e3-arm.ps1` copies `e3-system-run.ps1`, `common.ps1` and the parameter file (as
  `e3-params.json`) into the inputs' directory, writes `bootstrap.toml`, confirms the trigger (the
  task registered, or the GPO in gpresult's report) or else disarms at once and removes the token,
  and restarts the endpoint 30 s later. `e3-system-run.ps1` runs once, and on every exit removes
  the bootstrap file and the startup task. A run that never fires leaves the token in the
  protected bootstrap file until `e3-arm.ps1 -Disarm`.
- `e6-ladder.ps1 -Mode Arm` copies itself, `common.ps1` and the parameter file (as
  `e6-params.json`) into `<evidenceRoot>\e6\ladder\`, checks that no other account can change
  them, and registers `CG-Lab-E6-Resume`. Each `Resume` checks that the ladder's `state.json` names
  this machine before it acts.
- `e15-isolation.ps1`, `e16-goodbyes.ps1` and `e17-sessions.ps1` do the same in `e15\live\`,
  `e16\ladder\` and `e17\live\`, with tasks named `CG-Lab-E15-*`, `CG-Lab-E16-*` and
  `CG-Lab-E17-*`. A window that opens at each sign-in of the administrator who started them says what
  to do, one line at a time, and when to wait. Each has a way back, for a run that must be given up:
  `-Step restore` for E15, `-Mode Restore` for the other two. E15's waits for a startup task that is
  still at work, 30 minutes at most.

### What the operator brings

Into folders of `C:\cg-lab\`, which only SYSTEM and Administrators can change, with no space in a name:

- `C:\cg-lab\e15\`: one `rootfs*` file (an Alpine or Ubuntu root file system), `openvpn.msi` (OpenVPN
  community's installer) and `pe.ovpn`, which `../server/lab-server-response.sh vpn create` writes on S.
- `C:\cg-lab\e17\`: `node.exe`, and `measure\` with `lab-endpoint.mjs`, `ladder.json` and
  `generators\`, from [`services/ingest/bench/measure/`](../../../services/ingest/bench/measure/).

`common.ps1` is also dot-sourced by `../policy/e3-dc-gpo.ps1`, E3's trigger on DC, whose run these
scripts complete: the two folders travel together.

## What runs outside the lab

`e3-evaluate.ps1` is the analysis Claude Code runs where the logs come back, the development
host's `C:\tmp\` (*The evidence*), as P5.4's comparison runs there: it reads the files it is
given, runs no command, connects to nothing and changes nothing, prints its verdict, and writes it
only to `-Out` when given. It has no lab guard, as `../README.md` lists the kit's readers.

`endpoint.test.mjs` tests the guard and the parameter file's checks on the development host
(`node --test harness/lab/endpoint/endpoint.test.mjs`, Windows alone): it dot-sources `common.ps1`
in a Windows PowerShell of its own and calls its pure functions with fixtures, and runs each
script with `-DryRun`, which must refuse (2) with the mark's reason. It runs no script past its
guard. CI does not run it. `e15.test.mjs`, `e16.test.mjs` and `e17.test.mjs` do the same for their
scripts, over made-up lines, entries and counts, with whatever takes a computer away replaced.

## The evidence

Each run writes a folder of its own, `<evidenceRoot>\<experiment>\<UTC stamp>-<step>\` (the plan's
*The evidence*), the kit's Windows layout, which `../policy/`'s scripts write too (`../README.md`,
*The evidence*), in UTF-8, every time in UTC. `evidenceRoot` is a local path with a `cg-lab*`,
`cglab*` or `cg-evidence*` folder. An existing root is used only when no account but SYSTEM,
Administrators and TrustedInstaller can change it; an absent one is made owned by Administrators
(by SYSTEM, for the startup runs) with a protected DACL for SYSTEM and Administrators, and read
again once made. The run's folder inherits that DACL, and holds:

- `parameters.json`, the parameter file; `run.json`, the run, its arguments and the parameter
  file's SHA-256;
- `run.log`, each line stamped; `results.jsonl`, each reading with what the runbook or the
  criterion expects and whether it matches; `notes.txt`, the operator's readings;
- `machine.json` (edition, build, UBR, Defender, the token's elevation and mandatory level) with
  `whoami /groups` and `w32tm /query /source` saved raw, and `clock-offset.json`, an SNTP reading
  of the clock's offset to `timeServer` (DC; `time.windows.com` in the lab of 2026-12-20);
- `build.json`: `commit`, `tree` and the SHA-256 of the setup and of the installed
  `cg-agent.exe`;
- `cmd\`, each native command's output whole with its exit code; `burn\`, Burn's and the MSI's
  logs; `setup-<label>.json`, the setup's command, times, exit code and Burn's result lines;
- `system\`, the data directory read as SYSTEM through a one-off scheduled task: owners, DACLs,
  entries, `cert.pem`'s and `identity.json`'s SHA-256 and `identity.json`'s public fields
  (`key.dat` is never read);
- `state-<label>.json`, `service-<label>.json`, `events-<label>.json` and `agent-log-<label>.jsonl`:
  the service (CIM, the failure actions from the registry), the two ETW sessions, the registered
  setups, Windows Installer's interrupted work, the Application and System entries by id with the
  network's connections, and the agent's log lines, read by opening and closing each file.

The unelevated runs (`e2-access-probe.ps1`, `e2-failure.ps1`'s create phase, `e4-wizard.ps1`'s
`motw` and `run`) write under the user's `%TEMP%\cg-evidence`, which an elevated step copies in.
A write that a full volume refuses (E6's log-fill, E8's low disk) is kept in memory and written
once the fillers are removed; what still cannot be written is named at the exit.

No script parses Windows' localized text: they read exit codes, CIM, the registry, entries by id
and the product's own ASCII lines. The scripts write their files themselves, in UTF-8, each native
command's output whole under `cmd\`, not through `Tee-Object`, as the plan's note of 2026-12-16
says.

## Scripts

| Script | What it does | Plan |
|---|---|---|
| `common.ps1` | Dot-sourced by the others and by `../policy/e3-dc-gpo.ps1`, and changing nothing itself: the guard, the parameter file, the evidence, the runbook's blocks (the inputs' directory, the bootstrap file, the setup, Burn's lines, the logs read for the token, the custody verb's show and dry run, a change to `agent.toml`), the SYSTEM reading, the collector, and what E15, E16 and E17 share: the startup tasks, the operator's window, the power plan that stays awake, the sign to the server. | P1.5, P1.6; *The evidence* |
| `lab-params.example.json` | The parameter file's keys these scripts read, with values of their form. | P1.5 |
| `lab-params.example.pe.json` | PE's, for the lab of 2026-12-20: the same keys but `otherCaSource`, with a workgroup PE's time source and probe, and placeholders the guard refuses for what PE and the build give. | P1.5; P6 |
| `e2-runbook.ps1` | The endpoint runbook's steps (`-Step`): `install`, `check` (with `-Generate`, one event of each capture class), `audit`, `rerun`, `upgrade`, `downgrade`, `uninstall`, `reinstall`, `purge`, `custody`, `import-probe`, `note`, `collect`. `-Older` installs, runs again or removes the older of the parameter file's two builds. | E2 |
| `e2-failure.ps1` | The failure paths (`-Case`): `anchor` (25), `http` (24), `bootstrap-acl` (23), `used-token` (42, the service's 3), `precreated-dir` (`-Phase create`, `check`, `cleanup`), `programdata-dacl` (#167, `-Variant inherited`, `protected`, `user-ace`). | E2; E13 |
| `e2-access-probe.ps1` | install_ac_001's and install_ac_004's effective access of an unelevated token, the standard user's and the administrator's filtered one: each path and the service opened with one right at a time, nothing changed. | E2 |
| `e3-arm.ps1` | Prepares E3 on a clean endpoint: the inputs, the bootstrap file, the SYSTEM run's copies, and the trigger: a startup task (`-Trigger task`, a workgroup PE) or the GPO's script (`-Trigger gpo`, made by `../policy/e3-dc-gpo.ps1`); then the restart; `-Disarm`. | E3; *Licences* |
| `e3-system-run.ps1` | Runs once at the startup, as SYSTEM, with no one signed in: the setup, Burn's log (with `-BurnLog default`, where Burn writes it as SYSTEM), the agent's lines, the identity. | E3 |
| `e3-evaluate.ps1` | Reads E3's evidence (or E4's `collect`), ingest's log and `lab-evaluate.sh`'s agents for the host: the commit bounded by Burn's Configure line and the agent's first line, the first accepted heartbeat on S's clock, both clocks moved to the time server's (DC's, or `time.windows.com` in the lab of 2026-12-20); PASS, FAIL or INCONCLUSIVE. | E3; E4 |
| `e4-wizard.ps1` | `-Step motw` (the Mark of the Web and the file's other streams), `run` (the setup started from the desktop with its window, per `-Scenario`: its exit code, its processes' lifetimes and whether `cg-setup.exe` was among them, Burn's logs), `collect` (elevated: the run's records with the agent's log and identity, for `e3-evaluate.ps1`), `note`. | E4 |
| `e5-crash.ps1` | `-Step kills` (60, 120 and 300 s), `reset`, `stop`, and the permanent failures `config` (2), `identity` (5), `anchor` (6), `revoked`: no loop of restarts, no new enrollment. Roles per step: `config`, `identity` and `anchor` refuse on PE and DC. | E5 |
| `e6-ladder.ps1` | The reboot ladder: `reboot`, `shutdown-delivery`, `shutdown-enrollment`, `shutdown-retry`, `power-loss`, driven by the startup task `CG-Lab-E6-Resume`, which resumes after each restart; `-Mode Arm`, `Continue`, `Status`, `Disarm`. | E6 |
| `e6-limits.ps1` | `-Case stall` (ingest paused: the stop's deadline, 12 and entry 1003, when `request_timeout_seconds` is 58 or more; a normal stop with the default, 10), `log-fill` (the log's volume full: 13), `rotation` (one active file and five archives of 10 MiB; the former `agent.toml`, kept in the run's folder as `agent.toml.former`, written back on every exit). Roles per case: `log-fill` refuses on PE and DC. | E6; #145 |
| `e8-interrupt.ps1` | `-Case install-poweroff`, `install-kill`, `upgrade-poweroff`, `upgrade-kill`, `low-disk`, each in `-Phase run`, `state` (what the next setup and the verb's show read) and `recover` (the runbook's way back); only the transaction's `msiexec.exe` processes are suspended or killed. | E8 |
| `e9-copy.ps1` | `-Step read` on each copy (`-Label original`, `copy`: the identity, the MAC addresses, the heartbeats by the server's answer), `bitlocker` (the volume's encryption and the TPM protector), `note`. | E9 |
| `e15-isolation.ps1` | An isolated host, one `-Step` at a time: `prepare` (the baseline), `isolated`, `reboot`, `released`, `vpn`, `wsl`, `wsl-back`, `uninstall`, `msiexec`, `by-hand`, `restore`. WSL alone, as SPEC-037's Amendment 2026-12-26 reads it, is `prepare`, `wsl`, `wsl-back`, `vpn`, `uninstall`, `msiexec`, `by-hand`, `restore`, some 40 minutes with two restarts: a distribution with mirrored networking stays from `wsl` on, and the later steps read it before each order, while isolated and after each end. It ends WSL for every user of PE, and writes `.wslconfig` until `restore`. A probe that is not the agent says each second what PE reaches and what reaches it, and keeps PE awake while it runs. It needs the parameter file's `version` installed, so it runs after E16's upgrade; the orders are S's (`../server/lab-server-response.sh order`) and the other machine is [`../peer/e15-peer.mjs`](../peer/). | E15 (SPEC-037) |
| `e16-goodbyes.ps1` | One ladder of fifteen leavings, some of them by hand: the upgrade, the Start menu's *Shut down* with fast startup on and off, `shutdown /s`, a power cut, a restart, `shutdown /s` and both *Shut down* again with the server unreachable, hibernation, sleep, a restart, the network cut, `sc stop` and the agent killed. For each, what the service was told, its last request, the time it took and its return. It needs `olderVersion` installed; `-Leavings` repeats some; `-Mode Restore` gives it up. | E16 (SPEC-036); E6 again (#207, install_ac_020) |
| `e17-sessions.ps1` | What each of the agent's two ETW sessions loses with the ladder of E12's instrument, then under a steady load across a sleep and across a restart, some 35 minutes with nobody there. It leaves each window in milliseconds for S's `capture`. Its last line says how many readings are not as expected, a load that made nothing among them, and which `-Parts` repeat them. `-AfterE16`, armed before E16, begins by itself when E16 ends, and stops if E16 stops; `-Mode Restore` gives it up. | SPEC-021, *Risks* |
| `e15.test.mjs`, `e16.test.mjs`, `e17.test.mjs` | Those three scripts' readings and order, on the development host. | P1.7 |
| `endpoint.test.mjs` | The guard's and the parameter file's tests, and those of the readings that need no lab, on the development host. | P1.7 |

## Order

The plan's order (*The order of the campaign*): E2 and E3 on V-11, then V-10, V-2019 and PE; E4 on
PE and V-2019; then E5, E6 and E8 from the virtual machines' checkpoints
(`../h3/lab-checkpoint.sh`), then E6's physical part on PE; then E9 and E13.

1. **E3 first**, on each machine from its clean checkpoint. On DC:
   `../policy/e3-dc-gpo.ps1 -Action create -Computer <member>`; on the member:
   `e3-arm.ps1 -Trigger gpo` (on a workgroup PE, `-Trigger task`), which restarts it, and no one
   signs in until the `system-run` folder holds `end.json`. Then on DC, `-Action remove`. On S,
   save ingest's log, `lab-evaluate.sh --hostname`'s evaluation and S's clock offset; on the
   development host, `e3-evaluate.ps1`.
2. **E2 goes on** from that installation: `check -Generate`, `audit`, the access probe (as the
   standard user and as the administrator, unelevated, then `import-probe`), `rerun`, `custody`,
   `uninstall`, `reinstall`, `upgrade`, `downgrade`, `purge` and `install` with a new token. The
   failure paths each from the clean checkpoint.
3. **E4** on PE and V-2019: `motw`, then `run` once per scenario from a clean state, `collect`
   after an `install`, and `note` for what the eye reads.
4. **E5, E6, E8**, each case from the checkpoint the script's header names. The E6 ladder's
   `shutdown-enrollment` needs an agent that never enrolled: run it as a ladder of its own.
5. **E9**: `read` on V-11 before the copy, then on each copy, `bitlocker` on PE.

## The lab of 2026-12-20

PE is the one endpoint, marked `PE` in `C:\cg-lab\lab-host.json`, its parameter file written from
[`lab-params.example.pe.json`](lab-params.example.pe.json) and its preparation checks. The plan's
order for this lab (*The order of the campaign in this lab*, step 5), with this folder's runs:

1. **E2's failure paths but the used token**, before any enrollment: `e2-failure.ps1 -Case
   anchor`, `http`, `bootstrap-acl`, `precreated-dir` and `programdata-dacl`, the last without
   `-RealToken`, so that no enrollment comes before E3's. Each runs on a PE where the agent never
   ran, which the script checks first. PE has no checkpoint: where a case leaves the product
   installed (its note says so), the purge is the way back, an agent that never enrolled (*Not
   read here*).
2. **E3**: `e3-arm.ps1 -Trigger task` (the startup task as SYSTEM, the workgroup case of
   *Licences*; no GPO, no DC), and `e3-system-run.ps1` at the startup: PE's first enrollment, with
   the token typed at `e3-arm.ps1`'s prompt. Its agent, A1 here, is the one agent S lists for PE's
   host name. `timeServer` is `time.windows.com`. The endpoint's side, `-EndpointOffsetMs` when it
   is not given, is `e3-system-run.ps1`'s SNTP reading of `timeServer` (`clock-offset.json` and
   `clock-offset-after.json`), which needs PE to resolve that name and reach its UDP port 123
   through the hotspot; a reading that gets no answer is recorded, and `e3-evaluate.ps1` then
   counts `-ClockToleranceMs`. `-ServerOffsetMs` is (time server - S): in `cg-lab`, H1's SNTP
   offset to the time server plus H1's clock minus `cg-lab`'s, read through `wsl.exe` between two
   readings of H1's clock; the session's run script on H1 prints it before and after each E3 run.
3. **E14** (`../detection-sim/`) and **E7** (`../policy/`), on A1.
4. **E5 but the revoked agent**: `e5-crash.ps1 -Step kills`, `stop`, and `reset` a day (86400 s)
   after the last failure the kills left, on A1.
5. **E6 but the shutdown during enrollment**: `e6-ladder.ps1 -Mode Arm -Steps
   reboot,shutdown-delivery,shutdown-retry,power-loss`, whose readings check that A1's ID and key
   are kept; `e6-limits.ps1 -Case stall` (`-Phase run`, then `restart` once ingest runs again),
   with `request_timeout_seconds` under `[heartbeat]` set to 90 before it and taken out after
   it, since with the default the deadline #145 asks about never expires; and `-Case rotation`,
   whose six files of
   10 MiB an idle endpoint does not fill (about 72 KiB an hour at `debug` on PE, some 35 days):
   give it work to log.
6. **E12** and **E13's sleep and resume** (`../policy/`), then **E9**: `e9-copy.ps1 -Step
   bitlocker` and `note` for the boot from external media, on A1.
7. **The rest of E2** on A1 (`e2-runbook.ps1`, *Order* step 2 above, up to its purge):
   `reinstall` reuses A1's identity (install_ac_012), and the upgrade and the downgrade keep it.
   Then **E5's revoked agent**: A1 revoked on the dashboard, `e5-crash.ps1 -Step revoked`; then
   **E2's purge**, `e2-runbook.ps1 -Step purge -RevokedOnDashboard`, which removes it. PE is
   unenrolled from here on, and no later run reads A1 but S's list for PE's host name, where it
   stays, revoked.
8. **On the unenrolled PE, E2's used token**: `e2-failure.ps1 -Case used-token`, with E3's token,
   spent (by this PE before its purge, in place of another endpoint's), typed at the prompt. The
   server refuses it at the enrollment, the service stops with 3 and the setup ends 42: no agent
   ID is written, and S lists no new agent. The product stays installed with a configuration
   that never enrolled, and is purged.
9. **Then E6's shutdown during enrollment**, as a ladder of its own: ingest stopped on S
   (`docker compose stop ingest`), `e2-runbook.ps1 -Step install` with a new token while it is
   stopped (the setup ends 44, the agent enrolling with no identity), then `e6-ladder.ps1 -Mode
   Arm -Steps shutdown-enrollment`, whose readings after the boot find no identity. In this lab
   the agent is purged before ingest starts again, so that it never enrolls and S never lists it;
   its token, never spent, expires (one use, 15 minutes: install.md :416) or, issued for several
   uses, is withdrawn on the dashboard's tokens page (:340). The ladder's own line, that one
   enrollment follows once ingest starts, is the plan's lab's.
10. **E4** (`e4-wizard.ps1`) from a clean, unenrolled PE, ingest running. Each of its
    installations that enrolls gives PE a new agent ID, its own; `-Step collect` reads it, and
    `e3-evaluate.ps1 -AgentId` names it, since S's list for PE's host name holds A1, revoked,
    beside it.

What waits for a disposable machine, debt #204: `e5-crash.ps1`'s `config`, `identity` and
`anchor`, `e6-limits.ps1 -Case log-fill` and all of `e8-interrupt.ps1`, each of which refuses on
PE, and on DC, with its reason; and `e9-copy.ps1 -Step read` on a clone (with #170), which the
campaign does not run on PE, since there is no clone to read. What waits for a domain,
debt #203: `e3-arm.ps1 -Trigger gpo` with `../policy/e3-dc-gpo.ps1`, the audit policy a Group
Policy object applies, and E13's agent on DC. Those runs keep their roles and are unchanged, for
the lab that has those machines.

## E15, E16 and E17, in one session

PE again, with a server built again, and a parameter file that names both builds. The order matters:

1. `e2-runbook.ps1 -Step install -Older`: the older build, with the server's command key.
2. `e17-sessions.ps1 -AfterE16`, which waits, and then `e16-goodbyes.ps1`. E16's first leaving is the
   upgrade to the newer build; its last half hour and the whole of E17, which begins when it ends,
   need nobody there. If E16 stops, E17 stops too: to repeat what is left of E16 with E17 after it,
   arm `e17-sessions.ps1 -AfterE16` again first. Read both windows' last lines, and repeat what
   failed, before the next step.
3. `e15-isolation.ps1`, step by step, on the newer build: `prepare`, `uninstall` and `msiexec` refuse on
   another one. It comes last since `prepare` installs WSL, whose hypervisor would be under the
   sleeps and the load of the other two.

## Not read here

- The scripts of E15, E16 and E17 have run on no lab yet. Each was parsed, and each refused on the
  development host with the mark's reason (2); `endpoint.test.mjs` keeps both checks. Their first
  real run is the lab's.
- A Start-menu shutdown on Windows 10 and 11 is hybrid and keeps the services' session: E6 uses
  `shutdown.exe /r` or `/s`, which stop the services, and E16 reads the menu's, with fast startup
  on and off.
- The server's half of each reading (ingest's lines, the dashboard's agents and events, pausing
  ingest, dropping the agents' ports) is S's and the operator's.
- The purge of an agent that never enrolled: `e2-runbook.ps1 -Step purge` asks `-RevokedOnDashboard`
  and records the note that the operator revoked the agent, but S lists no such agent and there is
  nothing to revoke. Until the step has a form for it, the operator passes the switch and records,
  with `e2-runbook.ps1 -Step note -Text`, that S listed no agent for the configuration purged.
