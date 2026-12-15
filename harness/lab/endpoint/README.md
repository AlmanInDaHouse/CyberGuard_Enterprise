# The lab's Windows machines

The endpoint scripts of step 7's validation campaign
([validation-plan.md](../../../docs/product/validation-plan.md)): E2, E3, E5, E6 and E8 on V-2019,
V-10, V-11 and PE, and E3's trigger on DC (*Roles* `:54-71`). H3's side of the lab is in
[`../h3/`](../h3/), S's in `../server/`. None of these scripts is part of the product.

Each is Windows PowerShell 5.1 and runs elevated, from Windows PowerShell opened with *Run as
administrator* (`powershell -NoProfile -ExecutionPolicy Bypass -File <script> ...`), but for
`e2-access-probe.ps1` and the create phase of `e2-failure.ps1 -Case precreated-dir`, which run
unelevated, and `e3-system-run.ps1`, which runs as SYSTEM. Each refuses with exit code 3 unless
`-LabHost` names the machine it runs on and the lab marker `C:\cg-lab\lab-host.marker` exists.
Create the marker on each lab machine alone, once, elevated:
`New-Item -ItemType Directory C:\cg-lab; Set-Content C:\cg-lab\lab-host.marker $env:COMPUTERNAME`.
The guard runs before anything else, `-DryRun` included, so a dry run anywhere else is refused
too. `-DryRun` then prints each action and changes nothing: it writes no evidence, reads no state
and prompts for nothing. Exit codes: 0 done, 1 failed or the runbook said to stop, 2 usage,
3 refused. A reading that differs from the runbook is a result, recorded, not an exit code.

`e3-evaluate.ps1` is the exception: a reader of evidence that acts on no machine, it takes no
`-LabHost` and runs where the evidence is read, on the development host's copy of it.

## The evidence

Each run writes a folder of its own, `C:\cg-evidence\<experiment>\<UTC stamp>-<step>\` (the plan's
*The evidence*, `:253-274`), owned by Administrators with a protected DACL for SYSTEM and
Administrators, in UTF-8, every time in UTC:

- `run.log`, each line stamped; `results.jsonl`, each reading with what the runbook or the
  criterion expects and whether it matches; `notes.txt`, the operator's readings;
- `machine.json` (edition, build, UBR, Defender, the token's elevation and mandatory level) with
  `whoami /groups` and `w32tm /query /source` saved raw, and `clock-offset.json`, an SNTP reading
  of the clock's offset to `-TimeServer` (DC);
- `build.json`: `-Commit`, `-Tree` and the SHA-256 of the setup and of the installed
  `cg-agent.exe`;
- `cmd\`, each native command's output whole with its exit code; `burn\`, Burn's and the MSI's
  logs; `setup-<label>.json`, the setup's command, times, exit code and Burn's result lines;
- `system\`, the data directory read as SYSTEM through a one-off scheduled task: owners, DACLs,
  entries, `cert.pem`'s and `identity.json`'s SHA-256 and `identity.json`'s public fields
  (`key.dat` is never read);
- `state-<label>.json`, `service-<label>.json`, `events-<label>.json` and `agent-log-<label>.jsonl`:
  the service (CIM, the failure actions from the registry), the ETW session, the registered
  setups, Windows Installer's interrupted work, the Application and System entries by id, and the
  agent's log lines, read by opening and closing each file.

No script parses Windows' localized text: they read exit codes, CIM, the registry, entries by id
and the product's own ASCII lines. The token is typed at a prompt, written into `bootstrap.toml`
alone and removed after the setup. The failure paths and E8's interrupted runs write a token that
is no token (`cg-lab-not-a-token`), so that no real one is spent where none is needed. The plan names
`Tee-Object`'s UTF-16 logs; these files are UTF-8 instead.

## Scripts

| Script | What it does | Plan |
|---|---|---|
| `common.ps1` | Dot-sourced by the others, and changing nothing itself: the guard, the evidence, the runbook's blocks (the inputs' directory, the bootstrap file, the setup, Burn's lines, the custody verb's show and dry run, a change to `agent.toml`), the SYSTEM reading, the collector. | *The evidence* `:253-274`; P1.4 `:560-561` |
| `e2-runbook.ps1` | The endpoint runbook's steps (`-Step`): `install`, `check` (with `-Generate`, one event of each capture class), `audit`, `rerun`, `upgrade`, `downgrade`, `uninstall`, `reinstall`, `purge`, `custody`, `import-probe`, `note`, `collect`. | E2 `:301-343` |
| `e2-failure.ps1` | The failure paths (`-Case`): `anchor` (25), `http` (24), `bootstrap-acl` (23), `used-token` (42, the service's 3), `precreated-dir` (`-Phase create`, `check`, `cleanup`), `programdata-dacl` (#167, `-Variant inherited`, `protected`, `user-ace`). | E2 `:328-338`; E13 `:517` |
| `e2-access-probe.ps1` | install_ac_001's and install_ac_004's effective access of an unelevated token, the standard user's and the administrator's filtered one: each path and the service opened with one right at a time, nothing changed. | E2 `:340-343` |
| `e3-arm.ps1` | Prepares E3 on a clean endpoint: the inputs, the bootstrap file, the SYSTEM run's copy, and the trigger: a startup task (`-Trigger task`, a workgroup PE) or the GPO's script (`-Trigger gpo`); `-Disarm`. | E3 `:345-360`; *Licences* `:185-187` |
| `e3-system-run.ps1` | Runs once at the startup, as SYSTEM, with no one signed in: the setup, Burn's log (with `-BurnLog default`, where Burn writes it as SYSTEM), the agent's lines, the identity. | E3 `:350-354` |
| `e3-dc-gpo.ps1` | On DC: the GPO whose computer-startup script runs `e3-system-run.ps1` on one member (`-Action create`, `remove`, `show`). | E3 `:350-352` |
| `e3-evaluate.ps1` | Reads E3's evidence and ingest's log from S: the commit bounded by Burn's Configure line and the agent's first line, the first accepted heartbeat on S's clock, both clocks moved to DC's; PASS, FAIL or INCONCLUSIVE. | E3 `:355-360` |
| `e5-crash.ps1` | `-Step kills` (60, 120 and 300 s), `reset`, `stop`, and the permanent failures `config` (2), `identity` (5), `anchor` (6), `revoked`: no loop of restarts, no new enrollment. | E5 `:385-399` |
| `e6-ladder.ps1` | The reboot ladder: `reboot`, `shutdown-delivery`, `shutdown-enrollment`, `shutdown-retry`, `power-loss`, driven by the startup task `CG-Lab-E6-Resume`, which resumes after each restart; `-Mode Arm`, `Continue`, `Status`, `Disarm`. | E6 `:403-409`, `:417-418` |
| `e6-limits.ps1` | `-Case stall` (ingest paused: the stop's deadline, 12 and entry 1003), `log-fill` (the log's volume full: 13), `rotation` (one active file and five archives of 10 MiB). | E6 `:410-415`; #145 |
| `e8-interrupt.ps1` | `-Case install-poweroff`, `install-kill`, `upgrade-poweroff`, `upgrade-kill`, `low-disk`, each in `-Phase run`, `state` (what the next setup and the verb's show read) and `recover` (the runbook's way back). | E8 `:432-442` |

## Parameters

Every lab fact is a parameter; each script's header gives its usage.

- **The machine:** `-LabHost` (always), `-TimeServer` (DC's name, for the clock's offset),
  `-EvidenceRoot` (`C:\cg-evidence`), `-Dir` (the inputs' directory, `C:\CyberGuardSetup`).
- **The build:** `-Commit` and `-Tree` (full SHAs), `-Version` and `-OlderVersion` (`0.9.0`,
  `0.9.1`), `-SetupSource` and `-SetupSha256` (the setup on the endpoint and its line in
  `SHA256SUMS`), `-OlderSetupSha256`, `-AgentSha256` (the `cg-agent` asset's line),
  `-CgSetupSource` and `-CgSetupSha256` (the `cg-setup` asset, for the custody verb),
  `-CustodyDir` (`C:\CyberGuardCustody`).
- **The server:** `-Server` (a name of `CG_AGENT_SERVER_NAMES`), `-AnchorSource` (`server-ca.pem`),
  `-Fingerprint` (the recorded `sha256:` line, one or more).
- **E3's evaluator:** `-Evidence` (the `system-run` folder), `-IngestLog` (`docker compose logs
  --no-color --timestamps ingest`, saved on S), `-ServerOffsetMs` (DC minus S, from S's NTP
  client), `-ServerAgentsForHost` (the agents the dashboard lists for the host).
- **The operator's confirmations:** `-RevokedOnDashboard`, `-ServerPaused`, `-Disposable` (a
  checkpoint the case may fill), `-WithBootstrap`, `-RealToken`.
- **Times:** `-ObserveSeconds` (330, past the longest restart delay), `-SettleSeconds`,
  `-BootWaitSeconds`, `-WaitSeconds`, `-TriggerTimeoutSeconds`, `-PowerOffWaitSeconds`,
  `-TimeoutMinutes`, `-FailWaitSeconds`.

## Order

The plan's order (`:529-532`): E2 and E3 on V-11, then V-10, V-2019 and PE; then E5, E6 and E8
from the virtual machines' checkpoints (`../h3/lab-checkpoint.sh`), then E6's physical part on PE.

1. **E3 first**, on each machine from its clean checkpoint. On DC:
   `e3-dc-gpo.ps1 -Action create -Computer <member>`; on the member:
   `e3-arm.ps1 -Trigger gpo ... -Restart` (on a workgroup PE, `-Trigger task`), and no one signs
   in until the `system-run` folder holds `end.json`. Then on DC, `-Action remove`. On S, save
   ingest's log and S's clock offset; on the development host, `e3-evaluate.ps1`.
2. **E2 goes on** from that installation: `check -Generate`, `audit`, the access probe (as the
   standard user and as the administrator, unelevated, then `import-probe`), `rerun`, `custody`,
   `uninstall`, `reinstall`, `upgrade`, `downgrade`, `purge` and `install` with a new token. The
   failure paths each from the clean checkpoint.
3. **E5, E6, E8**, each case from the checkpoint the script's header names. The E6 ladder's
   `shutdown-enrollment` needs an agent that never enrolled: run it as a ladder of its own.

## Not read here

- The scripts run on no lab yet: each was parsed, its guard refused on the development host (3),
  and its pure parts were tested with fixtures. Their first real run is the lab's.
- `e3-dc-gpo.ps1` writes the GPO's script entry, extension list and version itself; where it
  fails, the header gives the same entry by hand in the Group Policy editor.
- A Start-menu shutdown on Windows 10 and 11 is hybrid and keeps the services' session: E6 uses
  `shutdown.exe /r` or `/s`, which stop the services.
- The server's half of each reading (ingest's lines, the dashboard's agents and events, pausing
  ingest, dropping the agents' ports) is S's and the operator's.
