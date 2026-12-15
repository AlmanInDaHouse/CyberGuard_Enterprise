# Detection simulator (E14)

E14 shows, on a clean lab endpoint whose agent the setup installed and which reports to S, that
each rule of [`rules/windows/`](../../../rules/windows/) fires on a real process and becomes an
alert and an incident the analyst sees on the dashboard. It also collects a false-positive corpus:
an hour of ordinary use, with the alerts of each rule counted in that hour.

It is E14 of the plan's *The experiments* (`docs/product/validation-plan.md:276`), added with this
kit. It runs in the lab the plan describes (*Roles*, `:52-80`), against the build under test
(`:231-251`), and records its evidence as *The evidence* says (`:253-274`). The triggers
reproduce [`harness/scenarios/`](../../scenarios/) SC001 and SC011 to SC019 with real processes.
These scripts are not part of the product.

## Files

| File | Runs on | What it does | What it writes |
|---|---|---|---|
| `simulate.ps1` | A lab endpoint: Windows PowerShell 5.1, 64-bit, elevated, in the administrator's desktop session | `-Mode Triggers` runs one benign trigger per entry of its table, one at a time, a pause apart. `-Mode Benign` runs an hour of ordinary use. `-Mode Cleanup` removes what an interrupted run left. | Under `C:\cg-evidence\e14\<run>\`: `machine.json`, `whoami-groups.csv`, `w32tm-source.txt`, `triggers.json` or `benign.json`, `manifest.txt`, `simulate.log`, `cleanup.txt` and `export-command.txt` |
| `export-detections.sh` | S, as the account that runs the bundle's Docker Compose | Reads the agent's alerts in the run's window, their incidents and playbook executions from Postgres, and the agent's process launches from ClickHouse, both read-only | Under `--evidence`: `detections.jsonl`, `launches.jsonl`, `ingest.log`, `export.json` and `export.log` |
| `verify.mjs` | Wherever the files are: S, the operator's workstation, or the development host reading the evidence back (`validation-plan.md:265-270`); Node.js 22, no package | Matches each trigger to the alert that cites its own process, and that alert to its incident. For a benign run, it counts each rule's alerts in the hour, by the activity that caused each. | The report on standard output, and as JSON with `--out` |
| `verify.test.mjs` | The development host: `node --test harness/lab/detection-sim/verify.test.mjs` | Tests the verifier on synthetic records, and checks that every rule of `rules/windows/` has a trigger and every trigger names a rule of it | Nothing |

Every script times its evidence in UTC. No script parses a Windows command's localized output. The
facts come from CIM objects, the registry, .NET and exit codes, and the raw outputs of `whoami`
and `w32tm` are kept beside them.

## The guard

`simulate.ps1` and `export-detections.sh` refuse with exit code 3 unless two things hold, and
they check this before anything else, `-DryRun`, `--dry-run` and `-List` included:

- `-LabHost` (`--lab-host` on S) equals the machine's name: `$env:COMPUTERNAME` on Windows,
  `uname -n` on S;
- the lab marker exists: `C:\cg-lab\lab-host.marker` on Windows, `/etc/cg-lab-host` on S.

The development host has neither marker, so neither script can act on it. `-DryRun` and
`--dry-run` print each action and change nothing. They write no evidence and wait for nothing.

`verify.mjs` has no guard. It reads only the files it is given and writes only `--out`. It runs
no command and connects to nothing, so it cannot act on a host.

## Parameters

`simulate.ps1`. Each value that the lab day fixes is a parameter:

| Parameter | Default | Meaning |
|---|---|---|
| `-LabHost` | none | This machine's name, for the guard |
| `-Mode` | `Triggers` | `Triggers`, `Benign` or `Cleanup` |
| `-CommitSha` | none | The build's full commit SHA, recorded (`validation-plan.md:233-234`) |
| `-ReleaseVersion` | none | The dry-run version installed, `0.9.0` or `0.9.1` (`:235-240`) |
| `-Select` | every entry | Trigger ids or rule ids for `Triggers`; activity ids or groups (`admin`, `office`, `gui`) for `Benign`; separated by commas |
| `-PauseSeconds` | `60` | The pause between two triggers |
| `-AgentId` | read from the agent's log | The agent's id. Otherwise the last `enrollment response received` or `agent identity ready` line gives it (`docs/operations/install.md:683-688`) |
| `-Minutes`, `-IntervalSeconds`, `-DwellSeconds`, `-Seed` | `60`, `30`, `15`, `14` | The benign hour: its length, the wait between two activities, how long a window stays open, and the order's seed |
| `-RunId` | none | `Cleanup`'s run: `e14-<yyyyMMdd>T<HHmmss>Z`, its evidence folder's name |
| `-ServerLabHost`, `-BundleDir` | placeholders | S's name and the bundle's directory, which go into the printed export command |
| `-EvidenceRoot` | `C:\cg-evidence` | The evidence folder (`validation-plan.md:265-267`) |
| `-List` | | Prints the selected entries and exits |
| `-DryRun` | | Prints each action and changes nothing |

`export-detections.sh` takes `--lab-host`, `--project-dir` (the bundle's directory), `--agent-id`,
`--from` and `--to` (milliseconds since the epoch on the endpoint's clock), `--evidence` (a new
or empty folder) and `--dry-run`. `simulate.ps1` prints the full line and writes it to
`export-command.txt`. That line widens the run's window by 300 s on each side.

`verify.mjs` takes `--record` (`triggers.json` or `benign.json`), `--export` (the folder from S),
`--rules-dir` (`rules/windows`, which makes a rule with no trigger show as `NOT_EXERCISED`),
`--skew-ms` (default 2000, the margin around each trigger's window) and `--out` (a new file).

## The triggers

Each trigger is a benign reproduction of the process chain its rule matches. Every executable it
runs is one of two things:

- one of Windows' own System32 binaries, run where Windows installed it;
- a copy of `hostname.exe` or `cmd.exe`, renamed and checked by its SHA-256 against System32's
  before it runs.

A copy of `hostname.exe` prints the host's name and exits. A parent is a stand-in: a copy of
`cmd.exe` renamed after the parent, as the detect_ac_001 marquee builds its `winword.exe`
(`services/ingest/test/detect-ac-001-marquee.test.ts:225-239`). The stand-in runs with
`/d /c "<child>" <arguments>`: it starts the child, waits for it and exits. So the parent's
Launch comes before the child's, and its Terminate after, which SPEC-016's termination check
needs (`docs/specs/SPEC-016-detection-rule-set-v1.md:378`).

| Trigger | Rule | The chain | Where | Scenario |
|---|---|---|---|---|
| `office_spawns_script_host` | `rule.office_spawns_script_host` | `winword.exe` stand-in > System32's `powershell.exe -Command exit 0` | the run's folder | SC001 |
| `office_spawns_lolbin` | `rule.office_spawns_lolbin` | `excel.exe` stand-in > System32's `curl.exe --version` | the run's folder | SC011 |
| `script_host_spawns_powershell` | `rule.script_host_spawns_powershell` | System32's `cscript.exe` runs a two-line JScript > `powershell.exe -Command exit 0` | the run's folder | SC012 |
| `staged_payload_execution` | `rule.staged_payload_execution` | `winword.exe` stand-in > `cg-lab-staged.exe` | the child in the user's `%LOCALAPPDATA%\Temp` | SC013 |
| `staged_payload_execution.outlook_cache` | `rule.staged_payload_execution` | `cg-lab-attachment.exe` | a `Content.Outlook` folder in the run's folder | the attachment-cache branch |
| `deceptive_executable_name` | `rule.deceptive_executable_name` | `cg-lab-invoice.pdf.exe` | the run's folder | SC014 |
| `deceptive_executable_name.screensaver` | `rule.deceptive_executable_name` | `cg-lab-screen.scr` | the run's folder | the `.scr` branch |
| `deceptive_executable_name.right_to_left` | `rule.deceptive_executable_name` | `cg-lab-` U+202E `fdp.exe` | the run's folder | the U+202E branch |
| `system_binary_masquerading` | `rule.system_binary_masquerading` | `svchost.exe` | the run's folder | SC015 |
| `exec_from_suspicious_folder` | `rule.exec_from_suspicious_folder` | `cg-lab-update.exe` | `%PUBLIC%` | SC016 |
| `exec_from_startup_folder` | `rule.exec_from_startup_folder` | `cg-lab-helper.exe` | the user's Start Menu Startup folder | SC017 |
| `psexec_like_service` | `rule.psexec_like_service` | `PSEXESVC.exe`, a plain process, no service | the run's folder | SC018 |
| `psexec_like_service.paexec` | `rule.psexec_like_service` | `PAExec-cglab.exe` | the run's folder | the `paexec-` branch |
| `credential_theft_tool` | `rule.credential_theft_tool` | `mimikatz.exe`, a copy of `hostname.exe` | the run's folder | SC019 |

The run's folder is `C:\cg-lab\cg-lab-sim-<run>`. In Temp, Public and Startup, the copies go into
a folder of the same name. Every one of these folders is made with a protected DACL that admits
Administrators and SYSTEM alone, by SID. So no standard user can place or replace a file there that
the elevated script then runs. In Startup, the copy sits in a subfolder of the run's folder, not in
the Startup folder itself, and it is removed right after it runs. Each path is listed in
`manifest.txt` before it is made. Each trigger's copies are removed after the trigger, and the
run's folders at the end of the run. `-Mode Cleanup -RunId <run>` removes what an interrupted run
left. It refuses (3) a manifest that names a path outside the run's folders.

Each trigger's process name is its own. Ingest's dedup key is the agent, the rule, the process
name and a 300 s bucket (`services/ingest/src/detect/alerts.ts:12`, `:30-33`), so two triggers of
one rule each write an alert. For the same reason, a run waits until 300 s have passed since the
end of the latest run recorded under the evidence root.

Each trigger records its UTC start and end, the pid of the process the script started, its exit
code, and its process tree from `Win32_ProcessStartTrace`. The verifier uses all of these.

**A new rule** takes one entry in `$Triggers` at the top of `simulate.ps1`. The table's header
explains the fields. `verify.test.mjs` fails until every rule of `rules/windows/` has an entry.

### What a run raises on S

Incidents group a run's alerts by tactic set within a 1800 s window
(`services/ingest/src/detect/incidents.ts:30-41`, `types.ts:22`). The ten rules carry six tactic
sets, so one run makes six incidents, or more when it crosses a 30-minute boundary, each holding
one or more alerts. An incident created with severity 4 or more runs
`pb_high_severity_containment` once. That playbook records the agent's isolation in dry-run, and
nothing reaches the endpoint. It also sends an email when notification is configured
(`playbooks/pb_high_severity_containment.yml:1-3`). The verifier reports each playbook
execution's steps.

## The procedure

On each endpoint, after E3 on that endpoint, from a checkpoint (VMs) or after E2 (PE). The agent
must be installed by the setup, enrolled and reporting to S. Defender's real-time protection is on
as Windows installs it (`validation-plan.md:69-71`).

1. Copy `simulate.ps1` to the endpoint, by the removable drive (`validation-plan.md:267-270`).
   Copy `export-detections.sh` to S.
2. On the endpoint, in an elevated 64-bit Windows PowerShell, run a dry run first:

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\simulate.ps1 -LabHost <name> -CommitSha <sha> -ReleaseVersion 0.9.1 -DryRun
   ```

3. Then run it, without `-DryRun`, adding `-ServerLabHost <S> -BundleDir <dir>` so that the
   printed export line is complete. It takes about 15 minutes with the default pause. At its end,
   it prints the record's path and the line to run on S.
4. Wait 2 minutes or more, so that the agent has delivered and the detection driver has run (its
   poll interval is 5 s by default, `docs/operations/configuration.md:161`). Then run the printed
   line on S.
5. Bring `triggers.json` and the export folder to the operator's workstation, or to the
   development host, and run:

   ```sh
   node verify.mjs --record triggers.json --export <export folder> --rules-dir rules/windows --out report.json
   ```

   The run passes when the report ends `verdict: ALL FIRED` with exit code 0. Every trigger must
   be `FIRED` (an alert citing the trigger's own process, held by an incident), and every rule of
   the set must be exercised.
6. **The analyst's view.** An analyst signs in to the dashboard, opens **Alerts**, then opens
   each incident at the `dashboard:` paths the report lists (`/incidents/<id>`). The record notes
   what each page shows.
7. **Cleanup.** `cleanup.txt` lists no `LEFT BEHIND` line. If it does, run
   `simulate.ps1 -Mode Cleanup -RunId <run>`.
8. **Optional.** The analyst resolves E14's incidents. A resolved incident takes no new alert, so
   the next run opens incidents of its own.

What each verdict means:

| Verdict | Meaning |
|---|---|
| `FIRED` | An alert of the rule cites the trigger's own process, and an incident holds that alert. |
| `FIRED_NO_INCIDENT` | The alert is there, but no incident holds it. |
| `FIRED_BY_WINDOW` | An alert of the rule fell in the trigger's window, but `launches.jsonl` was absent, so its process was not checked. |
| `DEDUPLICATED` | The process was captured, but an alert with the same dedup key stands for it. |
| `NOT_FIRED` | The process was captured, or its capture is unknown, and no alert cites it. This is a detection gap. |
| `NOT_CAPTURED` | The process is not in `cges_events`. This is a capture or delivery gap. |
| `NOT_TRIGGERED` | `simulate.ps1` could not run the trigger. The record gives the error, for example a copy that Defender blocked. |

`also fired` lists alerts of other rules on the trigger's own processes. No such alert is expected.

## The benign hour

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\simulate.ps1 -LabHost <name> -CommitSha <sha> -ReleaseVersion 0.9.1 -Mode Benign -Minutes 60
```

It runs 40 activities in a shuffled order, 30 s apart, until the hour has passed. Each is
recorded with its UTC times, its pid and its process tree:

- **Common admin commands**, hidden: `ipconfig`, `whoami`, `systeminfo`, `tasklist`, `netstat`,
  `sc`, `schtasks`, `gpresult`, `w32tm`, `certutil -hashfile`, `reg query`, `findstr`, `robocopy`,
  `tar`, `wevtutil`, `fsutil`, `icacls`, a PowerShell query, a batch file and a VBScript
  inventory under `cscript`, among others.
- **Office-like stand-ins**: copies of `cmd.exe` named `winword.exe`, `excel.exe` and
  `powerpnt.exe` that do a document's ordinary work. They read a file, sort a CSV, open a folder
  and open a CSV in Notepad. None starts a script host or a listed binary.
- **Folders and windows**: Explorer on the run's documents, Program Files and System32; Notepad,
  Character Map, the Services, Computer Management and Event Viewer consoles, Task Manager, and
  the Date and Time control panel. Each is shown for 15 s and then closed. The script stops the
  processes the activity started and the named programs that started since, and closes the folder
  windows through the shell. A window the shell does not let the elevated script close stays
  open, and the record's `windows_closed` says which ones it closed.

Then, after 2 minutes or more, run the printed export on S, and run `verify.mjs` on the
`benign.json` record. For each rule, the report gives:

- the alerts in the hour, and the incidents that hold them;
- under `activities`, the alerts the run's own activities caused, which are the rule set's false
  positives on ordinary use;
- under `background`, the alerts from the endpoint's other processes in the hour;
- under `unknown`, the alerts whose source event is not in the export.

The hour is a corpus to read, so its exit code is 0 once the report is made. E12's hour of an
ordinary user's work on PE (`validation-plan.md:493-494`) is a human's, not this script's.

## Why the database, not the api

The verifier reads alerts and incidents from S's Postgres and ClickHouse through
`docker compose exec`, not from the api. The reason is that this way needs no secret on a command
line:

- **The api needs an analyst's session.** A login takes the user's password and a TOTP code
  (`services/api/src/auth/schemas.ts:44`). The api publishes no port, and is reached only through
  the dashboard (`docs/operations/forensic-verification.md:62`). A script would hold an
  analyst's password and a TOTP secret or code, and a session cookie, and would pass them on its
  command line or keep them in a file.
- **The database reads run as the api's own runtime roles.** Each password comes from its own
  container's environment, inside the container, as the bundle's own operations read it
  (`docs/operations/forensic-verification.md:71`). Nothing is typed, and no password is in a
  process's arguments on S.
  - Postgres: `cg_api` reads ingest's alerts, incidents and playbook executions through
    `cg_incident_reader` (`deploy/docker/postgres/10-roles.sh:26-27`,
    `services/ingest/src/db/migrations/0009_runtime_grants.ts:29-31`), and the agents' columns the
    dashboard reads (`0011_dashboard_rights.ts:120`). Its password is `CG_PG_API_PASSWORD`
    (`deploy/docker/docker-compose.yml:248`). Each read runs in a read-only transaction
    (`default_transaction_read_only`), with `TimeZone` UTC and a 120 s statement timeout.
  - ClickHouse: `cg_api` has `readonly = 2`, SELECT on `cges_events`, and process rows alone
    (`deploy/docker/clickhouse/initdb/10-users.sh:10`, `:24-26`). Process rows are all the
    triggers need. Its password is `CG_CH_API_PASSWORD` (`docker-compose.yml:273`), read by
    `clickhouse-client` from `CLICKHOUSE_USER` and `CLICKHOUSE_PASSWORD`. A `readonly = 2` user
    cannot pass `--readonly`, so the script passes none.
- **The api's view is still checked.** The dashboard shows the same rows through the api, and the
  analyst opens them there (step 6).
- **What this costs.** The account on S must be able to run Docker, which is root-equivalent; it
  is the account that runs the bundle anyway. `cg_api` can also change an alert's or an incident's
  status, which the read-only transaction closes for these reads. No dedicated read-only role
  exists in the bundle, and adding one would change the deployment.

## Safety

- **What `simulate.ps1` never does.** It runs no offensive tool and no payload. It never touches
  Microsoft Defender or its settings. It installs no service and no scheduled task. It never
  changes the agent or its files.
- **Defender.** With real-time protection on, Defender can block or quarantine a copy named like
  a tool, or flag a renamed binary's behaviour. The trigger then records `NOT_TRIGGERED` with the
  error: that is a reading, not a fault of the script. The copies are Windows' own binaries, and
  Defender's default sample submission may send them to Microsoft (`validation-plan.md:658-659`).
- **The run's folders.** They are made with a DACL that admits Administrators and SYSTEM alone,
  and each copy's SHA-256 is checked before it runs.
- **On S.** The export reads, and changes nothing. The incidents a run raises are real lab
  incidents, with their playbook's dry-run record and, when notification is configured, an email.

## Checks on the development host

These run without the lab, from the repository's root. The parse check, in Windows PowerShell:

```powershell
$t = $null; $e = $null
[void][System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path harness/lab/detection-sim/simulate.ps1).Path, [ref]$t, [ref]$e)
if ($e.Count) { $e; exit 1 }
```

The rest, in Git Bash. The last two refuse with exit code 3, because the development host has no
lab marker:

```sh
bash -n harness/lab/detection-sim/export-detections.sh
node --test harness/lab/detection-sim/verify.test.mjs
powershell -NoProfile -ExecutionPolicy Bypass -File harness/lab/detection-sim/simulate.ps1 -LabHost "$COMPUTERNAME" -CommitSha 0000000000000000000000000000000000000000 -ReleaseVersion 0.9.1 -DryRun
bash harness/lab/detection-sim/export-detections.sh --lab-host "$(uname -n)" --dry-run
```

## Exit codes

| Script | 0 | 1 | 2 | 3 |
|---|---|---|---|---|
| `simulate.ps1` | done | failed: a trigger not run, or a path left behind | usage | refused by the guard or a precondition: not elevated, 32-bit, the service not running, no desktop |
| `export-detections.sh` | done | failed | usage | refused by the guard, or no Docker, or the bundle's stores not running |
| `verify.mjs` | every trigger `FIRED` and every rule exercised; for a benign run, the report made | otherwise | usage, or an unreadable input | none |
