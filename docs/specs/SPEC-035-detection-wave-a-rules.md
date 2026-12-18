# SPEC-035: Detection wave A: twelve rules over processes, connections and logons

- **ID:** SPEC-035
- **Title:** Detection wave A: twelve rules over processes, connections and logons
- **Status:** Accepted
- **Depends on:**
  - Manuel's delegation of 2026-12-18, track A3, in chat: "Elige tú, con la lista en el PR".
    The selection of the rules is Claude Code's, inside the fields the product captures and the
    evaluator admits, for the lab round of 2026-12-19 (`docs/product/validation-plan.md`, E14).
  - SPEC-030 (§Data contracts §3 to §10: the vocabularies, the operators, the loader contract, the
    non-public list, the authoring constraints, fixtures, scenarios and the alert's subject) and
    SPEC-034 (§Data contracts §1: `Image` on a connection; §6 and §7). Neither changes.
  - ADR-0005 §Harness obligation: every rule has a paired scenario, run in CI.
  - It amends **by scope** SPEC-030 §Data contracts §7 and SPEC-034 §Data contracts §6, the rule
    count, 34 becoming 46 (*Effect on other documents*).
- **Authors:** Claude Code (drafts), Manuel (owner; delegated the selection on 2026-12-18)

## Context

1. **The set is 34 rules** (`rules/windows/README.md`): 21 over process lineage, 6 over TCP
   connections, 7 over logons, four of them correlations (SPEC-034 §6).
2. **What a rule can read** is fixed by SPEC-030 §3 and SPEC-034 §1: a Launch's `Image` and its
   resolved `ParentImage`; a connection's direction, endpoints, protocol and its process's `Image`;
   a logon's event, type, status codes, source address, workstation and package. The command line
   and the process's user are not captured (roadmap §B2, §B3), and a rule that needs them is out.
3. **A parent resolves only when it started inside the look-back and after the agent** (SPEC-016
   §Operational §1). A rule over a parent that starts at boot (`services.exe`, `spoolsv.exe`,
   `lsass.exe`) cannot fire: SPEC-030 Decision record 11.
4. **E14 runs the build's rules for an hour of ordinary use** on Windows 11 and reads every alert
   as a false positive (`docs/product/validation-plan.md`, E14). A rule here is chosen to be quiet
   on that hour: office applications, a browser, File Explorer, Notepad, Settings, a lock and a
   sign-in, Windows Update.

## Scope

### In scope

1. **Twelve rules,** A1 to A12, in `rules/windows/`, under SPEC-030 §7's file conventions and
   authoring constraints (§Data contracts §1).
2. **Their fixtures** in `rules/tests/` and **two scenarios each,** a positive one and its nearest
   benign case, SC068 to SC091 (§Data contracts §2).
3. **The tests' tables:** the rule set's count and values, the rules that carry the non-public
   list, and the coverage of the twelve (§Acceptance criteria).

### Out of scope

- Any change to the evaluator, the rule language, the read-model, the schema or the alert
  [SPEC-030, SPEC-034]. A candidate that needed one was dropped (*Decision record*).
- Rules over the command line or the user [roadmap §B2, §B3]; over a connection's parent process,
  which the join does not carry [a later SPEC]; over classes the agent does not send.
- The lab's trigger table for these rules, `harness/lab/detection-sim/simulate.ps1` [the lab's
  track]: E14 reads a rule without a trigger as `NOT_EXERCISED`.

## Data contracts

### §1 The wave-A rules

Amends SPEC-030 §Data contracts §7 and SPEC-034 §Data contracts §6 by scope: 34 rules and these
twelve, **46**. None is `high` before the lab measures it (SPEC-034 §Open questions 2): the
evidence each sees is one process or one connection, without its command line.

| # | `id` | Category | `level` → `severity_id` | Score | Tactics | Techniques | Scenarios |
|---|---|---|---|---|---|---|---|
| 34 (A1) | `rule.proxy_binary_spawns_shell` | process_creation | medium → 3 | 0.6 | defense-evasion, execution | T1218.011, T1218.010, T1218.001, T1218.005, T1220 | SC068, SC080 |
| 35 (A2) | `rule.mmc_spawns_shell` | process_creation | medium → 3 | 0.5 | lateral-movement, execution | T1021.003, T1218.014 | SC069, SC081 |
| 36 (A3) | `rule.office_or_script_host_spawns_compiler` | process_creation | medium → 3 | 0.5 | defense-evasion | T1027.004 | SC070, SC082 |
| 37 (A4) | `rule.office_or_hta_spawns_discovery_command` | process_creation | medium → 3 | 0.55 | discovery | T1033, T1082, T1016, T1087 | SC071, SC083 |
| 38 (A5) | `rule.office_or_reader_spawns_from_user_writable_folder` | process_creation | medium → 3 | 0.6 | execution, command-and-control | T1204.002, T1105 | SC072, SC084 |
| 39 (A6) | `rule.browser_launches_downloaded_executable` | process_creation | low → 2 | 0.3 | execution, initial-access | T1204.002, T1189 | SC073, SC085 |
| 40 (A7) | `rule.exec_from_archive_temp_folder` | process_creation | low → 2 | 0.4 | execution, defense-evasion | T1204.002, T1553.005 | SC074, SC086 |
| 41 (A8) | `rule.remote_access_tool_execution` | process_creation | low → 2 | 0.35 | command-and-control | T1219 | SC075, SC087 |
| 42 (A9) | `rule.powershell_outbound_nonweb_port_public` | network_connection | medium → 3 | 0.55 | execution, command-and-control | T1059.001, T1571, T1095 | SC076, SC088 |
| 43 (A10) | `rule.non_network_binary_outbound_public` | network_connection | medium → 3 | 0.6 | defense-evasion, command-and-control | T1055, T1071 | SC077, SC089 |
| 44 (A11) | `rule.outbound_smb_to_public_ip` | network_connection | medium → 3 | 0.5 | credential-access, exfiltration | T1187, T1048 | SC078, SC090 |
| 45 (A12) | `rule.failed_logon_restricted_account` | authentication | medium → 3 | 0.5 | initial-access, defense-evasion | T1078 | SC079, SC091 |

What each matches, what else raises it, and why that is acceptable or filtered:

| Rule | Matches | Expected benign triggers |
|---|---|---|
| A1 | `rundll32`, `regsvr32`, `hh`, `cmstp`, `odbcconf`, `installutil`, `regasm`, `regsvcs` or `msxsl` starting `cmd`, PowerShell, `wscript`, `cscript` or `mshta`; or `mshta` starting `cmd` | An INF or legacy installer run through `rundll32`; `rundll32 url.dll,FileProtocolHandler` or `shell32.dll,ShellExec_RunDLL` opening a `.bat` or `.ps1`, which starts `cmd` or PowerShell; OEM and vendor tools that do the same. Rare on an office host. `msbuild` is left out: a build's Exec task runs `cmd` |
| A2 | `mmc.exe` starting `cmd`, PowerShell, `wscript`, `cscript` or `mshta`: a console instantiated over DCOM (MMC20.Application) running a command | An administrator's taskpad that runs a script. Event Viewer's own `mmc` is a child, not a parent (SC036) |
| A3 | Word, Excel, PowerPoint, Access, OneNote, Publisher, `wscript`, `cscript` or `mshta` starting `csc`, `vbc` or `jsc`: code compiled on the host after delivery | A .NET or VSTO add-in in Word or Excel (Adobe PDFMaker, EndNote and the like) whose XmlSerializer runs `csc` or `vbc` at run time. Outlook, which hosts most add-ins, is left out; PowerShell's `Add-Type` is not a parent here |
| A4 | Office (Outlook included) or `mshta` starting `whoami`, `hostname`, `systeminfo`, `ipconfig`, `net`, `net1`, `nltest`, `dsquery`, `quser`, `qwinsta`, `klist`, `cmdkey`, `tasklist`, `netstat`, `arp` or `nslookup` directly | A corporate macro or add-in that runs `ipconfig`, `hostname` or `net use` itself. `wscript` and `cscript` are left out: logon scripts run `net use` |
| A5 | Office or a PDF reader starting a program under `\AppData\Roaming\` or `\ProgramData\`: a payload written where the user can write and run there | An add-in or a reader's updater that installs under ProgramData; Zoom, under `%APPDATA%\Zoom\bin`, started from a `zoommtg://` link in a document; `\programdata\` matches a directory of that name anywhere in the path, not only `C:\ProgramData`. Temp and Downloads are rule 3's (`staged_payload_execution`), `\Users\Public\` rule 6's |
| A6 | A browser starting a program from a `\Downloads\` folder | A user running an installer from the browser's download bar. `low` |
| A7 | A program run from inside an archive that 7-Zip (`%TEMP%\7zO…`), WinRAR (`%TEMP%\Rar$EX…`) or File Explorer (`%TEMP%\Temp1_…`) extracted to open it | A user running an installer from a zip without extracting it. `low` |
| A8 | AnyDesk, RustDesk, TeamViewer, ScreenConnect, NetSupport (`client32`), Remote Utilities, MeshAgent, TightVNC, UltraVNC, Ammyy, Supremo or Atera running | Remote-support software an organisation sanctions: a suppression by image. `client32.exe` and `winvnc.exe` are generic names that other software may carry. Quick Assist, built into Windows, is left out |
| A9 | `powershell`, `pwsh` or `powershell_ise` opening a TCP connection to a public address off ports 80 and 443: a reverse shell or a raw channel | Remoting to a cloud machine's public WinRM port; `Send-MailMessage` to 25, 465 or 587; SSH or SFTP on 22 from a PowerShell module; a REST API on 8080 or 8443; `Test-NetConnection -Port` |
| A10 | `cmd`, `conhost`, `calc`, `charmap`, `wordpad`, `write`, `regedit` or `gpupdate`, none of which uses the network itself, opening a TCP connection to a public address: code injected into it, or a payload renamed after it | None expected. Notepad and Paint are left out: Windows 11's versions reach Microsoft's services. Coverage: on Windows 11 `calc.exe` is a stub that starts the Calculator app and exits, and WordPad is removed in 24H2, so those two names cover older builds and renamed payloads |
| A11 | A TCP connection to a public address on 139 or 445, from the kernel's SMB client (no process image) or from any process other than Word, Excel and PowerPoint, which are rule 27's (N2) | A file share in a public cloud (Azure Files); a NAS reached by a public address or a dynamic DNS name; an organisation numbering its networks from public space (SPEC-030 §6). Any process whose Launch does not resolve (started before the agent or the look-back) counts as no image and fires on public SMB, as the kernel's client does |
| A12 | A failed logon whose `Status` or `SubStatus` names a restricted account: disabled (`0xc0000072`), expired (`0xc0000193`), outside its hours (`0xc000006f`), at a workstation it may not use (`0xc0000070`), a logon type it is not granted (`0xc000015b`), or the authentication firewall (`0xc0000413`) | A service or a mapped drive still using a disabled account; the disabled Guest account tried over SMB (`0xc0000072`); `runas` with the disabled built-in Administrator; logon-hours restrictions (`0xc000006f`); a user trying Remote Desktop without the right (`0xc000015b`). An expired or must-change password (`0xc0000071`, `0xc0000224`) is left out: users meet it every rotation |

The detection blocks, each list in full in the files (block style), `<non-public>` SPEC-030 §6's
list:

```yaml
# A1
proxy_binary_parent: {ParentImage|endswith: ['\rundll32.exe', '\regsvr32.exe', '\hh.exe',
  '\cmstp.exe', '\odbcconf.exe', '\installutil.exe', '\regasm.exe', '\regsvcs.exe', '\msxsl.exe'],
  Image|endswith: ['\cmd.exe', '\powershell.exe', '\pwsh.exe', '\wscript.exe', '\cscript.exe',
  '\mshta.exe']}
hta_spawns_cmd: {ParentImage|endswith: '\mshta.exe', Image|endswith: '\cmd.exe'}
condition: proxy_binary_parent or hta_spawns_cmd
# A2
selection: {ParentImage|endswith: '\mmc.exe', Image|endswith: ['\cmd.exe', '\powershell.exe',
  '\pwsh.exe', '\wscript.exe', '\cscript.exe', '\mshta.exe']}
condition: selection
# A3
selection: {ParentImage|endswith: ['\winword.exe', '\excel.exe', '\powerpnt.exe', '\msaccess.exe',
  '\onenote.exe', '\mspub.exe', '\wscript.exe', '\cscript.exe', '\mshta.exe'],
  Image|endswith: ['\csc.exe', '\vbc.exe', '\jsc.exe']}
condition: selection
# A4
selection: {ParentImage|endswith: ['\winword.exe', '\excel.exe', '\powerpnt.exe', '\msaccess.exe',
  '\onenote.exe', '\mspub.exe', '\outlook.exe', '\mshta.exe'], Image|endswith: ['\whoami.exe',
  '\hostname.exe', '\systeminfo.exe', '\ipconfig.exe', '\net.exe', '\net1.exe', '\nltest.exe',
  '\dsquery.exe', '\quser.exe', '\qwinsta.exe', '\klist.exe', '\cmdkey.exe', '\tasklist.exe',
  '\netstat.exe', '\arp.exe', '\nslookup.exe']}
condition: selection
# A5
selection: {ParentImage|endswith: ['\winword.exe', '\excel.exe', '\powerpnt.exe', '\msaccess.exe',
  '\onenote.exe', '\mspub.exe', '\acrord32.exe', '\acrobat.exe', '\foxitreader.exe',
  '\foxitpdfreader.exe', '\sumatrapdf.exe'], Image|contains: ['\appdata\roaming\', '\programdata\']}
condition: selection
# A6
selection: {ParentImage|endswith: ['\chrome.exe', '\msedge.exe', '\firefox.exe', '\iexplore.exe'],
  Image|contains: '\downloads\'}
condition: selection
# A7
selection: {Image|contains: ['\appdata\local\temp\7zo', '\appdata\local\temp\rar$ex',
  '\appdata\local\temp\temp1_']}
condition: selection
# A8
selection: {Image|endswith: ['\anydesk.exe', '\rustdesk.exe', '\teamviewer.exe',
  '\teamviewer_service.exe', '\screenconnect.windowsclient.exe', '\screenconnect.clientservice.exe',
  '\client32.exe', '\rutserv.exe', '\rfusclient.exe', '\meshagent.exe', '\tvnserver.exe',
  '\winvnc.exe', '\aa_v3.exe', '\supremo.exe', '\ateraagent.exe']}
condition: selection
# A9
outbound: {Initiated: 'true', DestinationIp|exists: true, DestinationPort|exists: true}
powershell: {Image|endswith: ['\powershell.exe', '\pwsh.exe', '\powershell_ise.exe']}
web_port: {DestinationPort: [80, 443]}
non_public_destination: {DestinationIp|cidr: <non-public>}
condition: outbound and powershell and not web_port and not non_public_destination
# A10
outbound: {Initiated: 'true', DestinationIp|exists: true}
non_network_binary: {Image|endswith: ['\cmd.exe', '\conhost.exe', '\calc.exe', '\charmap.exe',
  '\wordpad.exe', '\write.exe', '\regedit.exe', '\gpupdate.exe']}
non_public_destination: {DestinationIp|cidr: <non-public>}
condition: outbound and non_network_binary and not non_public_destination
# A11
outbound_smb: {Initiated: 'true', DestinationIp|exists: true, DestinationPort: [139, 445]}
no_image: {Image|exists: false}
image_present: {Image|exists: true}
office: {Image|endswith: ['\winword.exe', '\excel.exe', '\powerpnt.exe']}
non_public_destination: {DestinationIp|cidr: <non-public>}
condition: outbound_smb and not non_public_destination and (no_image or (image_present and not office))
# A12
failed_logon: {EventID: 4625}
restricted_status: {Status: ['0xc0000072', '0xc0000193', '0xc000006f', '0xc0000070', '0xc000015b',
  '0xc0000413']}
restricted_substatus: {SubStatus: <the same six>}
condition: failed_logon and (restricted_status or restricted_substatus)
```

- **The authoring constraints hold** (SPEC-030 §7). Every `not` over a field that can be absent is
  beside its field's requirement: A9 and A10 negate an address block beside `DestinationIp|exists`,
  A9 the web ports beside `DestinationPort|exists`, A11 the Office images beside
  `Image|exists: true`. No `not` is over a `ParentImage` block.
- **No rule restates one of the 34, but several overlap on a subset,** where one event raises two
  alerts. An incident groups by org, agent, the alert's tactic set and the window (SPEC-007
  §Data contracts §4; `services/ingest/src/detect/incidents.ts:25`), and each pair below has two
  tactic sets, so each overlap is **two alerts and two incidents**:
  - A9 with N3: PowerShell to a public address on a port of N3's list;
  - A9 with A11: PowerShell to a public address on 139 or 445;
  - A10 with N3: one of A10's binaries to a public address on a port of N3's list;
  - A10 with A11: one of A10's binaries (`cmd.exe`, say) to a public address on 445;
  - A11 with N1: one of N1's binaries to a public address on 139 or 445;
  - A7 with `staged_payload_execution`: an Office or script-host parent running a program under
    `\AppData\Local\Temp\Temp1_…`, `7zO…` or `Rar$EX…`;
  - A5 with `exec_from_startup_folder`: Office or a reader starting a program from the user's
    Startup folder, which lies under `\AppData\Roaming\`;
  - A6 and A7 with `deceptive_executable_name`: a double extension or a screensaver among them;
  - A6 with A8: a remote access tool run from the browser's download bar.

  A11 leaves Office to N2 so that SC053 raises N2 alone.
- **Each rule's file** carries `status: test`, `logsource` `windows` and its category, a `title`, a
  `description` that states what the rule cannot see, ATT&CK `references`, Sigma `tags` and the
  `cg` block of the table.

### §2 Fixtures and scenarios

SPEC-030 §8 and §9 and SPEC-034 §7 apply unchanged, with the near miss checked by `rules_ac_002`
as it is for SPEC-030's sixteen rules and N1 to N4: a negative case one field away from a positive.
Each rule has a positive scenario that raises it alone among the 46, and a benign one that raises
nothing:

| Rule | Positive (1 alert) | Benign (0 alerts) |
|---|---|---|
| A1 | SC068: `rundll32.exe` → `cmd.exe` | SC080: `MSBuild.exe` → `cmd.exe`, a build step |
| A2 | SC069: `mmc.exe` → `powershell.exe` | SC081: `mmc.exe` → `hh.exe`, a console's help |
| A3 | SC070: `WINWORD.EXE` → `csc.exe` | SC082: `powershell.exe` → `csc.exe`, `Add-Type` |
| A4 | SC071: `EXCEL.EXE` → `whoami.exe` | SC083: `cmd.exe` → `whoami.exe` at a console |
| A5 | SC072: `WINWORD.EXE` → `C:\ProgramData\SyncHelper\synchelper.exe` | SC084: `WINWORD.EXE` → `C:\Windows\splwow64.exe`, printing |
| A6 | SC073: `chrome.exe` → `C:\Users\alice\Downloads\meeting_setup.exe` | SC085: `msedge.exe` → its `identity_helper.exe` under Program Files |
| A7 | SC074: `explorer.exe` → `…\AppData\Local\Temp\Temp1_invoice.zip\invoice.exe` | SC086: `explorer.exe` → `…\AppData\Local\Temp\setup.exe` |
| A8 | SC075: `AnyDesk.exe` under Program Files (x86) | SC087: `quickassist.exe` |
| A9 | SC076: `powershell.exe` to `203.0.113.50:8081` | SC088: `powershell.exe` to `203.0.113.50:443` |
| A10 | SC077: `gpupdate.exe` to `198.51.100.77:443` | SC089: `notepad.exe` to `198.51.100.77:443` |
| A11 | SC078: the kernel's SMB client (pid 4, no Launch) to `198.51.100.30:445` | SC090: the same to `10.0.0.5:445` |
| A12 | SC079: `0xc000006e` / `0xc0000072`, a disabled account, from `10.0.0.31` | SC091: `0xc000006e` / `0xc0000071`, an expired password |

Documentation-range addresses are public (SPEC-030 §6); a connection's process is a Launch with
its `process_uid`.

## Operational

1. **The cycle, the alert and the suppressions are unchanged** (SPEC-030 §Operational, §10;
   SPEC-031). A process alert's subject is the process name; A12's, `logon/<type>/2`. A9 to
   A11 read `Image`, so their subject is `net/outbound/<port>/<process_name>`, the actor's name
   appended (SPEC-034 §Data contracts §5; `services/ingest/src/detect/alerts.ts:38` to `:44`), and
   empty when the actor did not resolve: A11's kernel SMB client gives `net/outbound/445/`. The
   `dedup_key` is then one alert per agent, rule, port, process name and 5-minute bucket: two
   processes on one port are two alerts, and every unresolved actor's SMB to public addresses on
   one port in a bucket is one alert, which cites the first.
2. **Cost.** Twelve single-event rules add evaluations of the events already read; no query, no
   window and no join is added.
3. **Landing and gates.** The change is under `rules/windows/`: the local gate of `ts-ci` for
   `services/ingest`, then the elevated gate (CLAUDE.md *Compensating controls* §4,
   *Developer-local SPEC-006 marquee validation* §6), whose `detect_ac_001` runs the 46 rules over
   a real capture and asserts its one alert.

## Security considerations

- No rule reads or writes data about a person beyond SPEC-030's: no account name, SID or user, and
  no address in an alert's key. A12 reads codes, never the account.
- A rule raises an alert and nothing else: no playbook or response acts on a host (SPEC-034).
- Evasion is stated in each file's `description`: a renamed binary escapes the rules by name (A1
  to A4, A8, A10), a process older than the look-back or the agent has no parent or image.

## Acceptance criteria

Tests under `services/ingest/test/`, in CI on synthetic events but rules3_ac_005; rules3_ac_001 to
rules3_ac_003 seen failing first against the tree without the rule files (compensating control 1).

- **rules3_ac_001 (the rule set;** `rules-ac-001-loader-contract.test.ts`). The 46 rules load with
  §1's category, level, severity, score, tactics and techniques; the nine that test a public
  address (A9, A10, A11 among them) carry SPEC-030 §6's list, in its order.
- **rules3_ac_002 (fixtures;** `rules-ac-002-fixtures.test.ts`). Each of the twelve has a fixture
  that meets its category's minimums, a near miss among them, and every case evaluates as stated.
- **rules3_ac_003 (scenarios;** `rules-ac-003-scenarios.test.ts`). Each of the twelve has a
  positive scenario raising exactly one alert, its own, and a benign one; every scenario of
  `harness/scenarios/` passes against the 46 rules.
- **rules3_ac_004 (the existing suites stay quiet).** The rest of `services/ingest`'s suite passes
  as before: no new rule matches the events its tests insert.
- **rules3_ac_005 (elevated).** `detect-ac-001-marquee.test.ts` over the 46 rules, in the elevated
  gate.

## Risks

| Risk | Mitigation |
|---|---|
| Sanctioned remote-support tools and downloads raise A6 and A8 | `low`; a suppression by image (SPEC-031); E14 counts them |
| A renamed binary escapes a rule by name | Stated; rules over the command line and signatures wait for B2, B3 |
| A long-lived Office or browser process has no resolved parent | Stated (SPEC-016 §Operational §1); SPEC-034 §Open questions 4 |

## Open questions

1. **Levels.** The levels and scores are estimates, like SPEC-034's. **Reopen:** E14's hour and the
   lab's triggers; a change amends §1.

## Decision record

Claude Code's, inside the accepted ADRs and Manuel's delegation of 2026-12-18, with what it
discarded.

1. **Twelve rules, none `high`.** Discarded: `high` for A1 and A4, whose benign cases the lab has
   not measured.
2. **A failed logon from a public address, per event.** Discarded: each failure of L1's and L2's
   bursts would raise its own alert, which the correlations already summarise, and SC057, SC058,
   SC065 and SC066 would raise it.
3. **A shell under `spoolsv.exe` or `lsass.exe`** (PrintNightmare, an LSASS exploit). Discarded:
   both start at boot, before the agent, so their children never resolve a parent (SPEC-030
   Decision record 11).
4. **A connection from an Office or browser child process.** Discarded: the join gives a connection
   its process's image, not its parent's; it would need a read-model change.
5. **Credential access by `procdump` against LSASS, `reg save` of the hives, `certutil -urlcache`,
   `bitsadmin /transfer`, an encoded PowerShell command.** Discarded: the target or the verb is in
   the command line, not captured (B2, B3). The tools by name are P8's.
6. **Execution from a mounted ISO or VHD.** Discarded: the drive letter of a mounted image is not
   told apart from a disk's in the Win32 path form, and the device form is not always emitted.
7. **A remote logon of type 3 or 10 after failures.** Discarded: L3 already raises a success after
   five wrong passwords, of any type.
8. **`msbuild.exe` in A1, `outlook.exe` in A3, `wscript` and `cscript` in A4, Notepad and Paint in
   A10, Quick Assist in A8, AppData\Local in A5, expired passwords in A12.** Each left out for the
   benign case stated in §1's table.
9. **A11 with a `not` over the Office images alone.** Discarded: a `not` over `Image` without its
   requirement breaks SPEC-030 §7's constraint, and requiring `Image` would miss the kernel's SMB
   client, the usual owner of an SMB connection.
10. **Tests first, without a red commit.** The tests were written and run before the rule files
    existed, in the working tree: 16 failed and 125 passed. The failures were the 46-rule table
    and the nine-rule non-public list (`rules-ac-001`), the fixture-to-rule pairing (`rules-ac-002`),
    the scenario coverage, and the twelve positive scenarios with 0 alerts (`rules-ac-003`). The
    history carries no red commit because the tests landed with the rules (compensating
    control 1). Discarded: a harness-first red commit, which needs Manuel to accept the red as
    *Known CI debt*.

## Effect on other documents

Each point is superseded by scope where it differs; the text stays, each keeps `Accepted`.

- **SPEC-030** §7's table and **SPEC-034** §6's: 34 rules become 46; SPEC-030 §6's list is carried
  by nine rules.
- `rules/windows/README.md`, `rules/tests/README.md` and `harness/scenarios/README.md`, with the
  rules; the root `README.md`'s row for the detection rules, 34 to 46.

## References

[SPEC-030](SPEC-030-detection-network-logon-and-process-pack.md), [SPEC-034](SPEC-034-detection-correlation-wave-2.md),
[SPEC-016](SPEC-016-detection-rule-set-v1.md), [validation plan](../product/validation-plan.md),
[Sigma rules](https://github.com/SigmaHQ/sigma), [ATT&CK](https://attack.mitre.org/),
[Windows event 4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625).
