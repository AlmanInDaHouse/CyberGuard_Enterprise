# Scenarios

End-to-end scenarios driving the harness.

## Naming

`SCXXX-short-kebab-title/`, where `XXX` is a zero-padded sequential id starting at `001`.

## Catalog

| Scenario | Title | Tracks (rule / ml / hybrid) |
|---|---|---|
| [SC001](SC001-office-spawns-script-host/) | Office spawns a script host | rule |
| [SC010](SC010-benign-script-host/) | Benign script host (false positive) | rule |
| [SC011](SC011-office-spawns-lolbin/) | Office spawns a LOLBin | rule |
| [SC012](SC012-script-host-spawns-powershell/) | Script host spawns PowerShell | rule |
| [SC013](SC013-staged-payload-execution/) | Staged payload executed from a document | rule |
| [SC014](SC014-deceptive-executable-name/) | Executable with a deceptive name | rule |
| [SC015](SC015-system-binary-masquerading/) | System binary name outside the system folders | rule |
| [SC016](SC016-exec-from-suspicious-folder/) | Execution from a suspicious folder | rule |
| [SC017](SC017-exec-from-startup-folder/) | Executable launched from a Startup folder | rule |
| [SC018](SC018-psexec-like-service/) | PsExec-like remote service executed | rule |
| [SC019](SC019-credential-theft-tool/) | Credential theft tool executed | rule |
| [SC020](SC020-uac-bypass-helper-spawns-child/) | UAC bypass helper spawns a shell | rule |
| [SC021](SC021-web-or-db-server-spawns-shell/) | Web server worker spawns a shell | rule |
| [SC022](SC022-remote-execution-parent-spawns-shell/) | WMI provider host spawns PowerShell | rule |
| [SC023](SC023-browser-or-reader-spawns-shell/) | PDF reader spawns a shell | rule |
| [SC024](SC024-backup-destruction-binary-from-script-parent/) | Script host runs a shadow copy tool | rule |
| [SC025](SC025-anti-forensics-binary-from-remote-parent/) | Secure-deletion tool executed | rule |
| [SC026](SC026-offensive-discovery-tool-names/) | Directory discovery tool executed | rule |
| [SC027](SC027-credential-dumping-dual-use-tools/) | Memory dump tool executed | rule |
| [SC028](SC028-exfiltration-and-tunnel-tool-names/) | Cloud sync tool executed | rule |
| [SC029](SC029-script-host-spawns-lolbin/) | HTA host spawns rundll32 | rule |
| [SC030](SC030-script-host-spawns-persistence-tool/) | Script host schedules a task | rule |
| [SC031](SC031-inbound-remote-admin-from-public-ip/) | RDP reached from a public address | rule |
| [SC032](SC032-rdp-logon-from-public-ip/) | Remote Desktop logon from a public address | rule |
| [SC033](SC033-network-logon-from-public-ip/) | Network logon from a public IPv6 address | rule |
| [SC034](SC034-logon-attempt-on-locked-out-account/) | Logon attempted on a locked-out account | rule |
| [SC035](SC035-new-credentials-logon/) | Logon with new credentials | rule |
| [SC036](SC036-benign-uac-helper-console/) | UAC helper starts its own console (false positive) | rule |
| [SC037](SC037-benign-web-server-compiler/) | Web server worker compiles a page (false positive) | rule |
| [SC038](SC038-benign-wmi-performance-adapter/) | WMI provider host starts its performance adapter (false positive) | rule |
| [SC039](SC039-benign-browser-native-messaging/) | Browser starts a native messaging host (false positive) | rule |
| [SC040](SC040-benign-backup-agent-vssadmin/) | Backup agent runs a shadow copy tool (false positive) | rule |
| [SC041](SC041-benign-console-wevtutil/) | Event log utility run at a console (false positive) | rule |
| [SC042](SC042-benign-nmap-ncat/) | Netcat from the Nmap suite (false positive) | rule |
| [SC043](SC043-benign-process-explorer/) | Process Explorer executed (false positive) | rule |
| [SC044](SC044-benign-putty-client/) | Interactive SSH client (false positive) | rule |
| [SC045](SC045-benign-script-host-notepad/) | Script host opens a text file (false positive) | rule |
| [SC046](SC046-benign-console-schtasks/) | Console schedules a task (false positive) | rule |
| [SC047](SC047-benign-rdp-from-private-ip/) | RDP reached from a private address (false positive) | rule |
| [SC048](SC048-benign-rdp-logon-from-private-ip/) | Remote Desktop logon from a private address (false positive) | rule |
| [SC049](SC049-benign-network-logon-from-private-ip/) | Network logon from a private address (false positive) | rule |
| [SC050](SC050-benign-wrong-password/) | Logon fails on a wrong password (false positive) | rule |
| [SC051](SC051-benign-interactive-logon/) | Interactive logon (false positive) | rule |
| [SC052](SC052-lolbin-or-script-host-outbound-public/) | Proxy binary reaches a public address | rule |
| [SC053](SC053-office-outbound-nonweb-port-public/) | Office reaches a public address off the web ports | rule |
| [SC054](SC054-outbound-to-c2-typical-port/) | Connection to a public address on a default C2 port | rule |
| [SC055](SC055-remote-admin-port-from-unexpected-process/) | SMB to an internal host from an unexpected process | rule |
| [SC056](SC056-internal-host-sweep/) | One process sweeps 25 internal hosts in under a minute | rule |
| [SC057](SC057-failed-logon-burst-from-source/) | Ten failed logons from one address in four minutes | rule |
| [SC058](SC058-password-spray-from-source/) | Wrong passwords for five accounts from one address | rule |
| [SC059](SC059-logon-success-after-failures/) | A logon succeeds after five wrong passwords | rule |
| [SC060](SC060-benign-certutil-to-private-address/) | Proxy binary reaches an internal server (false positive) | rule |
| [SC061](SC061-benign-office-https/) | Office reaches a public address over HTTPS (false positive) | rule |
| [SC062](SC062-benign-python-to-private-c2-port/) | Connection to an internal host on port 4444 (false positive) | rule |
| [SC063](SC063-benign-rdp-client/) | Remote Desktop client reaches an internal host (false positive) | rule |
| [SC064](SC064-benign-slow-internal-sweep/) | One process reaches 25 internal hosts over 70 seconds (false positive) | rule |
| [SC065](SC065-benign-nine-failed-logons/) | Nine failed logons from one address (false positive) | rule |
| [SC066](SC066-benign-four-account-failures/) | Wrong passwords for four accounts from one address (false positive) | rule |
| [SC067](SC067-benign-logon-before-failures/) | A logon succeeds before five wrong passwords (false positive) | rule |
| [SC068](SC068-proxy-binary-spawns-shell/) | Proxy binary spawns a shell | rule |
| [SC069](SC069-mmc-spawns-shell/) | MMC spawns PowerShell | rule |
| [SC070](SC070-office-or-script-host-spawns-compiler/) | Office compiles code with csc | rule |
| [SC071](SC071-office-or-hta-spawns-discovery-command/) | Office runs whoami | rule |
| [SC072](SC072-office-or-reader-spawns-from-user-writable-folder/) | Office starts a program from ProgramData | rule |
| [SC073](SC073-browser-launches-downloaded-executable/) | Browser launches a downloaded program | rule |
| [SC074](SC074-exec-from-archive-temp-folder/) | Program run from inside an opened zip | rule |
| [SC075](SC075-remote-access-tool-execution/) | Remote access tool executed | rule |
| [SC076](SC076-powershell-outbound-nonweb-port-public/) | PowerShell reaches a public address off the web ports | rule |
| [SC077](SC077-non-network-binary-outbound-public/) | A binary that does not network reaches a public address | rule |
| [SC078](SC078-outbound-smb-to-public-ip/) | SMB to a public address | rule |
| [SC079](SC079-failed-logon-restricted-account/) | Logon attempted with a disabled account | rule |
| [SC080](SC080-benign-msbuild-runs-a-build-step/) | MSBuild runs a build step (false positive) | rule |
| [SC081](SC081-benign-mmc-opens-its-help/) | MMC opens its help (false positive) | rule |
| [SC082](SC082-benign-powershell-compiles-with-add-type/) | PowerShell compiles with Add-Type (false positive) | rule |
| [SC083](SC083-benign-whoami-at-a-console/) | whoami at a console (false positive) | rule |
| [SC084](SC084-benign-office-prints-through-splwow64/) | Office prints through splwow64 (false positive) | rule |
| [SC085](SC085-benign-browser-starts-its-own-helper/) | Browser starts its own helper (false positive) | rule |
| [SC086](SC086-benign-installer-run-from-temp/) | Installer run from Temp (false positive) | rule |
| [SC087](SC087-benign-quick-assist-executed/) | Quick Assist executed (false positive) | rule |
| [SC088](SC088-benign-powershell-reaches-a-public-address-over-https/) | PowerShell reaches a public address over HTTPS (false positive) | rule |
| [SC089](SC089-benign-notepad-reaches-a-public-address/) | Notepad reaches a public address (false positive) | rule |
| [SC090](SC090-benign-smb-to-an-internal-file-server/) | SMB to an internal file server (false positive) | rule |
| [SC091](SC091-benign-logon-fails-on-an-expired-password/) | Logon fails on an expired password (false positive) | rule |
| [SC092](SC092-pasted-command-from-explorer/) | PowerShell pasted into the Run dialog reads an address | rule |
| [SC093](SC093-benign-script-run-with-powershell/) | Script file opened with Run with PowerShell (false positive) | rule |
| [SC094](SC094-powershell-encoded-command/) | PowerShell started with an encoded command | rule |
| [SC095](SC095-benign-powershell-script-with-encoding/) | PowerShell script given an encoding (false positive) | rule |
| [SC096](SC096-powershell-hidden-window/) | PowerShell with a hidden window and no policy | rule |
| [SC097](SC097-benign-powershell-hides-its-window/) | PowerShell hides its window and keeps the policy (false positive) | rule |
| [SC098](SC098-powershell-downloads-and-runs/) | PowerShell downloads a script and runs it | rule |
| [SC099](SC099-benign-powershell-downloads-a-file/) | PowerShell downloads a file of data (false positive) | rule |
| [SC100](SC100-powershell-runs-decoded-text/) | PowerShell decodes base64 and runs it | rule |
| [SC101](SC101-benign-powershell-writes-a-certificate-from-base64/) | PowerShell writes a certificate from base64 (false positive) | rule |
| [SC102](SC102-windows-tool-downloads-file/) | certutil downloads a program | rule |
| [SC103](SC103-benign-certutil-fetches-a-revocation-list/) | certutil fetches a revocation list (false positive) | rule |
| [SC104](SC104-signed-tool-runs-remote-content/) | regsvr32 runs a scriptlet from an address | rule |
| [SC105](SC105-benign-msiexec-installs-an-agent/) | msiexec installs an agent and gives it its server (false positive) | rule |
| [SC106](SC106-shadow-copies-deleted/) | Shadow copies deleted | rule |
| [SC107](SC107-benign-shadow-copies-listed/) | Shadow copies listed (false positive) | rule |
| [SC108](SC108-antivirus-turned-off/) | Real-time protection turned off | rule |
| [SC109](SC109-benign-antivirus-turned-on/) | Real-time protection turned on (false positive) | rule |
| [SC110](SC110-antivirus-exclusion-added/) | Folder excluded from the antivirus | rule |
| [SC111](SC111-benign-antivirus-exclusion-removed/) | Antivirus exclusion removed (false positive) | rule |
| [SC112](SC112-firewall-turned-off/) | Firewall turned off | rule |
| [SC113](SC113-benign-firewall-turned-on/) | Firewall turned on (false positive) | rule |
| [SC114](SC114-security-log-cleared/) | Security log cleared | rule |
| [SC115](SC115-benign-security-log-exported/) | Security log exported (false positive) | rule |
| [SC116](SC116-logon-process-memory-dumped/) | Memory of the logon process dumped | rule |
| [SC117](SC117-benign-application-memory-dumped/) | Memory of an application dumped (false positive) | rule |
| [SC118](SC118-password-hive-saved/) | Password hive saved | rule |
| [SC119](SC119-benign-service-key-exported/) | Service's key exported (false positive) | rule |
| [SC120](SC120-scheduled-task-runs-script/) | Task scheduled to run a script at logon | rule |
| [SC121](SC121-benign-scheduled-task-of-an-installed-updater/) | Installed program schedules its updater (false positive) | rule |
| [SC122](SC122-service-runs-shell-or-user-file/) | Service created to run the command prompt | rule |
| [SC123](SC123-benign-service-of-an-installed-program/) | Installed program registers its service (false positive) | rule |
| [SC124](SC124-autostart-registry-value-set/) | Value written in the Run key | rule |
| [SC125](SC125-benign-run-key-queried/) | Run key queried (false positive) | rule |
| [SC126](SC126-account-created-from-command-line/) | Local account created with net user | rule |
| [SC127](SC127-benign-account-queried-with-net-user/) | Account queried with net user (false positive) | rule |
| [SC128](SC128-account-added-to-administrators/) | Account added to the local administrators | rule |
| [SC129](SC129-benign-account-added-to-remote-desktop-users/) | Account added to Remote Desktop's users (false positive) | rule |
| [SC130](SC130-command-run-on-another-computer/) | Process started on another computer with WMI | rule |
| [SC131](SC131-benign-wmic-reads-another-computer/) | Another computer's version read with WMI (false positive) | rule |
| [SC132](SC132-admin-share-used/) | Program copied to another computer's C$ | rule |
| [SC133](SC133-benign-robocopy-to-a-file-share/) | Folder copied to a file share (false positive) | rule |
| [SC134](SC134-data-sent-from-command-line/) | File uploaded with curl | rule |
| [SC135](SC135-benign-curl-calls-a-web-service/) | Web service called with curl (false positive) | rule |
| [SC136](SC136-tunnel-opened-from-command-line/) | Port proxy added with netsh | rule |
| [SC137](SC137-benign-port-proxies-listed/) | Port proxies listed with netsh (false positive) | rule |

Populated by the SPECs of the detectors each scenario validates. SC001 / SC010 land with SPEC-006 (Detection MVP); SC011–SC019 land with SPEC-016 (rule set v1); SC020–SC051 land with SPEC-030, which makes the set 26 rules: a positive scenario for each of its sixteen rules (SC020–SC035) and a false-positive one, its nearest benign case (SC036–SC051). SC052–SC067 land with SPEC-034, which makes it 34: a positive scenario for each of its eight rules (SC052–SC059) and a false-positive one (SC060–SC067). SC068–SC091 land with SPEC-035, which makes it 46: a positive scenario for each of its twelve rules (SC068–SC079) and a false-positive one (SC080–SC091). SC092–SC137 land with SPEC-040, which makes it 69: for each of its 23 rules over the command line, a positive scenario and, right after it, its nearest benign case. SC002–SC009 stay reserved for the blueprint §14 scenarios. Every scenario runs in CI through `rules_ac_003` (`services/ingest/test/rules-ac-003-scenarios.test.ts`), against the whole of `rules/windows/` (SPEC-016 §Data contracts §4, as SPEC-030 §Data contracts §9, SPEC-034 §Data contracts §7 and SPEC-040 §Data contracts §5 amend it): a positive scenario raises its rule alone, and a false-positive one no alert of any rule.

## Scenario format

Each scenario is a directory `SCXXX-kebab-title/` containing a `scenario.json`. This is the **contract** the future Go `cg-harness` runner consumes — it must not have to reverse-engineer the format from examples:

```json
{
  "id": "SC001",
  "title": "human-readable title",
  "track": "rule | ml | hybrid",
  "expected_detection_source": "rule | ml | hybrid | null",
  "rule_id": "rule.<id>",
  "description": "what the scenario validates",
  "input": {
    "cges_events": [
      {
        "activity_id": 1,
        "process_name": "child.exe",
        "image_file_name": "C:\\path\\child.exe",
        "process_pid": 4099,
        "process_parent_pid": 4012
      }
    ]
  },
  "expected": {
    "alert": true,
    "alert_count": 1,
    "rule_id": "rule.<id>",
    "detection_source": "rule",
    "final_score": 0.9
  }
}
```

`input.cges_events` are rows in the realized `cges_events` column shape, of any class (SPEC-030 §Data contracts §9). A row without `class_uid` is of class 1007, Process Activity, with the five columns above (SPEC-006 §Data contracts). A row of class 4001, Network Activity, lists `activity_id`, `process_pid` and the six network columns of SPEC-019 §Data contracts, the source the initiator and the destination the acceptor:

```json
{
  "class_uid": 4001,
  "activity_id": 1,
  "process_pid": 1188,
  "src_ip": "203.0.113.50",
  "src_port": 51515,
  "dst_ip": "10.0.0.5",
  "dst_port": 3389,
  "net_protocol": "tcp",
  "net_direction": "inbound"
}
```

A row of class 3002, Authentication, lists the columns of SPEC-020 §Data contracts' Storage table that the route sets, with a synthetic user; `status_code` and `status_detail` are `""` on a success, and `elevated_token` is `null` on a failure:

```json
{
  "class_uid": 3002,
  "activity_id": 1,
  "src_ip": "10.0.0.31",
  "user_uid": "S-1-5-21-1111111111-2222222222-3333333333-1001",
  "user_name": "alice",
  "user_domain": "EXAMPLE",
  "logon_type_id": 3,
  "status_id": 2,
  "status_code": "0xc0000234",
  "status_detail": "0x0",
  "auth_protocol": "NTLM",
  "auth_protocol_id": 1,
  "src_hostname": "WS-TEST-01",
  "elevated_token": null
}
```

The runner inserts each row as the heartbeat route would write one of its class, the process columns of a 4001 or 3002 row set as the route sets them, and derives the org, the agent, the event ids and the times: each row in an insert of its own, in the listed order, its time a fixed base plus its position in seconds.

Two optional keys serve SPEC-034's rules (§Data contracts §7). A row of any class may carry its `time`, a DateTime64(9) literal in UTC (`"2026-09-27 10:00:01.600000000"`), in place of the derived one: a burst or a sweep sets its own pace. A connection whose process a rule reads (`Image`) carries the `process_uid` of the Launch it joins, and that Launch, a row of class 1007 before it, carries the same `process_uid`: the detection joins a connection to the Launch of its agent, pid and uid (SPEC-034 §Data contracts §1). A row without a `process_uid` stores `''`, as the route does for a connection whose Launch the agent did not dispatch first.

A third optional key serves SPEC-040's rules (§Data contracts §5): a row of class 1007 may carry `process_command_line`, the line its process was started with, as the agent sends it. Without it the line is not known, and no rule that reads the line fires on the row.

A false-positive scenario sets `expected.alert: false` with `expected.alert_count: 0` and `expected_detection_source: null`. Per ADR-0005 §Harness obligation, every scenario declares its `expected_detection_source`.
