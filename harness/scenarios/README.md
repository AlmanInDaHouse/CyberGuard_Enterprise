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

Populated by the SPECs of the detectors each scenario validates. SC001 / SC010 land with SPEC-006 (Detection MVP); SC011–SC019 land with SPEC-016 (rule set v1); SC020–SC051 land with SPEC-030, which makes the set 26 rules: a positive scenario for each of its sixteen rules (SC020–SC035) and a false-positive one, its nearest benign case (SC036–SC051). SC002–SC009 stay reserved for the blueprint §14 scenarios. Every scenario runs in CI through `rules_ac_003` (`services/ingest/test/rules-ac-003-scenarios.test.ts`), against the whole of `rules/windows/` (SPEC-016 §Data contracts §4, as SPEC-030 §Data contracts §9 amends it): a positive scenario raises its rule alone, and a false-positive one no alert of any rule.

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

The runner inserts each row as the heartbeat route would write one of its class, the process columns of a 4001 or 3002 row set as the route sets them, and derives the org, the agent, the event ids and the times. A false-positive scenario sets `expected.alert: false` with `expected.alert_count: 0` and `expected_detection_source: null`. Per ADR-0005 §Harness obligation, every scenario declares its `expected_detection_source`.
