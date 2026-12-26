# Windows detection rules

Sigma-compatible rules targeting Windows event sources (Sysmon, EventLog, ETW, PowerShell ScriptBlock).

The rule set is 46 rules over three `logsource` categories, each evaluated against the events of its own class (SPEC-030 §Operational §1): the 26 of v1 (SPEC-030 §Data contracts §7, amending SPEC-016 §Data contracts §2), the eight of wave 2 (SPEC-034 §Data contracts §6) and the twelve of wave A (SPEC-035 §Data contracts §1):

- **`process_creation`, class 1007 (29 rules), over `Image` and `ParentImage`.** SPEC-006's `office_spawns_script_host.yml` (Office → script-host lineage — the blueprint's suspicious-PowerShell case re-planted from command-line to process lineage, because command-line was empty in CGES v0.1 when it was written, SPEC-006 §Operational §4), the nine rules of SPEC-016, and SPEC-030's P1 to P11: UAC-bypass helpers, web and database servers, WMI and WinRM, and browsers or PDF readers spawning a shell; recovery, wiping and log tools under a script or remote parent; discovery, dump, exfiltration and tunnel tools by name; and script hosts spawning a LOLBin or a persistence tool. SPEC-035's A1 to A8: signed proxy binaries or MMC spawning a shell; Office or a script host compiling code or running a discovery command; Office or a PDF reader starting a program from AppData\Roaming or ProgramData; a browser launching a download; a program run from inside an opened archive; remote access tools by name.
- **`network_connection`, class 4001 (9 rules), over a TCP connection's direction, endpoints and protocol, and since SPEC-034 the `Image` of its process.** N5, `inbound_remote_admin_from_public_ip.yml`: SSH, SMB, RDP or WinRM reached from a public address. SPEC-034's N1 to N4: a proxy binary or script host, or Office off the web ports, reaching a public address; a public address on a default C2 port; SMB, RDP or WinRM to a private address from a process other than their clients. Its N6, `internal_host_sweep.yml`, a correlation: one process to 25 private addresses in a minute. SPEC-035's A9 to A11: PowerShell off the web ports, or a binary that does not use the network, reaching a public address; SMB to a public address.
- **`authentication`, class 3002 (8 rules), over a logon's outcome, type, codes, source and package.** L4 and L5, a Remote Desktop or network logon from a public address; L6, a logon attempted on a locked-out account; L7, a logon with new credentials (type 9). SPEC-034's L1 to L3, correlations: ten failures from one address in five minutes, wrong passwords for five accounts from one address in thirty minutes, and an account's success after five of its wrong passwords in ten minutes. SPEC-035's A12: a logon attempted with a disabled, expired or restricted account.

Most are `medium`, five `low`: no rule reads the command line, so the verb a tool runs is not visible, and no rule has yet been measured on a fleet. The nine rules that test for a public address carry the same non-public list (SPEC-030 §Data contracts §6), and the two that test for a private one its seven private prefixes (SPEC-034 §Data contracts §6).

**A connection's process.** `Image` in a `network_connection` rule is the image of the Launch of the connection's process, joined by its agent, pid and `process_uid` inside a day before the connection (SPEC-034 §Data contracts §1); without a uid, or past the day, it is absent, and a `not` over an `Image` block needs `Image|exists: true` beside it.

**Correlations.** A `network_connection` or `authentication` rule may carry a top-level `correlation` block, after Sigma's correlation rules (SPEC-034 §Data contracts §2): its `detection` block, unchanged, selects the events counted, and the rule raises no alert per event.

```yaml
correlation:
  type: event_count | value_count | temporal_ordered
  group-by: [IpAddress]          # one to three fields: the category's but Image, ProcessId, TargetUserName
  timespan: 5m                   # <n>s, <n>m or <n>h, 10 s to 1 h
  condition: {gte: 10}           # with field: <name> for value_count
  # temporal_ordered takes, in condition's place:
  # sequence: [{block: wrong_password, gte: 5}, {block: success}]
```

Groups are within one agent; a correlation's alert is one per agent, rule and 5-minute bucket, its subject `corr/<class_uid>`, and holds no group's address or account. `TargetUserName`, a logon's user name, groups and counts alone: no detection block reads it, and no alert holds it (SPEC-034 §Open questions 1). Each rule file sits directly in this folder (the loader does not recurse), meets the loader contract of SPEC-016 §Data contracts §1, SPEC-030 §Data contracts §5 and SPEC-034 §Data contracts §2, and has its fixture in [`../tests/`](../tests/) and a positive scenario in [`harness/scenarios/`](../../harness/scenarios/), and each of SPEC-030's sixteen, SPEC-034's eight and SPEC-035's twelve a benign one. The read-model carries a process's command line, its secrets replaced, and the SID of its user (SPEC-021 §Data contracts §6), and no rule reads either: the loader refuses `CommandLine` and `User`, and rules over them are roadmap §B3; correlation across agents, over class 1007 or of more than two steps waits for a later SPEC; rules over other event classes wait for the SPECs that make them flow.
